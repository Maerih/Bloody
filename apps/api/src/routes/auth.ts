import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { principalOrgScope } from "@bloody/contracts";
import { recordAudit } from "../audit/audit.js";
import { browserKeyOf } from "../auth/keys.js";
import { safeReturnTo } from "../auth/oidc.js";
import { rejectDemoAccount, requireAuth, requirePermission } from "../auth/rbac.js";
import { confirmAction } from "../auth/step-up.js";
import { CSRF_COOKIE, CSRF_HEADER, OIDC_STATE_COOKIE, SESSION_COOKIE } from "../auth/types.js";
import type { AppServices } from "../context.js";
import { HttpError, badRequest, forbidden, notFound, unauthorized } from "../http/errors.js";
import { IdParam } from "../http/params.js";
import { toAccount, toOrganization, type Row } from "../repo/mappers.js";
import { browserName } from "../security/keys.js";
import { hashPassword, passwordPolicyErrors, verifyPassword, PASSWORD_MAX_LENGTH } from "../security/passwords.js";
import { computeEntitlements } from "../services/entitlements.js";
import { BrowserKey, Code, ownSession, signedIn } from "./keys.js";
import { clearSessionCookies, clientInfo, parse, setSessionCookies } from "./util.js";

const LoginBody = z.object({
  email: z.string().trim().min(3).max(320),
  password: z.string().min(1).max(PASSWORD_MAX_LENGTH),
  /** Six digits from the authenticator app, or a recovery code. */
  totp: Code.optional(),
  /** Ties the session to this browser (see POST /auth/renew). */
  browserKey: BrowserKey,
});
const CodeBody = z.object({ code: Code });
const PasswordChangeBody = z.object({ currentPassword: z.string().min(1).max(PASSWORD_MAX_LENGTH), newPassword: z.string().min(1).max(PASSWORD_MAX_LENGTH) });
const OidcStartQuery = z.object({ returnTo: z.string().max(2000).optional() });
const OidcCallbackQuery = z.object({
  code: z.string().min(1).max(4096).optional(),
  state: z.string().min(1).max(512).optional(),
  error: z.string().max(200).optional(),
});

function requireMfaSetting(account: Row): boolean {
  const settings = account.settings as Record<string, unknown> | null | undefined;
  return settings?.requireMfa === true;
}

/**
 * Authentication: password (+ TOTP) login, rotating cookie sessions with short-lived bearer
 * JWTs, CSRF double-submit, MFA enrollment / step-up, session management and OIDC SSO.
 */
export async function authRoutes(app: FastifyInstance, s: AppServices): Promise<void> {
  const loginLimit = {
    max: s.config.auth.loginRateLimitPerMinute,
    timeWindow: "1 minute",
    keyGenerator: (req: { ip: string }) => `login:${req.ip}`,
  };

  // POST /auth/login → { token, expiresAt, principal, csrfToken } | { mfaRequired: true }
  app.post("/auth/login", { config: { public: true, audit: false, rateLimit: loginLimit } }, async (request, reply) => {
    const body = parse(LoginBody, request.body);
    const result = await s.auth.login({ email: body.email, password: body.password, totp: body.totp, browserKey: browserKeyOf(body.browserKey) }, clientInfo(request));
    if (result.kind === "mfa_required") return { mfaRequired: true };
    return signedIn(s, reply, result);
  });

  // POST /auth/refresh — rotate the session secret (cookie) and mint a new access token.
  app.post("/auth/refresh", { config: { public: true, audit: false, rateLimit: loginLimit } }, async (request, reply) => {
    const cookie = request.cookies[SESSION_COOKIE];
    if (!cookie) throw unauthorized("No session", "invalid_session");
    const sessionId = s.auth.sessionIdFromCookie(cookie);
    const header = request.headers[CSRF_HEADER];
    if (!sessionId || !s.auth.verifyCsrf(sessionId, request.cookies[CSRF_COOKIE], typeof header === "string" ? header : undefined)) {
      throw forbidden("Missing or invalid CSRF token", "csrf");
    }
    const r = await s.auth.refresh(cookie, clientInfo(request));
    const csrfToken = setSessionCookies(s, reply, r.session);
    return { token: r.accessToken, tokenType: "Bearer", expiresAt: r.accessTokenExpiresAt, sessionExpiresAt: r.session.expiresAt, principal: r.principal, csrfToken };
  });

  // POST /auth/logout — revoke the current session (if any) and clear cookies. Always 204.
  app.post("/auth/logout", { config: { public: true, audit: false } }, async (request, reply) => {
    const cookie = request.cookies[SESSION_COOKIE];
    const csrf = request.headers[CSRF_HEADER];
    // A session that is due for renewal can still be ended: signing out must never fail for that.
    if (!request.auth && cookie) {
      const stale = await s.auth.authenticateSessionCookie(cookie, { allowStale: true });
      if (stale?.sessionId && s.auth.verifyCsrf(stale.sessionId, request.cookies[CSRF_COOKIE], typeof csrf === "string" ? csrf : undefined)) request.auth = stale;
    }
    const auth = request.auth;
    if (auth?.sessionId) {
      await s.db.withTenant(auth.tenantId, async (tx) => {
        await s.auth.revokeSession(tx, auth.sessionId!, "logout");
        await recordAudit(tx, request, { action: "auth.logout", targetKind: "session", targetId: auth.sessionId });
      });
    }
    clearSessionCookies(s, reply);
    return reply.status(204).send();
  });

  // GET /auth/me → { principal, account, organizations, entitlements, plan, user, session }
  app.get("/auth/me", async (request) => {
    const auth = requireAuth(request);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const account = await tx.query<Row>("SELECT * FROM accounts WHERE id = $1", [auth.tenantId]);
      if (!account.rows[0]) throw unauthorized("Account is no longer available", "account_unavailable");
      let scope = principalOrgScope(auth.principal);
      if (auth.boundOrganizationId) scope = scope === "all" || scope.includes(auth.boundOrganizationId) ? [auth.boundOrganizationId] : [];
      const orgs =
        scope === "all"
          ? await tx.query<Row>("SELECT * FROM organizations ORDER BY lower(name), id")
          : await tx.query<Row>("SELECT * FROM organizations WHERE id = ANY($1::uuid[]) ORDER BY lower(name), id", [scope]);
      const { plan, entitlements } = await computeEntitlements(tx, auth.tenantId, s.now());
      let user: Record<string, unknown> | null = null;
      let session: Record<string, unknown> | null = null;
      if (auth.principal.kind === "user") {
        const u = await tx.query<Row>(
          `SELECT u.id, u.email, u.display_name, u.title, u.organization_id, u.mfa_enabled, u.last_login_at,
                  EXISTS (SELECT 1 FROM user_credentials c WHERE c.user_id = u.id) AS has_password,
                  (SELECT count(*)::int FROM sign_in_keys k WHERE k.user_id = u.id) AS keys,
                  EXISTS (SELECT 1 FROM sign_in_keys k WHERE k.user_id = u.id AND k.kind = 'passkey') AS has_passkey,
                  EXISTS (SELECT 1 FROM integrations i WHERE i.kind = 'kivuli' AND i.enabled AND i.organization_id IS NULL AND i.sync_state->'staff' ? u.id::text) AS kivuli
             FROM users u WHERE u.id = $1`,
          [auth.principal.id],
        );
        const r = u.rows[0];
        if (r) {
          user = {
            id: r.id,
            email: r.email,
            displayName: r.display_name,
            title: r.title,
            organizationId: r.organization_id,
            mfaEnabled: r.mfa_enabled,
            hasPasskey: r.has_passkey,
            hasPassword: r.has_password,
            keys: r.keys,
            mfaSetupRequired: auth.mfaSetupRequired === true,
            registering: auth.registering === true,
            kivuli: r.kivuli,
            lastLoginAt: r.last_login_at,
          };
        }
        if (auth.sessionId) {
          const sr = await tx.query<Row>("SELECT id, auth_method, mfa_verified, created_at, expires_at, idle_expires_at FROM sessions WHERE id = $1", [auth.sessionId]);
          const x = sr.rows[0];
          if (x) session = { id: x.id, method: x.auth_method, mfaVerified: x.mfa_verified, createdAt: x.created_at, expiresAt: x.expires_at, idleExpiresAt: x.idle_expires_at };
        }
      }
      return {
        principal: auth.principal,
        account: {
          ...toAccount(account.rows[0]),
          plan: account.rows[0].plan,
          status: account.rows[0].status,
          trialEndsAt: account.rows[0].trial_ends_at ?? null,
          requireMfa: requireMfaSetting(account.rows[0]),
        },
        organizations: orgs.rows.map(toOrganization),
        entitlements,
        plan,
        authMethod: auth.method,
        boundOrganizationId: auth.boundOrganizationId,
        user,
        session,
        accountTeam: null,
      };
    });
  });

  // POST /auth/kivuli → { url } — carry on in Kivuli as the same person. One touch of the key: a
  // stolen session here must not open the other platform too.
  app.post("/auth/kivuli", { config: { audit: false, rateLimit: loginLimit } }, async (request) => {
    const auth = ownSession(request);
    await confirmAction(request, s, "open Kivuli");
    const me = await s.db.withTenant(auth.tenantId, (tx) => s.auth.activeUser(tx, auth.principal.id));
    if (!me?.mfa_enabled && !me?.has_passkey) throw new HttpError(409, "mfa_setup_first", "Get a key for your own sign-in first, under Preferences. Kivuli does not open with a password alone.");
    const url = await s.kivuli.open(auth.tenantId, auth.principal.id);
    await s.db.withTenant(auth.tenantId, (tx) => recordAudit(tx, request, { action: "auth.kivuli_opened", targetKind: "user", targetId: auth.principal.id }));
    return { url };
  });

  // ─── Sessions ────────────────────────────────────────────────────────────

  app.get("/auth/sessions", async (request) => {
    const auth = requireAuth(request);
    if (auth.principal.kind !== "user") throw forbidden("Only user principals have sessions");
    const { rows } = await s.db.withTenant(auth.tenantId, (tx) =>
      tx.query<Row>(
        `SELECT s.id, s.auth_method, s.mfa_verified, s.ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, k.name AS key_name
           FROM sessions s LEFT JOIN sign_in_keys k ON k.id = s.key_id
          WHERE s.user_id = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND s.idle_expires_at > now() ORDER BY s.last_seen_at DESC LIMIT 100`,
        [auth.principal.id],
      ),
    );
    return {
      items: rows.map((r) => ({
        id: r.id,
        current: r.id === auth.sessionId,
        method: r.auth_method,
        mfaVerified: r.mfa_verified,
        ip: r.ip,
        userAgent: r.user_agent,
        browser: browserName(r.user_agent as string | null),
        key: r.key_name,
        createdAt: r.created_at,
        lastSeenAt: r.last_seen_at,
        expiresAt: r.expires_at,
      })),
      nextCursor: null,
    };
  });

  app.delete("/auth/sessions/:id", { config: { audit: false } }, async (request, reply) => {
    rejectDemoAccount(request);
    const auth = requireAuth(request);
    const { id } = parse(IdParam, request.params);
    await s.db.withTenant(auth.tenantId, async (tx) => {
      const res = await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'user_revoked' WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL", [id, auth.principal.id]);
      if ((res.rowCount ?? 0) === 0) throw notFound("Session");
      await recordAudit(tx, request, { action: "auth.session_revoked", targetKind: "session", targetId: id });
    });
    if (id === auth.sessionId) clearSessionCookies(s, reply);
    return reply.status(204).send();
  });

  // POST /auth/sessions/end-others — sign out everywhere except here.
  app.post("/auth/sessions/end-others", { config: { audit: false } }, async (request) => {
    const auth = ownSession(request);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const res = await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'user_revoked' WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL AND expires_at > now()", [auth.principal.id, auth.sessionId]);
      await recordAudit(tx, request, { action: "auth.sessions_revoked", targetKind: "user", targetId: auth.principal.id, details: { count: res.rowCount ?? 0 } });
      return { ended: res.rowCount ?? 0 };
    });
  });

  // POST /auth/password — change own password (revokes every other session).
  app.post("/auth/password", { config: { audit: false, rateLimit: loginLimit } }, async (request, reply) => {
    rejectDemoAccount(request);
    const auth = requireAuth(request);
    if (auth.principal.kind !== "user") throw forbidden("Only user principals have passwords");
    const body = parse(PasswordChangeBody, request.body);
    const errors = passwordPolicyErrors(body.newPassword, auth.principal.email);
    if (errors.length > 0) throw new HttpError(400, "weak_password", "The new password does not meet the password policy", errors);
    const current = await s.db.withTenant(auth.tenantId, (tx) => tx.query<{ password_hash: string }>("SELECT password_hash FROM user_credentials WHERE user_id = $1", [auth.principal.id]));
    const hash = current.rows[0]?.password_hash;
    if (!hash || !(await verifyPassword(hash, body.currentPassword))) {
      await s.db.withTenant(auth.tenantId, (tx) => recordAudit(tx, request, { action: "auth.password_changed", targetKind: "user", targetId: auth.principal.id, outcome: "denied", details: { reason: "bad_current_password" } }));
      throw unauthorized("Current password is incorrect", "invalid_credentials");
    }
    const next = await hashPassword(body.newPassword);
    await s.db.withTenant(auth.tenantId, async (tx) => {
      await tx.query("UPDATE user_credentials SET password_hash = $2, password_changed_at = now() WHERE user_id = $1", [auth.principal.id, next]);
      await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'password_changed' WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2", [auth.principal.id, auth.sessionId]);
      await recordAudit(tx, request, { action: "auth.password_changed", targetKind: "user", targetId: auth.principal.id });
    });
    return reply.status(204).send();
  });

  // ─── TOTP MFA ────────────────────────────────────────────────────────────

  app.post("/auth/mfa/totp/enroll", { config: { audit: false } }, async (request) => {
    rejectDemoAccount(request);
    const auth = requireAuth(request);
    if (auth.principal.kind !== "user") throw forbidden("Only user principals can enroll MFA");
    // Its codes confirm dangerous actions, so a stolen session must not be able to add one.
    if (!auth.registering) await confirmAction(request, s, "add an authenticator app to your account");
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const out = await s.auth.beginTotpEnrollment(tx, auth);
      await recordAudit(tx, request, { action: "auth.mfa_enrollment_started", targetKind: "user", targetId: auth.principal.id });
      return out;
    });
  });

  app.post("/auth/mfa/totp/confirm", { config: { audit: false, rateLimit: loginLimit } }, async (request) => {
    rejectDemoAccount(request);
    const auth = requireAuth(request);
    const { code } = parse(CodeBody, request.body);
    const recoveryCodes = await s.db.withTenant(auth.tenantId, async (tx) => {
      const codes = await s.auth.confirmTotpEnrollment(tx, auth, code);
      if (auth.sessionId) await tx.query("UPDATE sessions SET mfa_verified = true, mfa_verified_at = now() WHERE id = $1", [auth.sessionId]);
      await recordAudit(tx, request, { action: "auth.mfa_enabled", targetKind: "user", targetId: auth.principal.id });
      return codes;
    });
    return { mfaEnabled: true, recoveryCodes };
  });

  // POST /auth/mfa/recovery-codes — new recovery codes; the old ones stop working.
  app.post("/auth/mfa/recovery-codes", { config: { audit: false, rateLimit: loginLimit } }, async (request) => {
    const auth = ownSession(request);
    await confirmAction(request, s, "replace your recovery codes");
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const user = await s.auth.activeUser(tx, auth.principal.id);
      if (!user?.mfa_enabled) throw new HttpError(409, "mfa_not_enabled", "Set up your authenticator app first");
      const recoveryCodes = await s.auth.newRecoveryCodes(tx, auth.principal.id);
      await recordAudit(tx, request, { action: "auth.recovery_codes_replaced", targetKind: "user", targetId: auth.principal.id });
      return { recoveryCodes };
    });
  });

  app.post("/auth/mfa/totp/disable", { config: { audit: false, rateLimit: loginLimit } }, async (request) => {
    rejectDemoAccount(request);
    const auth = requireAuth(request);
    const { code } = parse(CodeBody, request.body);
    await s.db.withTenant(auth.tenantId, async (tx) => {
      const account = (await tx.query<Row>("SELECT settings FROM accounts WHERE id = $1", [auth.tenantId])).rows[0];
      const keys = (await tx.query<{ kind: string }>("SELECT kind FROM sign_in_keys WHERE user_id = $1", [auth.principal.id])).rows;
      if (keys.some((k) => k.kind !== "passkey")) throw new HttpError(409, "mfa_needed_by_key", "A key kept in a browser or on paper needs these codes. Remove those keys first.");
      if (account && requireMfaSetting(account) && keys.length === 0) {
        throw new HttpError(409, "mfa_required_by_policy", "Your account requires two-step sign-in, so it cannot be turned off. Ask an administrator to reset it if you need to move to a new phone.");
      }
      await s.auth.disableTotp(tx, auth, code);
      await recordAudit(tx, request, { action: "auth.mfa_disabled", targetKind: "user", targetId: auth.principal.id });
    });
    return { mfaEnabled: false };
  });

  // GET/PUT /auth/mfa/policy — require MFA for everyone who signs in with a password.
  app.get("/auth/mfa/policy", async (request) => {
    const auth = requirePermission(request, "user:read", null);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const account = (await tx.query<Row>("SELECT settings FROM accounts WHERE id = $1", [auth.tenantId])).rows[0];
      const counts = (
        await tx.query<Row>(
          `SELECT count(*) FILTER (WHERE safe)::int AS enrolled, count(*) FILTER (WHERE NOT safe)::int AS missing
             FROM (SELECT u.mfa_enabled OR EXISTS (SELECT 1 FROM sign_in_keys k WHERE k.user_id = u.id AND k.kind = 'passkey') AS safe
                     FROM users u WHERE u.status = 'active' AND u.email NOT LIKE '%.demo.invalid') people`,
        )
      ).rows[0];
      return { requireMfa: account ? requireMfaSetting(account) : false, usersWithMfa: Number(counts?.enrolled ?? 0), usersWithoutMfa: Number(counts?.missing ?? 0) };
    });
  });

  app.put("/auth/mfa/policy", { config: { audit: false } }, async (request) => {
    rejectDemoAccount(request);
    const auth = requirePermission(request, "settings:write", null);
    const { requireMfa } = parse(z.object({ requireMfa: z.boolean() }).strict(), request.body);
    await confirmAction(request, s, `${requireMfa ? "require" : "stop requiring"} two-step sign-in for everyone`);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      if (requireMfa && auth.principal.kind === "user") {
        const me = await s.auth.activeUser(tx, auth.principal.id);
        // Otherwise the administrator would lock themselves out of the console on the next request.
        if (!me?.mfa_enabled && !me?.has_passkey) throw new HttpError(409, "mfa_setup_first", "Get a key for your own sign-in first, then require it for everyone.");
      }
      await tx.query("UPDATE accounts SET settings = settings || jsonb_build_object('requireMfa', $2::boolean) WHERE id = $1", [auth.tenantId, requireMfa]);
      await recordAudit(tx, request, { action: "auth.mfa_policy_changed", targetKind: "account", targetId: auth.tenantId, details: { requireMfa } });
      return { requireMfa };
    });
  });

  // POST /auth/mfa/verify — step-up: mark the current session as MFA-verified.
  app.post("/auth/mfa/verify", { config: { audit: false, rateLimit: loginLimit } }, async (request) => {
    const auth = requireAuth(request);
    if (!auth.sessionId) throw badRequest("Step-up verification needs a user session");
    const { code } = parse(CodeBody, request.body);
    const ok = await s.db.withTenant(auth.tenantId, async (tx) => {
      const valid = await s.auth.consumeCode(tx, auth.tenantId, auth.principal.id, code);
      if (valid) await tx.query("UPDATE sessions SET mfa_verified = true, mfa_verified_at = now() WHERE id = $1", [auth.sessionId]);
      await recordAudit(tx, request, { action: "auth.mfa_step_up", targetKind: "session", targetId: auth.sessionId, outcome: valid ? "success" : "failure" });
      return valid;
    });
    if (!ok) throw new HttpError(400, "invalid_mfa_code", "Invalid verification code");
    return { mfaVerified: true };
  });

  // ─── OIDC SSO (Keycloak / Entra ID / Okta) ───────────────────────────────

  app.get("/auth/oidc/config", { config: { public: true } }, async () => ({ enabled: s.oidc !== null, provider: s.oidc?.id ?? null }));

  app.get("/auth/oidc/start", { config: { public: true, rateLimit: loginLimit } }, async (request, reply) => {
    if (!s.oidc) throw new HttpError(501, "sso_not_configured", "Single sign-on is not configured for this deployment");
    const q = parse(OidcStartQuery, request.query);
    const { url, stateCookie } = await s.oidc.start({ returnTo: safeReturnTo(q.returnTo ?? "/") });
    void reply.setCookie(OIDC_STATE_COOKIE, stateCookie, { httpOnly: true, secure: s.config.http.cookieSecure, sameSite: "lax", path: "/api/v1/auth/oidc", maxAge: 600 });
    return { url, authorizationUrl: url, provider: s.oidc.id };
  });

  app.get("/auth/oidc/callback", { config: { public: true, rateLimit: loginLimit } }, async (request, reply) => {
    const base = s.config.http.publicUrl.replace(/\/+$/, "");
    void reply.clearCookie(OIDC_STATE_COOKIE, { path: "/api/v1/auth/oidc", secure: s.config.http.cookieSecure, sameSite: "lax", httpOnly: true });
    if (!s.oidc) return reply.redirect(`${base}/login?sso_error=sso_not_configured`);
    const q = parse(OidcCallbackQuery, request.query);
    try {
      if (q.error || !q.code || !q.state) throw new HttpError(400, "sso_denied", "The identity provider did not complete the sign-in");
      const identity = await s.oidc.callback({ code: q.code, state: q.state, stateCookie: request.cookies[OIDC_STATE_COOKIE] });
      const login = await s.auth.loginWithOidc(identity, clientInfo(request));
      setSessionCookies(s, reply, login.session);
      return reply.redirect(`${base}${safeReturnTo(identity.returnTo)}`);
    } catch (err) {
      const code = err instanceof HttpError ? err.code : "sso_failed";
      request.log.warn({ code, err: err instanceof Error ? err.message : String(err) }, "OIDC sign-in failed");
      return reply.redirect(`${base}/login?sso_error=${encodeURIComponent(code)}`);
    }
  });
}
