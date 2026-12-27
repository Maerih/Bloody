import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { recordAudit, writeAudit } from "../audit/audit.js";
import { browserKeyOf, DEVICE_MINUTES, type KeyRow } from "../auth/keys.js";
import { rejectDemoAccount, requireAuth } from "../auth/rbac.js";
import type { LoginSuccess } from "../auth/service.js";
import { confirmAction } from "../auth/step-up.js";
import { SESSION_COOKIE, type AuthContext } from "../auth/types.js";
import type { AppServices } from "../context.js";
import type { Queryable } from "../db/pool.js";
import { HttpError, conflict, forbidden, notFound, unauthorized } from "../http/errors.js";
import { IdParam } from "../http/params.js";
import { safeEqual, sha256Hex } from "../security/crypto.js";
import { browserName, keyProblem, newPasskey, ownId, verifyOwn } from "../security/keys.js";
import { clientInfo, parse, setSessionCookies } from "./util.js";

const MAX_KEYS = 20;

const Challenge = z.string().min(1).max(64);
export const BrowserKey = z.string().max(64).optional();
/** Six digits from the app, or a recovery code. */
export const Code = z.string().trim().min(6).max(40);
const ProofBody = z.object({
  id: z.string().min(1).max(1400),
  signature: z.string().min(1).max(2000),
  clientData: z.string().max(8000).default(""),
  authenticatorData: z.string().max(8000).default(""),
});
const SignInBody = z.object({ challenge: Challenge, proof: ProofBody, code: Code.optional(), browserKey: BrowserKey });
const ConfirmBody = z.object({ challenge: Challenge, proof: ProofBody });
const NewKeyBody = z.object({
  kind: z.enum(["passkey", "browser", "written"]),
  challenge: Challenge,
  publicKey: z.string().min(40).max(2000),
  name: z.string().trim().max(80).optional(),
  /** Browser and written keys prove they exist by signing. */
  signature: z.string().max(200).default(""),
  clientData: z.string().max(8000).default(""),
  authenticatorData: z.string().max(8000).default(""),
});
const PairParam = z.object({ id: z.string().min(10).max(40) });
const PhoneAnswer = z.object({ number: z.string().trim().max(4), challenge: Challenge, proof: ProofBody, code: Code.optional() });

/** What every way of signing in answers with. The session itself lives in an httpOnly cookie. */
export function signedIn(s: AppServices, reply: FastifyReply, r: LoginSuccess) {
  const csrfToken = setSessionCookies(s, reply, r.session);
  return { token: r.accessToken, tokenType: "Bearer", expiresAt: r.accessTokenExpiresAt, sessionExpiresAt: r.session.expiresAt, principal: r.principal, csrfToken };
}

/** A person's own browser session: API keys have no keys, links or sessions of their own. */
export function ownSession(request: FastifyRequest): AuthContext & { sessionId: string } {
  rejectDemoAccount(request);
  const auth = requireAuth(request);
  if (auth.principal.kind !== "user" || !auth.sessionId) throw forbidden("Only a signed-in person can do this, not an API key", "person_required");
  return auth as AuthContext & { sessionId: string };
}

const keyView = (k: KeyRow, here: string | null) => ({
  id: k.id,
  kind: k.kind,
  name: k.name,
  synced: k.synced,
  credentialId: k.credential_id,
  createdAt: k.created_at,
  lastUsedAt: k.last_used_at,
  lastIp: k.last_ip,
  here: k.id === here,
});

const sessionKey = async (tx: Queryable, sessionId: string) => (await tx.query<{ key_id: string | null }>("SELECT key_id FROM sessions WHERE id = $1", [sessionId])).rows[0]?.key_id ?? null;

/** Forget a key and sign out the browsers that were opened with it, except the one asking. */
async function dropKey(tx: Queryable, keyId: string, keepSession: string): Promise<void> {
  await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'key_removed' WHERE key_id = $1 AND id <> $2 AND revoked_at IS NULL", [keyId, keepSession]);
  await tx.query("DELETE FROM sign_in_keys WHERE id = $1", [keyId]);
}

/** "On the same network" compares the first four groups of an IPv6 address: phones change the rest. */
const network = (ip: string | null) => (ip?.includes(":") ? ip.split(":").slice(0, 4).join(":") : ip);

/** Registering a key, signing in with it, and letting a phone open a computer. */
export async function keyRoutes(app: FastifyInstance, s: AppServices): Promise<void> {
  // An office shares one address, and a key cannot be guessed: a wider limit than for passwords.
  const limit = (name: string, perMinute: number) => ({ max: Math.max(perMinute, s.config.auth.loginRateLimitPerMinute), timeWindow: "1 minute", keyGenerator: (req: { ip: string }) => `${name}:${req.ip}` });
  const open = { config: { public: true, audit: false as const, rateLimit: limit("key", 60) } };
  const own = { config: { audit: false as const, rateLimit: limit("key", 60) } };

  // ─── Signing in ──────────────────────────────────────────────────────────

  app.post("/auth/keys/challenge", open, async () => ({ challenge: await s.keys.challenge({ purpose: "signin" }), ...s.keys.site() }));

  app.post("/auth/keys/signin", open, async (request, reply) => {
    const body = parse(SignInBody, request.body);
    const browserKey = browserKeyOf(body.browserKey);
    await s.keys.takeAsk(body.challenge, "signin");
    const { key, user } = await s.keys.identify(request, body.proof, body.challenge, "signin");
    await s.keys.needCode(request, key, user, body.code ?? "");
    const result = await s.db.withTenant(user.tenant_id, (tx) =>
      s.auth.openSession(tx, user, { method: "key", mfaVerified: true, codeUsed: key.kind !== "passkey", keyId: key.id, browserKey }, clientInfo(request), { key: key.name, kind: key.kind }),
    );
    return signedIn(s, reply, result);
  });

  // POST /auth/keys/confirm — confirm one waiting action with a key that checks its owner. It covers that request and nothing else.
  app.post("/auth/keys/confirm", own, async (request) => {
    const auth = ownSession(request);
    const body = parse(ConfirmBody, request.body);
    const ask = await s.keys.takeAsk(body.challenge, "confirm");
    const { key, user } = await s.keys.identify(request, body.proof, body.challenge, "confirm");
    if (ask.sessionId !== auth.sessionId || user.id !== auth.principal.id || key.kind !== "passkey") throw keyProblem("This key cannot confirm that");
    await s.keys.confirm(ask.sessionId, ask.digest, key.name);
    return { confirmed: true };
  });

  // ─── A person's own keys ─────────────────────────────────────────────────

  app.get("/auth/keys", async (request) => {
    const auth = ownSession(request);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const here = await sessionKey(tx, auth.sessionId);
      const { rows } = await tx.query<KeyRow>("SELECT * FROM sign_in_keys WHERE user_id = $1 ORDER BY created_at", [auth.principal.id]);
      return { items: rows.map((k) => keyView(k, here)), nextCursor: null };
    });
  });

  app.post("/auth/keys/new", own, async (request) => {
    const auth = ownSession(request);
    // A registration link is itself the permission.
    if (!auth.registering) await confirmAction(request, s, "add a key to your account");
    const { keys, app: hasApp } = await s.db.withTenant(auth.tenantId, async (tx) => ({
      keys: (await tx.query<KeyRow>("SELECT * FROM sign_in_keys WHERE user_id = $1", [auth.principal.id])).rows,
      app: (await tx.query<{ mfa_enabled: boolean }>("SELECT mfa_enabled FROM users WHERE id = $1", [auth.principal.id])).rows[0]?.mfa_enabled === true,
    }));
    if (keys.length >= MAX_KEYS) throw conflict("You have too many keys. Remove some you no longer use.");
    return {
      challenge: await s.keys.challenge({ purpose: "register", sessionId: auth.sessionId }),
      ...s.keys.site(),
      needsCodeApp: !hasApp,
      user: { id: s.keys.handle(auth.principal.id), name: `${auth.principal.displayName ?? auth.principal.email} (Command Center)` },
      have: keys.filter((k) => k.kind === "passkey").map((k) => k.credential_id),
    };
  });

  app.post("/auth/keys", own, async (request, reply) => {
    const auth = ownSession(request);
    const body = parse(NewKeyBody, request.body);
    if ((await s.keys.takeAsk(body.challenge, "register")).sessionId !== auth.sessionId) throw keyProblem("That took too long. Try again.");
    const site = s.keys.site();
    let made = { credentialId: "", synced: false, count: 0 };
    if (body.kind === "passkey") made = newPasskey(body, body.challenge, site);
    else {
      verifyOwn(body.publicKey, body.signature, "register", site.origin, body.challenge);
      made.credentialId = ownId(body.publicKey);
    }
    const name = body.name || (body.kind === "written" ? "Spare key" : browserName(request.headers["user-agent"]));
    const { view, expiresAt } = await s.db.withTenant(auth.tenantId, async (tx) => {
      const user = await s.auth.activeUser(tx, auth.principal.id);
      if (!user) throw unauthorized();
      if (body.kind !== "passkey" && !user.mfa_enabled) throw conflict("Set up your authenticator app first: this kind of key needs its codes");
      if (body.kind === "written") {
        // One at a time: a new one replaces what was printed before.
        const old = await tx.query<{ id: string }>("SELECT id FROM sign_in_keys WHERE user_id = $1 AND kind = 'written'", [user.id]);
        for (const k of old.rows) await dropKey(tx, k.id, auth.sessionId);
      }
      const { rows } = await tx.query<KeyRow>(
        `INSERT INTO sign_in_keys (tenant_id, user_id, kind, name, credential_id, public_key, sign_count, synced, last_used_at, last_ip)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $9 THEN now() END, $10) RETURNING *`,
        [auth.tenantId, user.id, body.kind, name, made.credentialId, body.publicKey, made.count, made.synced, auth.registering === true, auth.registering ? request.ip : null],
      );
      const key = rows[0]!;
      const until = auth.registering ? await s.auth.finishSetup(tx, auth.sessionId, key.id) : null;
      await recordAudit(tx, request, { action: "auth.key_added", targetKind: "sign_in_key", targetId: key.id, details: { name: key.name, kind: key.kind } });
      return { view: keyView(key, auth.registering ? key.id : await sessionKey(tx, auth.sessionId)), expiresAt: until };
    });
    // The registration session just became an ordinary one: its cookie must last as long.
    const cookie = request.cookies[SESSION_COOKIE];
    if (expiresAt && cookie) setSessionCookies(s, reply, { sessionId: auth.sessionId, cookieValue: cookie, expiresAt });
    return reply.status(201).send(view);
  });

  app.patch("/auth/keys/:id", own, async (request) => {
    const auth = ownSession(request);
    const { id } = parse(IdParam, request.params);
    const { name } = parse(z.object({ name: z.string().trim().min(1).max(80) }).strict(), request.body);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const { rows } = await tx.query<KeyRow>("UPDATE sign_in_keys SET name = $3 WHERE id = $1 AND user_id = $2 RETURNING *", [id, auth.principal.id, name]);
      if (!rows[0]) throw notFound("Key");
      await recordAudit(tx, request, { action: "auth.key_renamed", targetKind: "sign_in_key", targetId: id, details: { name } });
      return keyView(rows[0], await sessionKey(tx, auth.sessionId));
    });
  });

  app.delete("/auth/keys/:id", own, async (request, reply) => {
    const auth = ownSession(request);
    const { id } = parse(IdParam, request.params);
    const key = await s.db.withTenant(auth.tenantId, async (tx) => {
      const { rows } = await tx.query<KeyRow & { others: number; has_password: boolean }>(
        `SELECT k.*, (SELECT count(*)::int FROM sign_in_keys o WHERE o.user_id = k.user_id AND o.id <> k.id) AS others,
                EXISTS (SELECT 1 FROM user_credentials c WHERE c.user_id = k.user_id) AS has_password
           FROM sign_in_keys k WHERE k.id = $1 AND k.user_id = $2`,
        [id, auth.principal.id],
      );
      if (!rows[0]) throw notFound("Key");
      return rows[0];
    });
    if (!key.has_password && key.others === 0) throw conflict("This is the only way into your account. Add another key first.");
    await confirmAction(request, s, `remove the key “${key.name}”`);
    await s.db.withTenant(auth.tenantId, async (tx) => {
      await dropKey(tx, id, auth.sessionId);
      await recordAudit(tx, request, { action: "auth.key_removed", targetKind: "sign_in_key", targetId: id, details: { name: key.name, kind: key.kind } });
    });
    return reply.status(204).send();
  });

  // ─── Registration links ──────────────────────────────────────────────────

  // POST /auth/links — a link, shown as a QR code, to register another device of your own.
  app.post("/auth/links", own, async (request) => {
    const auth = ownSession(request);
    if (auth.registering) throw forbidden("Create your key first");
    await confirmAction(request, s, "add another device to your account");
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const url = await s.keys.makeLink(tx, { id: auth.principal.id, tenantId: auth.tenantId }, "device", auth.principal.id);
      await recordAudit(tx, request, { action: "auth.link_created", targetKind: "user", targetId: auth.principal.id, details: { purpose: "device" } });
      return { url, minutes: DEVICE_MINUTES };
    });
  });

  // POST /auth/links/open — use up a registration link. The browser may then do one thing: register a key.
  app.post("/auth/links/open", open, async (request, reply) => {
    const body = parse(z.object({ token: z.string().min(1).max(100), browserKey: BrowserKey }), request.body);
    const browserKey = browserKeyOf(body.browserKey);
    let result: LoginSuccess | null = null;
    await s.keys.useLink(body.token, async (tx, user, purpose) => {
      result = await s.auth.openSession(tx, user, { method: "link", mfaVerified: false, setupOnly: true, browserKey }, clientInfo(request), { purpose });
    });
    if (!result) throw new HttpError(410, "link_expired", "This link has been used or has expired. Ask for a new one.");
    return signedIn(s, reply, result);
  });

  // ─── Opening a computer with a phone ─────────────────────────────────────
  //
  // The computer shows a code; the phone scans it, shows which computer is asking and from where,
  // and signs with its own key. The person types the number on the computer's screen into the
  // phone, so a code someone sent them is no use to the sender.

  app.post("/auth/phone", open, async (request) => {
    const body = parse(z.object({ confirm: z.string().max(64).default(""), browserKey: BrowserKey }), request.body);
    const computer = { ...clientInfo(request), browser: browserName(request.headers["user-agent"]) };
    if (!body.confirm) return s.keys.askPhone(computer, { purpose: "signin", browserKey: browserKeyOf(body.browserKey) });
    const auth = ownSession(request);
    const ask = await s.keys.lookAsk(body.confirm, "confirm");
    if (ask.sessionId !== auth.sessionId) throw keyProblem("That took too long. Try again.");
    return s.keys.askPhone(computer, { purpose: "confirm", browserKey: null, tenantId: auth.tenantId, userId: ask.userId, sessionId: ask.sessionId, digest: ask.digest, action: ask.action });
  });

  // GET /auth/phone/:id — for the phone: which computer is asking, for what, and something to sign.
  app.get("/auth/phone/:id", open, async (request) => {
    const { id } = parse(PairParam, request.params);
    const pair = await s.keys.phonePair(id);
    return {
      purpose: pair.purpose,
      action: pair.action ?? "",
      status: pair.status,
      browser: pair.browser,
      ip: pair.ip,
      sameNetwork: network(pair.ip) === network(request.ip),
      challenge: await s.keys.challenge({ purpose: "phone", pair: id }),
      ...s.keys.site(),
    };
  });

  app.post("/auth/phone/:id/approve", open, async (request) => {
    const { id } = parse(PairParam, request.params);
    const body = parse(PhoneAnswer, request.body);
    const pair = await s.keys.phonePair(id);
    if (pair.status !== "waiting" || (await s.keys.takeAsk(body.challenge, "phone")).pair !== id) throw keyProblem("That took too long. Try again.");
    if (await s.keys.tooManyNumbers(id)) throw new HttpError(410, "phone_code_expired", "Too many wrong numbers. Show a new code on the computer.");
    if (!safeEqual(body.number, pair.number)) throw keyProblem("That is not the number on the computer's screen");
    const { key, user } = await s.keys.identify(request, body.proof, body.challenge, "phone");
    await s.keys.needCode(request, key, user, body.code ?? "");
    if (pair.purpose === "confirm" && user.id !== pair.userId) throw keyProblem("This key belongs to someone else");
    await s.keys.answerPhone(id, { status: "approved", tenantId: user.tenant_id, userId: user.id, keyId: key.id });
    if (pair.purpose === "confirm") await s.keys.confirm(pair.sessionId!, pair.digest!, `${key.name} (phone)`);
    const client = clientInfo(request);
    await s.db.withTenant(user.tenant_id, (tx) =>
      writeAudit(
        tx,
        { tenantId: user.tenant_id, actorKind: "user", actorId: user.id, actorLabel: user.email, ...client },
        { action: "auth.phone_approved", targetKind: "user", targetId: user.id, details: { key: key.name, computer: pair.browser, computerIp: pair.ip, for: pair.action ?? "sign in" } },
      ),
    );
    return { approved: true, purpose: pair.purpose, browser: pair.browser };
  });

  app.post("/auth/phone/:id/refuse", open, async (request) => {
    const { id } = parse(PairParam, request.params);
    await s.keys.answerPhone(id, { status: "refused" });
    return { refused: true };
  });

  // POST /auth/phone/:id/collect — the computer asks whether the phone has answered. The first time it has, this signs the computer in.
  app.post("/auth/phone/:id/collect", { config: { ...open.config, rateLimit: limit("collect", 240) } }, async (request, reply) => {
    const { id } = parse(PairParam, request.params);
    const { secret } = parse(z.object({ secret: z.string().max(60) }), request.body);
    const pair = await s.keys.phonePair(id);
    if (!safeEqual(sha256Hex(secret), pair.secretHash)) throw forbidden("Not this computer's code");
    if (pair.status !== "approved") return { status: pair.status };
    if (!(await s.keys.dropPhone(id))) throw new HttpError(410, "phone_code_expired", "This code has expired. Show a new one on the computer.");
    if (pair.purpose === "confirm") return { status: "approved" };
    const result = await s.db.withTenant(pair.tenantId!, async (tx) => {
      const user = await s.auth.activeUser(tx, pair.userId!);
      const key = (await tx.query<KeyRow>("SELECT * FROM sign_in_keys WHERE id = $1", [pair.keyId])).rows[0];
      if (!user || !key) throw keyProblem("This key is not known here. It may have been removed.");
      return s.auth.openSession(tx, user, { method: "phone", mfaVerified: true, codeUsed: false, keyId: key.id, browserKey: pair.browserKey }, clientInfo(request), { key: key.name });
    });
    return { status: "approved", session: signedIn(s, reply, result) };
  });

  // ─── Doing without a password ────────────────────────────────────────────

  // POST /auth/password/off — take the password off your account, so there is none to steal. Only
  // once losing one device cannot lock its owner out.
  app.post("/auth/password/off", own, async (request, reply) => {
    const auth = ownSession(request);
    await s.db.withTenant(auth.tenantId, async (tx) => {
      const { rows } = await tx.query<{ has_password: boolean; keys: number; synced: boolean }>(
        `SELECT EXISTS (SELECT 1 FROM user_credentials WHERE user_id = $1) AS has_password,
                (SELECT count(*)::int FROM sign_in_keys WHERE user_id = $1) AS keys, EXISTS (SELECT 1 FROM sign_in_keys WHERE user_id = $1 AND synced) AS synced`,
        [auth.principal.id],
      );
      if (!rows[0]?.has_password) throw conflict("Your account has no password");
      if (rows[0].keys < 2 && !rows[0].synced) throw conflict("Add a second key first, so that losing one device does not lock you out");
    });
    await confirmAction(request, s, "switch off your password");
    await s.db.withTenant(auth.tenantId, async (tx) => {
      await tx.query("DELETE FROM user_credentials WHERE user_id = $1", [auth.principal.id]);
      await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'password_removed' WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL", [auth.principal.id, auth.sessionId]);
      await recordAudit(tx, request, { action: "auth.password_removed", targetKind: "user", targetId: auth.principal.id });
    });
    return reply.status(204).send();
  });

  // ─── Staying signed in ───────────────────────────────────────────────────

  const cookieSession = async (request: FastifyRequest) => {
    const cookie = request.cookies[SESSION_COOKIE];
    const auth = cookie ? await s.auth.authenticateSessionCookie(cookie, { allowStale: true }) : null;
    if (!auth?.sessionId) throw unauthorized("No valid session", "invalid_session");
    return auth as AuthContext & { sessionId: string };
  };

  app.get("/auth/renew", open, async (request) => {
    const auth = await cookieSession(request);
    return { sessionId: auth.sessionId, nonce: s.auth.renewalNonce(auth.sessionId) };
  });

  // POST /auth/renew — the browser signs to keep its session going; a copied cookie comes without that key.
  app.post("/auth/renew", open, async (request) => {
    const auth = await cookieSession(request);
    const body = parse(z.object({ nonce: z.string().min(1).max(120), signature: z.string().max(200).default("") }), request.body);
    await s.db.withTenant(auth.tenantId, (tx) => s.auth.renewSession(tx, auth.sessionId, body.nonce, body.signature));
    return { renewed: true };
  });
}

