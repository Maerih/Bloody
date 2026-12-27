import type { FastifyRequest } from "fastify";
import type { AppServices } from "../context.js";
import { HttpError } from "../http/errors.js";
import { requireAuth } from "./rbac.js";

/** How long a code covers dangerous actions. A key covers one action and nothing else. */
export const STEP_UP_MINUTES = 10;

/**
 * Dangerous actions (emergency response, approvals, role grants, API keys, password resets…) are
 * confirmed by the person with their key or a code, so a stolen session alone cannot do them.
 *
 * `action` finishes the sentence "You are about to …". The refusal says what can confirm it: the
 * web app asks, then sends the same request again. A key signs for that exact request (method,
 * address and content); a code from the authenticator app covers the next few minutes. How it was
 * confirmed goes in the audit trail next to the action.
 *
 * API keys are governed by their own scope and are not asked; people with neither a key nor an
 * app cannot be asked and pass (require two-step sign-in by policy to close that).
 */
export async function confirmAction(request: FastifyRequest, s: Pick<AppServices, "db" | "keys">, action: string): Promise<void> {
  const auth = requireAuth(request);
  if (auth.principal.kind !== "user" || !auth.sessionId) return;
  const { rows } = await s.db.withTenant(auth.tenantId, (tx) =>
    tx.query<{ mfa_enabled: boolean; has_passkey: boolean; recent: boolean }>(
      `SELECT u.mfa_enabled, coalesce(se.mfa_verified_at > now() - make_interval(mins => $2), false) AS recent,
              EXISTS (SELECT 1 FROM sign_in_keys k WHERE k.user_id = u.id AND k.kind = 'passkey') AS has_passkey
         FROM sessions se JOIN users u ON u.id = se.user_id WHERE se.id = $1`,
      [auth.sessionId, STEP_UP_MINUTES],
    ),
  );
  const row = rows[0];
  if (!row || (!row.mfa_enabled && !row.has_passkey)) return;
  const digest = s.keys.digest(request);
  const how = (await s.keys.takeConfirmation(auth.sessionId, digest)) ?? (row.recent ? "code" : null);
  if (how) {
    request.auditState.confirmedWith = how;
    return;
  }
  request.auditState.details = { ...(request.auditState.details ?? {}), stepUp: "required" };
  throw new HttpError(403, "mfa_step_up_required", "Confirm it is you to continue", {
    action,
    challenge: await s.keys.challenge({ purpose: "confirm", sessionId: auth.sessionId, userId: auth.principal.id, digest, action }),
    with: [...(row.has_passkey ? ["passkey"] : []), ...(row.mfa_enabled ? ["code"] : [])],
  });
}
