import { randomInt } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { AppConfig } from "../config.js";
import type { Database, Queryable } from "../db/pool.js";
import { HttpError } from "../http/errors.js";
import { randomToken, sha256Hex } from "../security/crypto.js";
import { b64, keyProblem, unb64, verifyOwn, verifyPasskey, type KeyKind } from "../security/keys.js";
import type { AuthService, ClientInfo, UserRow } from "./service.js";

/** What a key answers to a challenge. The last two come from passkeys only. */
export interface Proof {
  id: string;
  signature: string;
  clientData: string;
  authenticatorData: string;
}

export interface KeyRow {
  id: string;
  tenant_id: string;
  user_id: string;
  kind: KeyKind;
  name: string;
  credential_id: string;
  public_key: string;
  sign_count: number;
  synced: boolean;
  last_used_at: string | null;
  last_ip: string | null;
  created_at: string;
}

/** What a challenge was handed out for, and what it may be used for. */
export type Ask =
  | { purpose: "signin" }
  | { purpose: "register"; sessionId: string }
  | { purpose: "confirm"; sessionId: string; userId: string; digest: string; action: string }
  | { purpose: "phone"; pair: string };

/** A computer waiting for a phone to answer for it. */
export interface PhonePair {
  purpose: "signin" | "confirm";
  status: "waiting" | "approved" | "refused";
  secretHash: string;
  number: string;
  ip: string | null;
  browser: string;
  browserKey: string | null;
  /** Set for a confirmation, and once the phone has approved a sign-in. */
  tenantId?: string;
  userId?: string;
  keyId?: string;
  sessionId?: string;
  digest?: string;
  action?: string;
}

const CHALLENGE_SECONDS = 300;
/** Between being asked and the action being sent again. */
const CONFIRM_SECONDS = 120;
export const PHONE_SECONDS = 180;
const MAX_CODE_FAILURES = 5;
const CODE_LOCK_SECONDS = 15 * 60;
export const INVITE_HOURS = 24;
export const DEVICE_MINUTES = 10;

/**
 * Keys: what they are asked to sign, whose they are, and the notes that connect a question with
 * its answer (challenges, confirmations, phone codes). Notes are used once and expire by
 * themselves; they live in the database so that every API replica sees them.
 */
export class KeyService {
  readonly origin: string;
  /** The domain passkeys belong to. Changing it later voids every passkey. */
  readonly domain: string;

  constructor(
    private readonly db: Database,
    private readonly auth: AuthService,
    private readonly config: AppConfig,
  ) {
    const url = new URL(config.http.publicUrl);
    this.origin = url.origin;
    this.domain = config.auth.passkeyDomain ?? url.hostname;
  }

  /** Browsers refuse passkeys for a bare address and over plain HTTP, except on this computer itself. */
  get passkeysPossible(): boolean {
    return this.domain === "localhost" || (this.origin.startsWith("https://") && !/^([\d.]+|\[.*\])$/.test(this.domain));
  }

  site() {
    return { origin: this.origin, domain: this.domain, passkeys: this.passkeysPossible };
  }

  // ─── One-time notes ──────────────────────────────────────────────────────

  private async put(id: string, note: unknown, seconds: number): Promise<void> {
    await this.db.withoutTenant(async (tx) => {
      await tx.query("DELETE FROM sign_in_notes WHERE id IN (SELECT id FROM sign_in_notes WHERE expires_at < now() ORDER BY expires_at LIMIT 200 FOR UPDATE SKIP LOCKED)");
      await tx.query(
        `INSERT INTO sign_in_notes (id, note, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note, expires_at = EXCLUDED.expires_at`,
        [id, JSON.stringify(note), seconds],
      );
    });
  }

  private async look<T>(id: string): Promise<T | null> {
    const { rows } = await this.db.withoutTenant((tx) => tx.query<{ note: T }>("SELECT note FROM sign_in_notes WHERE id = $1 AND expires_at > now()", [id]));
    return rows[0]?.note ?? null;
  }

  private async take<T>(id: string): Promise<T | null> {
    const { rows } = await this.db.withoutTenant((tx) => tx.query<{ note: T; live: boolean }>("DELETE FROM sign_in_notes WHERE id = $1 RETURNING note, expires_at > now() AS live", [id]));
    return rows[0]?.live ? rows[0].note : null;
  }

  /** Count one more try under `name` and say whether that is too many. */
  private async tooMany(name: string, limit: number, seconds: number): Promise<boolean> {
    const { rows } = await this.db.withoutTenant((tx) =>
      tx.query<{ n: number }>(
        `INSERT INTO sign_in_notes AS s (id, note, expires_at) VALUES ($1, '{"n":1}', now() + make_interval(secs => $2))
         ON CONFLICT (id) DO UPDATE SET
           note = CASE WHEN s.expires_at > now() THEN jsonb_build_object('n', (s.note ->> 'n')::int + 1) ELSE EXCLUDED.note END,
           expires_at = CASE WHEN s.expires_at > now() THEN s.expires_at ELSE EXCLUDED.expires_at END
         RETURNING (note ->> 'n')::int AS n`,
        [`tries:${name}`, seconds],
      ),
    );
    return (rows[0]?.n ?? 0) > limit;
  }

  private async forget(id: string): Promise<boolean> {
    const res = await this.db.withoutTenant((tx) => tx.query("DELETE FROM sign_in_notes WHERE id = $1", [id]));
    return (res.rowCount ?? 0) > 0;
  }

  /** Something new for a key to sign. It works once, for one purpose, for five minutes. */
  async challenge(ask: Ask): Promise<string> {
    const value = randomToken(32);
    await this.put(`ask:${value}`, ask, CHALLENGE_SECONDS);
    return value;
  }

  async takeAsk<P extends Ask["purpose"]>(challenge: string, purpose: P): Promise<Extract<Ask, { purpose: P }>> {
    return this.expect(await this.take<Ask>(`ask:${challenge}`), purpose);
  }

  /** Read a challenge without using it up. */
  async lookAsk<P extends Ask["purpose"]>(challenge: string, purpose: P): Promise<Extract<Ask, { purpose: P }>> {
    return this.expect(await this.look<Ask>(`ask:${challenge}`), purpose);
  }

  private expect<P extends Ask["purpose"]>(ask: Ask | null, purpose: P): Extract<Ask, { purpose: P }> {
    if (ask?.purpose !== purpose) throw keyProblem("That took too long. Try again.");
    return ask as Extract<Ask, { purpose: P }>;
  }

  // ─── Whose key answered ──────────────────────────────────────────────────

  /**
   * The key that made this proof and the person it belongs to. The caller has already used up the
   * challenge. A key names its owner by itself, so nobody types an e-mail address.
   */
  async identify(request: FastifyRequest, proof: Proof, challenge: string, purpose: "signin" | "confirm" | "phone"): Promise<{ key: KeyRow; user: UserRow }> {
    const unknown = () => keyProblem("This key is not known here. It may have been removed.");
    const found = await this.auth.lookup("sign_in_key", proof.id);
    if (!found) throw unknown();
    // Attribute a refused attempt to the tenant whose key was tried.
    Object.assign(request.auditState, { tenantId: found.tenantId, action: purpose === "confirm" ? "auth.key_confirm" : "auth.login", targetKind: "sign_in_key", targetId: found.subjectId });
    return this.db.withTenant(found.tenantId, async (tx) => {
      const key = (await tx.query<KeyRow>("SELECT * FROM sign_in_keys WHERE id = $1 FOR UPDATE", [found.subjectId])).rows[0];
      const user = key ? await this.auth.activeUser(tx, key.user_id) : null;
      if (!key || !user) throw unknown();
      request.auditState.actorLabel = user.email;
      if (key.kind === "passkey") {
        const data = verifyPasskey({ publicKey: key.public_key, count: key.sign_count }, proof, challenge, { origin: this.origin, domain: this.domain });
        key.sign_count = data.count;
        key.synced = data.synced;
      } else {
        verifyOwn(key.public_key, proof.signature, purpose, this.origin, challenge);
      }
      await tx.query("UPDATE sign_in_keys SET sign_count = $2, synced = $3, last_used_at = now(), last_ip = $4 WHERE id = $1", [key.id, key.sign_count, key.synced, request.ip ?? null]);
      return { key, user };
    });
  }

  /** A browser or written key is one factor. The code from the person's phone is the other. */
  async needCode(request: FastifyRequest, key: KeyRow, user: UserRow, code: string): Promise<void> {
    if (key.kind === "passkey") return;
    if (!user.mfa_enabled) throw keyProblem("This key needs codes from your authenticator app, and none is set up. Ask an administrator for a registration link.");
    if (await this.tooMany(`code:${user.id}`, MAX_CODE_FAILURES, CODE_LOCK_SECONDS)) throw new HttpError(423, "too_many_codes", "Too many wrong codes. Try again in 15 minutes.");
    if (!(await this.db.withTenant(key.tenant_id, (tx) => this.auth.consumeCode(tx, key.tenant_id, user.id, code)))) {
      request.auditState.details = { reason: "bad_code", key: key.name };
      throw new HttpError(400, "invalid_mfa_code", "That code is not correct");
    }
    await this.forget(`tries:code:${user.id}`);
  }

  // ─── Confirming one exact action ─────────────────────────────────────────

  /** Names this exact request, so a confirmation given for it covers nothing else. */
  digest(request: FastifyRequest): string {
    return sha256Hex(`${request.method}\n${request.url}\n${JSON.stringify(request.body ?? null)}`);
  }

  async confirm(sessionId: string, digest: string, how: string): Promise<void> {
    await this.put(`ok:${sessionId}:${digest}`, { how: how.slice(0, 160) }, CONFIRM_SECONDS);
  }

  /** How this exact request was confirmed, once. */
  async takeConfirmation(sessionId: string, digest: string): Promise<string | null> {
    return (await this.take<{ how: string }>(`ok:${sessionId}:${digest}`))?.how ?? null;
  }

  // ─── Registration links ──────────────────────────────────────────────────

  /** A one-time address where someone registers a key. The secret sits after the #, which browsers never send to a server. */
  async makeLink(tx: Queryable, user: { id: string; tenantId: string }, purpose: "invite" | "device", createdBy: string | null): Promise<string> {
    const token = randomToken(32);
    // Only the newest link works.
    await tx.query("DELETE FROM sign_in_links WHERE user_id = $1", [user.id]);
    await tx.query("INSERT INTO sign_in_links (tenant_id, user_id, token_hash, purpose, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $6))", [
      user.tenantId,
      user.id,
      sha256Hex(token),
      purpose,
      createdBy,
      purpose === "invite" ? INVITE_HOURS * 60 : DEVICE_MINUTES,
    ]);
    return `${this.config.http.publicUrl.replace(/\/+$/, "")}/register#${token}`;
  }

  /** They lost everything: forget their keys, code app and password, and sign them out everywhere. */
  async resetSignIn(tx: Queryable, userId: string): Promise<void> {
    await tx.query("UPDATE sessions SET revoked_at = now(), revoked_reason = 'sign_in_reset' WHERE user_id = $1 AND revoked_at IS NULL", [userId]);
    await tx.query("DELETE FROM sign_in_keys WHERE user_id = $1", [userId]);
    await tx.query("DELETE FROM mfa_totp WHERE user_id = $1", [userId]);
    await tx.query("DELETE FROM user_credentials WHERE user_id = $1", [userId]);
    await tx.query("UPDATE users SET mfa_enabled = false, failed_login_count = 0, locked_until = NULL WHERE id = $1", [userId]);
  }

  /** Use up a registration link; the caller opens the session in the same transaction. Null when it no longer works. */
  async useLink(token: string, open: (tx: Queryable, user: UserRow, purpose: "invite" | "device") => Promise<void>): Promise<string | null> {
    const hash = sha256Hex(token);
    const found = await this.auth.lookup("sign_in_link", hash);
    if (!found) return null;
    return this.db.withTenant(found.tenantId, async (tx) => {
      const { rows } = await tx.query<{ user_id: string; purpose: "invite" | "device" }>(
        "UPDATE sign_in_links SET used_at = now() WHERE id = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id, purpose",
        [found.subjectId],
      );
      const link = rows[0];
      if (!link) return null;
      // Opening the link an administrator sent is what makes an invited person active.
      if (link.purpose === "invite") await tx.query("UPDATE users SET status = 'active' WHERE id = $1 AND status = 'invited'", [link.user_id]);
      const user = await this.auth.activeUser(tx, link.user_id);
      if (!user) return null;
      await open(tx, user, link.purpose);
      return found.tenantId;
    });
  }

  // ─── A phone opening a computer ──────────────────────────────────────────

  async askPhone(client: ClientInfo & { browser: string }, about: Pick<PhonePair, "purpose" | "browserKey"> & Partial<PhonePair>): Promise<{ id: string; secret: string; number: string; url: string; seconds: number }> {
    const id = randomToken(16);
    const secret = randomToken(24);
    const number = String(randomInt(10, 100));
    await this.put(`phone:${id}`, { ...about, status: "waiting", secretHash: sha256Hex(secret), number, ip: client.ip, browser: client.browser } satisfies PhonePair, PHONE_SECONDS);
    return { id, secret, number, url: `${this.config.http.publicUrl.replace(/\/+$/, "")}/phone#${id}`, seconds: PHONE_SECONDS };
  }

  async phonePair(id: string): Promise<PhonePair> {
    const pair = await this.look<PhonePair>(`phone:${id}`);
    if (!pair) throw new HttpError(410, "phone_code_expired", "This code has expired. Show a new one on the computer.");
    return pair;
  }

  /** Record the phone's answer, only while the computer is still waiting for one. */
  async answerPhone(id: string, answer: Partial<PhonePair>): Promise<void> {
    const res = await this.db.withoutTenant((tx) =>
      tx.query("UPDATE sign_in_notes SET note = note || $2::jsonb WHERE id = $1 AND expires_at > now() AND note ->> 'status' = 'waiting'", [`phone:${id}`, JSON.stringify(answer)]),
    );
    if ((res.rowCount ?? 0) === 0) throw new HttpError(410, "phone_code_expired", "This code has expired. Show a new one on the computer.");
  }

  async tooManyNumbers(id: string): Promise<boolean> {
    if (!(await this.tooMany(`phone:${id}`, 3, PHONE_SECONDS))) return false;
    await this.dropPhone(id);
    return true;
  }

  /** True for the one caller that ends the pairing. */
  dropPhone = (id: string): Promise<boolean> => this.forget(`phone:${id}`);

  // ─── Handles ─────────────────────────────────────────────────────────────

  /** What a phone files this account's passkey under. It says nothing about the person. */
  handle(userId: string): string {
    return b64(Buffer.from(sha256Hex(`${this.origin}|${userId}`), "hex"));
  }
}

/** A session key sent by a browser: 32 bytes, or nothing. */
export function browserKeyOf(value: string | undefined): string | null {
  if (!value) return null;
  if (unb64(value).length !== 32 || value.length !== 43) throw keyProblem("Your browser sent something that is not a key");
  return value;
}
