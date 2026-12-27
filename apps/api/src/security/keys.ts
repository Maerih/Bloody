import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { HttpError } from "../http/errors.js";

/**
 * The keys people sign in with, in place of an e-mail address and a password. Only the public
 * half is ever stored, so nothing in the database can be used to sign in.
 *
 *  - passkey: held by a phone or computer that checks a fingerprint, face or PIN (WebAuthn);
 *  - browser: made by the browser and kept inside it, where no page can read it out (Ed25519);
 *  - written: worked out in the browser from a key printed on paper (Ed25519).
 *
 * This module only does the checking: no database, no network. Kivuli uses the same formats
 * (its backend/app/keys.py), so one passkey can open both platforms.
 */

export type KeyKind = "passkey" | "browser" | "written";

const PRESENT = 0x01;
const VERIFIED = 0x04;
const CAN_SYNC = 0x08;
const SYNCED = 0x10;
const HAS_KEY = 0x40;
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");

/** The key, or the proof made with it, is not acceptable. The message can be shown to the person. */
export const keyProblem = (message: string) => new HttpError(400, "key_problem", message);

const incomplete = () => keyProblem("Your device sent an incomplete answer");

export const b64 = (data: Uint8Array): string => Buffer.from(data).toString("base64url");

export function unb64(text: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw keyProblem("Your browser sent something that is not a key");
  return Buffer.from(text, "base64url");
}

const sha256 = (data: Uint8Array | string): Buffer => createHash("sha256").update(data).digest();

/** A public key in the one format used throughout (SPKI, base64url). Only sound algorithms are accepted. */
export function loadPublic(encoded: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: unb64(encoded), format: "der", type: "spki" });
  } catch {
    throw keyProblem("Your browser sent something that is not a key");
  }
  const kind = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails;
  if (kind === "ed25519" || (kind === "ec" && details?.namedCurve === "prime256v1") || (kind === "rsa" && (details?.modulusLength ?? 0) >= 2048)) return key;
  throw keyProblem("This kind of key is not supported");
}

function check(key: KeyObject, signature: Buffer, message: Uint8Array): void {
  let ok = false;
  try {
    ok = verify(key.asymmetricKeyType === "ed25519" ? null : "sha256", message, key, signature);
  } catch {
    ok = false;
  }
  if (!ok) throw keyProblem("That key did not match");
}

// ─── Keys the browser makes itself ──────────────────────────────────────────

/** What a browser or written key is called: a digest of its public half, so the browser can work it out alone. */
export const ownId = (publicKey: string): string => b64(sha256(unb64(publicKey)));

/** What such a key signs. It names the site and the purpose, so a signature made for one is worthless for another. */
export const ownMessage = (purpose: string, origin: string, challenge: string): Buffer => Buffer.from(`sciat-key/1\n${purpose}\n${origin}\n${challenge}`, "utf8");

export function verifyOwn(publicKey: string, signature: string, purpose: string, origin: string, challenge: string): void {
  const key = loadPublic(publicKey);
  if (key.asymmetricKeyType !== "ed25519") throw keyProblem("This kind of key is not supported");
  check(key, unb64(signature), ownMessage(purpose, origin, challenge));
}

/** The browser a session was opened in signs to keep it going. A stolen cookie comes without that key. */
export function verifyRenewal(browserKey: string, signature: string, sessionId: string, nonce: string): void {
  const raw = unb64(browserKey);
  if (raw.length !== 32) throw keyProblem("That key did not match");
  const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI, raw]), format: "der", type: "spki" });
  check(key, unb64(signature), Buffer.from(`sciat-session/1\n${sessionId}\n${nonce}`, "utf8"));
}

// ─── Passkeys (WebAuthn) ────────────────────────────────────────────────────

export interface AuthenticatorData {
  count: number;
  synced: boolean;
  credentialId: string;
}

function checkClientData(raw: Buffer, kind: "webauthn.create" | "webauthn.get", challenge: string, origin: string): void {
  let said: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown; topOrigin?: unknown } | null;
  try {
    said = JSON.parse(raw.toString("utf8")) as typeof said;
  } catch {
    throw incomplete();
  }
  if (!said || typeof said !== "object") throw incomplete();
  if (said.type !== kind || said.challenge !== challenge) throw keyProblem("That answer was for another request. Try again.");
  // The browser, not the page, fills this in: it is what makes a look-alike site useless.
  if (said.origin !== origin || said.crossOrigin || said.topOrigin) throw keyProblem(`Open this page at ${origin} to use your key`);
}

function readAuthenticatorData(raw: Buffer, domain: string): AuthenticatorData {
  if (raw.length < 37) throw incomplete();
  const flags = raw[32]!;
  if (!raw.subarray(0, 32).equals(sha256(domain))) throw keyProblem("That key belongs to another site");
  if (!(flags & PRESENT) || !(flags & VERIFIED)) throw keyProblem("Your device did not check your fingerprint, face or PIN");
  if (flags & SYNCED && !(flags & CAN_SYNC)) throw incomplete();
  let credentialId = "";
  if (flags & HAS_KEY) {
    const size = raw.length >= 55 ? raw.readUInt16BE(53) : 0;
    if (size === 0 || size > 1023 || raw.length < 55 + size) throw incomplete();
    credentialId = b64(raw.subarray(55, 55 + size));
  }
  return { count: raw.readUInt32BE(33), synced: Boolean(flags & SYNCED), credentialId };
}

export interface Site {
  origin: string;
  domain: string;
}

/**
 * Check a passkey just made. No attestation is asked for (it would only name the phone's maker),
 * so the public key is taken from the signed-in browser that made it, exactly as trustworthy as
 * the rest of its answer.
 */
export function newPasskey(input: { clientData: string; authenticatorData: string; publicKey: string }, challenge: string, site: Site): AuthenticatorData {
  checkClientData(unb64(input.clientData), "webauthn.create", challenge, site.origin);
  const data = readAuthenticatorData(unb64(input.authenticatorData), site.domain);
  if (!data.credentialId) throw incomplete();
  loadPublic(input.publicKey);
  return data;
}

export function verifyPasskey(
  key: { publicKey: string; count: number },
  proof: { clientData: string; authenticatorData: string; signature: string },
  challenge: string,
  site: Site,
): AuthenticatorData {
  const clientData = unb64(proof.clientData);
  const raw = unb64(proof.authenticatorData);
  checkClientData(clientData, "webauthn.get", challenge, site.origin);
  const data = readAuthenticatorData(raw, site.domain);
  check(loadPublic(key.publicKey), unb64(proof.signature), Buffer.concat([raw, sha256(clientData)]));
  // Keys that count their uses always go up. One that does not has a twin somewhere. Synced keys stay at zero.
  if ((data.count > 0 || key.count > 0) && data.count <= key.count) {
    throw keyProblem("This key may have been copied, so it was refused. Ask an administrator for a new registration link.");
  }
  return data;
}

// ─── Names ──────────────────────────────────────────────────────────────────

const BROWSERS: ReadonlyArray<readonly [string, string]> = [
  ["Edg", "Edge"],
  ["OPR", "Opera"],
  ["SamsungBrowser", "Samsung Internet"],
  ["Firefox", "Firefox"],
  ["FxiOS", "Firefox"],
  ["CriOS", "Chrome"],
  ["Chromium", "Chromium"],
  ["Chrome", "Chrome"],
  ["Safari", "Safari"],
];
const SYSTEMS: ReadonlyArray<readonly [string, string]> = [
  ["iPhone", "iPhone"],
  ["iPad", "iPad"],
  ["Android", "Android"],
  ["Windows", "Windows"],
  ["Mac OS X", "Mac"],
  ["CrOS", "ChromeOS"],
  ["Linux", "Linux"],
];

/** "Firefox on Linux": enough for someone to recognise their own device in a list. */
export function browserName(userAgent: string | null | undefined): string {
  const ua = userAgent ?? "";
  const browser = BROWSERS.find(([mark]) => ua.includes(`${mark}/`))?.[1];
  const system = SYSTEMS.find(([mark]) => ua.includes(mark))?.[1];
  return [browser, system].filter(Boolean).join(" on ") || "Unknown browser";
}
