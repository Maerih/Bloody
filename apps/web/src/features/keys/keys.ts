/**
 * Keys are made and kept here, in the browser. Only signatures ever leave it; the server holds the public half, which can
 * recognise a key and nothing more. The server's side of this is apps/api/src/security/keys.ts, and Kivuli uses the same
 * formats, so one passkey can open both platforms.
 */

const words = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;

export function b64(data: ArrayBuffer | Bytes): string {
  let text = "";
  for (const byte of new Uint8Array(data)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64(text: string): Bytes {
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

/** Something that signs without showing its secret. */
export interface Signer { id: string; publicKey: string; sign: (message: Bytes) => Promise<string> }
/** A key this browser keeps, and whose account it opens. */
export interface HeldKey extends Signer { person: string }
/** What a key answers to a challenge. */
export interface Proof { id: string; signature: string; clientData?: string; authenticatorData?: string }
/** What the server asks a key to sign, and where it says it lives. */
export interface Ask { challenge: string; origin: string; domain: string; passkeys: boolean }

const ED25519 = { name: "Ed25519" };
const signerOf = (id: string, publicKey: string, key: CryptoKey): Signer => ({ id, publicKey, sign: async (message) => b64(await crypto.subtle.sign(ED25519, key, message)) });
const idOf = async (publicKey: Bytes) => b64(await crypto.subtle.digest("SHA-256", publicKey));

function here(ask: Ask) {
  if (ask.origin !== window.location.origin) throw new Error(`Your key works only at ${ask.origin}. Open the page there.`);
}

export async function prove(signer: Signer, purpose: string, ask: Ask): Promise<Proof> {
  here(ask);
  return { id: signer.id, signature: await signer.sign(words.encode(`sciat-key/1\n${purpose}\n${ask.origin}\n${ask.challenge}`)) };
}

// --- keys kept by this browser -----------------------------------------------------------------------------------------

interface Row { id: string; publicKey: string; key: CryptoKey; person: string }

/** IndexedDB can hold a key that no script, ours included, is able to read out. */
async function store<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const open = indexedDB.open("sciat-keys", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys", { keyPath: "id" });
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction("keys", mode);
      const request = run(tx.objectStore("keys"));
      tx.oncomplete = () => resolve(request.result);
      tx.onerror = tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function make(): Promise<{ publicKey: string; raw: string; id: string; key: CryptoKey }> {
  const pair = (await crypto.subtle.generateKey(ED25519, false, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  return { publicKey: b64(spki), raw: b64(await crypto.subtle.exportKey("raw", pair.publicKey)), id: await idOf(spki), key: pair.privateKey };
}

/** Whether this browser can make and keep a key. It cannot over plain http, in some private windows, or when very old. */
export async function canKeepKeys(): Promise<boolean> {
  try {
    if (!window.isSecureContext) return false;
    const { key } = await make();
    await store("readwrite", (s) => s.put({ id: "try", key }));
    await store("readwrite", (s) => s.delete("try"));
    return true;
  } catch {
    return false;
  }
}

export async function heldKeys(): Promise<HeldKey[]> {
  try {
    const rows = await store<Row[]>("readonly", (s) => s.getAll());
    return rows.filter((r) => r.person !== undefined).map((r) => ({ ...signerOf(r.id, r.publicKey, r.key), person: r.person }));
  } catch {
    return [];
  }
}

/** Make a key for ``person`` and let ``register`` tell the server about it. It is kept only once the server knows it. */
export async function makeBrowserKey(person: string, register: (signer: Signer) => Promise<void>): Promise<HeldKey> {
  const { id, publicKey, key } = await make();
  const signer = signerOf(id, publicKey, key);
  await register(signer);
  await store("readwrite", (s) => s.put({ id, publicKey, key, person } satisfies Row));
  // Ask the browser not to clear it when space runs low. Firefox would show a question about it, so it is left alone.
  if (!navigator.userAgent.includes("Firefox")) navigator.storage?.persist?.().catch(() => undefined);
  return { ...signer, person };
}

export const forgetKey = (id: string) => store("readwrite", (s) => s.delete(id)).catch(() => undefined);

// --- staying signed in -------------------------------------------------------------------------------------------------

interface SessionRow { id: "session"; raw: string; key: CryptoKey }

/** The public half of the key that ties a session to this browser: a copied cookie cannot be renewed without the other half. */
export async function sessionTie(): Promise<string> {
  try {
    const kept = await store<SessionRow | undefined>("readonly", (s) => s.get("session"));
    if (kept) return kept.raw;
    const { raw, key } = await make();
    await store("readwrite", (s) => s.put({ id: "session", raw, key } satisfies SessionRow));
    return raw;
  } catch {
    return ""; // this browser cannot keep keys: the session works, but is not tied to it
  }
}

export async function signRenewal(session: string, nonce: string): Promise<string> {
  const kept = await store<SessionRow | undefined>("readonly", (s) => s.get("session"));
  return kept ? b64(await crypto.subtle.sign(ED25519, kept.key, words.encode(`sciat-session/1\n${session}\n${nonce}`))) : "";
}

// --- the written key ---------------------------------------------------------------------------------------------------

const LETTERS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // no I, L, O or U, so nothing can be misread
const checksum = async (secret: Bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", secret))[0]!;

/** Eight groups of four letters: 152 random bits, and a last few that catch a typing mistake. */
export async function newWrittenKey(): Promise<string> {
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes.subarray(0, 19));
  bytes[19] = await checksum(bytes.slice(0, 19));
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  return bits.match(/.{5}/g)!.map((five) => LETTERS[parseInt(five, 2)]!).join("").match(/.{4}/g)!.join("-");
}

export async function readWrittenKey(typed: string): Promise<Signer> {
  const text = typed.toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1").replace(/[^0-9A-Z]/g, "");
  const wrong = new Error("That is not a complete key. Check it against your copy: eight groups of four.");
  if (text.length !== 32 || [...text].some((c) => !LETTERS.includes(c))) throw wrong;
  const bits = [...text].map((c) => LETTERS.indexOf(c).toString(2).padStart(5, "0")).join("");
  const bytes = Uint8Array.from(bits.match(/.{8}/g)!, (eight) => parseInt(eight, 2));
  const secret = bytes.slice(0, 19);
  if ((await checksum(secret)) !== bytes[19]) throw wrong;

  // The same letters always lead to the same signing key, on any computer.
  const root = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: words.encode("sciat-written-key/1"), info: words.encode("ed25519") }, root, 256));
  const pkcs8 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...seed]);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, ED25519, true, ["sign"]);
  const point = unb64((await crypto.subtle.exportKey("jwk", key)).x!);
  const spki = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, ...point]);
  return signerOf(await idOf(spki), b64(spki), key);
}

// --- passkeys: keys held by the phone or computer itself ---------------------------------------------------------------

/** Browsers refuse passkeys over plain http and at a bare address. */
export const passkeysHere = () => typeof window !== "undefined" && window.isSecureContext && "PublicKeyCredential" in window && !/^([\d.]+|\[.*\])$/.test(window.location.hostname);

/** Whether this device checks a fingerprint, face or PIN by itself. */
export async function deviceChecksOwner(): Promise<boolean> {
  try {
    return passkeysHere() && (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
  } catch {
    return false;
  }
}

function explain(err: unknown): never {
  const name = err instanceof DOMException ? err.name : "";
  if (name === "NotAllowedError" || name === "AbortError") throw new Error("No key was used. Try again, or choose another way.");
  if (name === "InvalidStateError") throw new Error("This device already has a key for your account.");
  if (name === "NotSupportedError" || name === "SecurityError") throw new Error("This browser cannot use that key here. Choose another way.");
  throw err;
}

export interface NewKey extends Ask { needsCodeApp: boolean; user: { id: string; name: string }; have: string[] }

export async function makePasskey(ask: NewKey) {
  here(ask);
  const made = (await navigator.credentials.create({
    publicKey: {
      challenge: unb64(ask.challenge),
      rp: { id: ask.domain, name: "SCIAT AFRICA" },
      user: { id: unb64(ask.user.id), name: ask.user.name, displayName: ask.user.name },
      pubKeyCredParams: [-7, -8, -257].map((alg) => ({ type: "public-key" as const, alg })),
      excludeCredentials: ask.have.map((id) => ({ type: "public-key" as const, id: unb64(id) })),
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none",
      timeout: 120_000,
    },
  }).catch(explain)) as PublicKeyCredential;
  const answer = made.response as AuthenticatorAttestationResponse;
  const publicKey = answer.getPublicKey();
  if (!publicKey) throw new Error("This device makes a kind of key that is not supported. Choose another way.");
  return { publicKey: b64(publicKey), clientData: b64(answer.clientDataJSON), authenticatorData: b64(answer.getAuthenticatorData()) };
}

export async function provePasskey(ask: Ask): Promise<Proof> {
  here(ask);
  const used = (await navigator.credentials
    .get({ publicKey: { challenge: unb64(ask.challenge), rpId: ask.domain, userVerification: "required", timeout: 120_000 } })
    .catch(explain)) as PublicKeyCredential;
  const answer = used.response as AuthenticatorAssertionResponse;
  return { id: b64(used.rawId), signature: b64(answer.signature), clientData: b64(answer.clientDataJSON), authenticatorData: b64(answer.authenticatorData) };
}
