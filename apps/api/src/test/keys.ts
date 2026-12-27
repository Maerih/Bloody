/** Keys for tests: what a browser and a phone do, with Node's crypto in place of theirs. */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { b64, ownId, ownMessage } from "../security/keys.js";

const spki = (key: KeyObject) => b64(key.export({ type: "spki", format: "der" }));
const sha256 = (data: Uint8Array | string) => createHash("sha256").update(data).digest();

/** A key a browser keeps, or one written on paper. */
export function browserKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = spki(publicKey);
  return {
    id: ownId(pub),
    publicKey: pub,
    /** The 32 bytes a session is tied to. */
    raw: b64(publicKey.export({ type: "spki", format: "der" }).subarray(12)),
    sign: (purpose: string, origin: string, challenge: string) => b64(sign(null, ownMessage(purpose, origin, challenge), privateKey)),
    signRaw: (message: string) => b64(sign(null, Buffer.from(message, "utf8"), privateKey)),
    prove(purpose: string, ask: { origin: string; challenge: string }) {
      return { id: this.id, signature: this.sign(purpose, ask.origin, ask.challenge) };
    },
  };
}

const CLIENT = (type: string, challenge: string, origin: string, more: object = {}) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false, ...more }), "utf8");

/** A phone that checks a fingerprint (WebAuthn, ES256 unless told otherwise). */
export function phoneKey(opts: { synced?: boolean; kind?: "ec" | "rsa" | "ed25519" } = {}) {
  const kind = opts.kind ?? "ec";
  const { publicKey, privateKey } =
    kind === "ec" ? generateKeyPairSync("ec", { namedCurve: "prime256v1" }) : kind === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : generateKeyPairSync("ed25519");
  const credential = randomBytes(32);
  let count = 0;
  const data = (domain: string, flags: number, extra: Buffer = Buffer.alloc(0)) => {
    const head = Buffer.alloc(5);
    head[0] = flags | (opts.synced ? 0x18 : 0);
    head.writeUInt32BE(opts.synced ? 0 : count, 1);
    return Buffer.concat([sha256(domain), head, extra]);
  };
  return {
    id: b64(credential),
    publicKey: spki(publicKey),
    set count(n: number) {
      count = n;
    },
    make(ask: { origin: string; domain: string; challenge: string }) {
      const size = Buffer.alloc(2);
      size.writeUInt16BE(credential.length);
      return {
        publicKey: spki(publicKey),
        clientData: b64(CLIENT("webauthn.create", ask.challenge, ask.origin)),
        authenticatorData: b64(data(ask.domain, 0x45, Buffer.concat([Buffer.alloc(16), size, credential, Buffer.from([0xa0])]))),
      };
    },
    use(ask: { origin: string; domain: string; challenge: string }, wrong: { flags?: number; type?: string; client?: object } = {}) {
      count += 1;
      const client = CLIENT(wrong.type ?? "webauthn.get", ask.challenge, ask.origin, wrong.client);
      const raw = data(ask.domain, wrong.flags ?? 0x05);
      const message = Buffer.concat([raw, sha256(client)]);
      return { id: b64(credential), signature: b64(sign(kind === "ed25519" ? null : "sha256", message, privateKey)), clientData: b64(client), authenticatorData: b64(raw) };
    },
  };
}
