import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { browserKey, phoneKey } from "../test/keys.js";
import { b64, browserName, loadPublic, newPasskey, ownId, ownMessage, unb64, verifyOwn, verifyPasskey, verifyRenewal } from "./keys.js";

const ORIGIN = "https://bloody.example.test";
const SITE = { origin: ORIGIN, domain: "example.test" };
const ASK = { ...SITE, challenge: "c".repeat(43) };

describe("keys a browser keeps", () => {
  it("signs for one site, one purpose and one challenge", () => {
    const key = browserKey();
    const signature = key.sign("signin", ORIGIN, "abc");
    verifyOwn(key.publicKey, signature, "signin", ORIGIN, "abc");
    for (const [purpose, origin, challenge] of [["register", ORIGIN, "abc"], ["signin", "https://bloody.example.evil", "abc"], ["signin", ORIGIN, "abd"]] as const) {
      expect(() => verifyOwn(key.publicKey, signature, purpose, origin, challenge)).toThrow("did not match");
    }
    expect(() => verifyOwn(browserKey().publicKey, signature, "signin", ORIGIN, "abc")).toThrow("did not match");
    expect(ownMessage("signin", ORIGIN, "abc").toString()).toBe(`sciat-key/1\nsignin\n${ORIGIN}\nabc`);
    expect(ownId(key.publicKey)).toHaveLength(43);
  });

  it("matches what Kivuli and its browser code make of the same key", () => {
    // Made by Kivuli's backend/app/keys.py from the seed bytes 0..31.
    const publicKey = "MCowBQYDK2VwAyEAA6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
    expect(ownId(publicKey)).toBe("oFCDfYUHBYLM9zlLCYiEfMMSy4glm4lImfbyOc8XkaU");
    verifyOwn(publicKey, "pzpnTTq7IlpjdjitwMKdiMvQxy_tNU1XNrdcxJWuCvpRZPvRNySiyOyvVuwYQb_hBjoy4_37nTNtskDaCDjRAA", "signin", "https://kivuli.example.test", "challenge");
    verifyRenewal(b64(unb64(publicKey).subarray(12)), "fQIAdz1yrcqugn0Q1hBUw-BpZioLvuieKC5P644eTr268MpOkkugAISJ6Zwnw9fk9bt8S5pq2Kr0LeELQFeNBQ", "session", "1.nonce");
  });

  it("renews a session only for the browser it was opened in", () => {
    const key = browserKey();
    const signature = key.signRaw("sciat-session/1\nabc\n12.mac");
    verifyRenewal(key.raw, signature, "abc", "12.mac");
    expect(() => verifyRenewal(key.raw, signature, "abd", "12.mac")).toThrow();
    expect(() => verifyRenewal(browserKey().raw, signature, "abc", "12.mac")).toThrow();
    expect(() => verifyRenewal("AAAA", signature, "abc", "12.mac")).toThrow();
  });
});

describe("passkeys", () => {
  it.each(["ec", "rsa", "ed25519"] as const)("accepts a %s key and refuses anything else about it", (kind) => {
    const phone = phoneKey({ kind });
    const made = newPasskey(phone.make(ASK), ASK.challenge, SITE);
    expect(made).toMatchObject({ credentialId: phone.id, synced: false });
    const key = { publicKey: phone.publicKey, count: made.count };
    expect(verifyPasskey(key, phone.use(ASK), ASK.challenge, SITE).count).toBe(1);
    expect(() => verifyPasskey({ publicKey: phoneKey({ kind }).publicKey, count: 0 }, phone.use(ASK), ASK.challenge, SITE)).toThrow("did not match");
  });

  it("is useless to a look-alike site, in a frame, or for another request", () => {
    const phone = phoneKey();
    const key = { publicKey: phone.publicKey, count: 0 };
    const use = (ask: Partial<typeof ASK>, wrong = {}) => () => verifyPasskey(key, phone.use({ ...ASK, ...ask }, wrong), ASK.challenge, SITE);
    expect(use({ origin: "https://bloody.example.evil" })).toThrow(`Open this page at ${ORIGIN}`);
    expect(use({ domain: "example.evil" })).toThrow("another site");
    expect(use({ challenge: "other" })).toThrow("another request");
    expect(use({}, { type: "webauthn.create" })).toThrow("another request");
    expect(use({}, { client: { crossOrigin: true } })).toThrow("Open this page");
    expect(use({}, { client: { topOrigin: "https://evil.test" } })).toThrow("Open this page");
  });

  it("insists that the device checked its owner", () => {
    const phone = phoneKey();
    expect(() => verifyPasskey({ publicKey: phone.publicKey, count: 0 }, phone.use(ASK, { flags: 0x01 }), ASK.challenge, SITE)).toThrow("fingerprint, face or PIN");
    expect(() => verifyPasskey({ publicKey: phone.publicKey, count: 0 }, phone.use(ASK, { flags: 0x15 }), ASK.challenge, SITE)).toThrow("incomplete");
  });

  it("notices a copied key by its counter, and leaves synced keys alone", () => {
    const phone = phoneKey();
    expect(() => verifyPasskey({ publicKey: phone.publicKey, count: 5 }, phone.use(ASK), ASK.challenge, SITE)).toThrow("copied");
    const synced = phoneKey({ synced: true });
    expect(verifyPasskey({ publicKey: synced.publicKey, count: 0 }, synced.use(ASK), ASK.challenge, SITE)).toMatchObject({ count: 0, synced: true });
  });

  it("refuses broken answers and weak keys without crashing", () => {
    const phone = phoneKey();
    const good = phone.use(ASK);
    const key = { publicKey: phone.publicKey, count: 0 };
    for (const broken of [{ clientData: b64(Buffer.from("null")) }, { clientData: b64(Buffer.from("{")) }, { authenticatorData: "AAAA" }, { signature: "" }, { signature: "!!" }]) {
      expect(() => verifyPasskey(key, { ...good, ...broken }, ASK.challenge, SITE)).toThrow();
    }
    const cut = phone.make(ASK);
    expect(() => newPasskey({ ...cut, authenticatorData: cut.authenticatorData.slice(0, 80) }, ASK.challenge, SITE)).toThrow("incomplete");
    const der = (k: { export(o: { type: "spki"; format: "der" }): Buffer }) => b64(k.export({ type: "spki", format: "der" }));
    expect(() => loadPublic(der(generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey))).toThrow("not supported");
    expect(() => loadPublic(der(generateKeyPairSync("ec", { namedCurve: "secp256k1" }).publicKey))).toThrow("not supported");
    expect(() => loadPublic("AAAA")).toThrow("not a key");
  });
});

describe("device names", () => {
  it("names a device the way its owner would", () => {
    expect(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0")).toBe("Firefox on Linux");
    expect(browserName("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0")).toBe("Edge on Windows");
    expect(browserName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1")).toBe("Safari on iPhone");
    expect(browserName(undefined)).toBe("Unknown browser");
  });
});
