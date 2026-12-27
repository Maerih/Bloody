import { api } from "../../api/client";
import type { LoginResponse } from "../../api/types";
import { makeBrowserKey, makePasskey, newWrittenKey, prove, provePasskey, readWrittenKey, sessionTie, type Ask, type HeldKey, type NewKey, type Proof, type Signer } from "./keys";

export interface MyKey {
  id: string;
  kind: "passkey" | "browser" | "written";
  name: string;
  synced: boolean;
  credentialId: string;
  createdAt: string;
  lastUsedAt: string | null;
  lastIp: string | null;
  here: boolean;
}

export type Way = "browser" | "passkey" | "phone" | "written" | "password";
const WAY = "sciat-way";
/** How this person signed in here last time, so that it is offered first. */
export function usualWay(): Way | null {
  try {
    return localStorage.getItem(WAY) as Way | null;
  } catch {
    return null;
  }
}
export function rememberWay(way: Way): void {
  try {
    localStorage.setItem(WAY, way);
  } catch {
    /* storage is off */
  }
}

const quiet = { skipAuthRedirect: true };
const post = <T>(path: string, body: unknown = {}) => api.post<T>(path, body, quiet);
const enc = encodeURIComponent;
const withCode = (code: string) => (code.trim() ? { code: code.trim() } : {});

async function signInWith(makeProof: (ask: Ask) => Promise<Proof>, code = ""): Promise<LoginResponse> {
  const ask = await post<Ask>("/auth/keys/challenge");
  return post<LoginResponse>("/auth/keys/signin", { challenge: ask.challenge, proof: await makeProof(ask), browserKey: await sessionTie(), ...withCode(code) });
}

export const openWithPasskey = () => signInWith(provePasskey);
export const openWithSigner = (signer: Signer, code: string) => signInWith((ask) => prove(signer, "signin", ask), code);
export const openWithWritten = async (typed: string, code: string) => openWithSigner(await readWrittenKey(typed), code);
export const openWithPassword = async (email: string, password: string, code: string) =>
  post<LoginResponse>("/auth/login", { email, password, browserKey: await sessionTie(), ...(code.trim() ? { totp: code.trim() } : {}) });
export const openLink = async (token: string) => post<LoginResponse>("/auth/links/open", { token, browserKey: await sessionTie() });

// ─── Making keys ────────────────────────────────────────────────────────────

const startNew = () => api.post<NewKey>("/auth/keys/new", {});

export async function makeDeviceKey(): Promise<MyKey> {
  const ask = await startNew();
  return api.post<MyKey>("/auth/keys", { kind: "passkey", challenge: ask.challenge, ...(await makePasskey(ask)) });
}

async function registerSigner(kind: "browser" | "written", signer: Signer): Promise<MyKey> {
  const ask = await startNew();
  return api.post<MyKey>("/auth/keys", { kind, challenge: ask.challenge, publicKey: signer.publicKey, signature: (await prove(signer, "register", ask)).signature });
}

/** Make a key that stays in this browser. `person` is whose account it opens, to tell keys apart later. */
export async function makeKeyInBrowser(person: string): Promise<MyKey> {
  let key: MyKey | null = null;
  await makeBrowserKey(person, async (signer) => {
    key = await registerSigner("browser", signer);
  });
  return key!;
}

/** Make a spare key to print. It is shown once: the server keeps only what recognises it. */
export async function makeSpareKey(): Promise<{ key: MyKey; text: string }> {
  const text = await newWrittenKey();
  return { key: await registerSigner("written", await readWrittenKey(text)), text };
}

// ─── A phone opening a computer ─────────────────────────────────────────────

export interface PhoneCode {
  id: string;
  secret: string;
  number: string;
  url: string;
  seconds: number;
}
export const showToPhone = async (confirm = "") => post<PhoneCode>("/auth/phone", confirm ? { confirm } : { browserKey: await sessionTie() });
export const collectFromPhone = (code: PhoneCode) => post<{ status: "waiting" | "approved" | "refused"; session?: LoginResponse }>(`/auth/phone/${enc(code.id)}/collect`, { secret: code.secret });

export interface PhoneQuestion extends Ask {
  purpose: "signin" | "confirm";
  action: string;
  status: string;
  browser: string;
  ip: string | null;
  sameNetwork: boolean;
}
export const whatIsAsked = (id: string) => api.get<PhoneQuestion>(`/auth/phone/${enc(id)}`, quiet);
export const refuseOnPhone = (id: string) => post(`/auth/phone/${enc(id)}/refuse`);
export async function answerOnPhone(id: string, number: string, held: HeldKey | null, code: string) {
  const ask = await whatIsAsked(id);
  return post(`/auth/phone/${enc(id)}/approve`, { number, challenge: ask.challenge, proof: held ? await prove(held, "phone", ask) : await provePasskey(ask), ...(held ? withCode(code) : {}) });
}

// ─── Confirming a risky action ──────────────────────────────────────────────

const inside = { skipStepUp: true };
export async function confirmWithPasskey(challenge: string): Promise<void> {
  const site = await post<Ask>("/auth/keys/challenge");
  await api.post("/auth/keys/confirm", { challenge, proof: await provePasskey({ ...site, challenge }) }, inside);
}
export const confirmWithCode = (code: string) => api.post("/auth/mfa/verify", { code: code.trim() }, inside);
