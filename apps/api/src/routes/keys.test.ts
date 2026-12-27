import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CSRF_COOKIE, SESSION_COOKIE } from "../auth/types.js";
import { signInLink } from "../db/admin.js";
import { totp } from "../security/totp.js";
import { TEST_PASSWORD, api, call, createApiKey, createTenant, createTestApp, createUser, login, type Json, type Res, type Session, type TestApp, type TestTenant } from "../test/harness.js";
import { browserKey, phoneKey } from "../test/keys.js";

const PUBLIC_URL = "https://soc.example.test";
let t: TestApp;
let tenant: TestTenant;

beforeAll(async () => {
  t = await createTestApp({ env: { PUBLIC_URL, PASSKEY_DOMAIN: "example.test" } });
  tenant = await createTenant(t, { orgs: 1 });
});
afterAll(async () => {
  await t?.close();
});

const post = (url: string, body: unknown = {}, headers?: Record<string, string>) => call(t.app, "POST", url, { body, ...(headers ? { headers } : {}) });

/** The browser session an answer to signing in set up (cookies + CSRF token). */
function sessionOf(res: Res): Session {
  const cookie = (name: string) => res.cookies.find((c) => c.name === name)?.value ?? "";
  const body = res.body.session ?? res.body;
  return { userId: body.principal.id, token: body.token, sessionCookie: cookie(SESSION_COOKIE), csrfCookie: cookie(CSRF_COOKIE), csrfToken: body.csrfToken };
}
const as = (session: Session) => api(t.app, { session });

const newUser = (role: "mssp_admin" | "soc_analyst_t2" = "mssp_admin") => createUser(t, tenant.tenantId, { roles: [{ role, organizationId: null }] });

/** Codes the server has not seen yet: rewinds the replay guard instead of waiting 30 seconds. */
async function code(userId: string, secret: string): Promise<string> {
  await t.privileged.query("UPDATE mfa_totp SET last_used_step = 0 WHERE user_id = $1", [userId]);
  return totp(secret, Date.now());
}

async function addApp(client: ReturnType<typeof as>): Promise<{ secret: string; recovery: string[] }> {
  const { secret } = (await client.post("/auth/mfa/totp/enroll")).body;
  const on = await client.post("/auth/mfa/totp/confirm", { code: totp(secret, Date.now()) });
  expect(on.status).toBe(200);
  return { secret, recovery: on.body.recoveryCodes };
}

async function addPhone(client: ReturnType<typeof as>, phone = phoneKey()) {
  const ask = await client.post("/auth/keys/new");
  expect(ask.status, ask.text).toBe(200);
  const made = await client.post("/auth/keys", { kind: "passkey", challenge: ask.body.challenge, ...phone.make(ask.body) });
  expect(made.status, made.text).toBe(201);
  return { phone, key: made.body };
}

async function addOwn(client: ReturnType<typeof as>, kind: "browser" | "written" = "browser") {
  const own = browserKey();
  const ask = await client.post("/auth/keys/new");
  const made = await client.post("/auth/keys", { kind, challenge: ask.body.challenge, publicKey: own.publicKey, signature: own.prove("register", ask.body).signature });
  return { own, made };
}

const signIn = async (prove: (ask: Json) => object, more: object = {}) => {
  const ask = (await post("/auth/keys/challenge")).body;
  return post("/auth/keys/signin", { challenge: ask.challenge, proof: prove(ask), ...more });
};

/** Open the link an administrator gives someone new, and return the session that may only register a key. */
async function invited() {
  const admin = as(await login(t.app, tenant.admin.email));
  const made = await admin.post("/users", { email: `new-${Math.random().toString(36).slice(2)}@example.test`, displayName: "New Person", roles: [{ role: "soc_analyst_t2", organizationId: null }] });
  expect(made.status, made.text).toBe(201);
  expect(made.body).toMatchObject({ status: "invited", hasPassword: false, twoStep: false, keys: 0, link: { hours: 24 } });
  const token = made.body.link.url.split("/register#")[1] as string;
  const tie = browserKey();
  const res = await post("/auth/links/open", { token, browserKey: tie.raw });
  return { admin, id: made.body.id as string, email: made.body.email as string, token, tie, res };
}

const ageCode = (userId: string) => t.privileged.query("UPDATE sessions SET mfa_verified_at = now() - interval '11 minutes' WHERE user_id = $1", [userId]);
const lastAudit = async (action: string, targetId?: string) =>
  (await t.privileged.query("SELECT * FROM audit_log WHERE tenant_id = $1 AND action = $2 AND ($3::text IS NULL OR target_id = $3) ORDER BY seq DESC LIMIT 1", [tenant.tenantId, action, targetId ?? null])).rows[0] as Json;

describe("registering with a link", () => {
  it("opens the account once, for one thing: a key", async () => {
    const { res, token, id } = await invited();
    expect(res.status, res.text).toBe(200);
    const person = as(sessionOf(res));
    expect((await person.get("/auth/me")).body).toMatchObject({ user: { registering: true, mfaSetupRequired: true, hasPassword: false, keys: 0 }, session: { method: "link" } });
    // Nothing else answers yet.
    expect((await person.get("/incidents")).body.error.code).toBe("mfa_enrollment_required");
    expect((await person.post("/auth/links")).status).toBe(403);
    expect((await person.get("/auth/sessions")).status).toBe(403);

    const { phone, key } = await addPhone(person);
    expect(key).toMatchObject({ kind: "passkey", here: true });
    expect((await person.get("/auth/me")).body.user).toMatchObject({ registering: false, mfaSetupRequired: false, hasPasskey: true });
    expect((await person.get("/incidents")).status).toBe(200);
    expect((await signIn((ask) => phone.use(ask))).status).toBe(200);

    // The link is used up; only its digest was ever stored.
    const again = await post("/auth/links/open", { token });
    expect(again.status).toBe(410);
    const stored = await t.privileged.query("SELECT * FROM sign_in_links WHERE user_id = $1", [id]);
    expect(JSON.stringify(stored.rows)).not.toContain(token);
  });

  it("keeps the longer session the finished registration earns", async () => {
    const { res } = await invited();
    const session = sessionOf(res);
    const person = as(session);
    const minutes = async () => (Date.parse((await person.get("/auth/me")).body.session.expiresAt) - Date.now()) / 60_000;
    expect(await minutes()).toBeLessThan(61);
    const ask = (await person.post("/auth/keys/new")).body;
    const made = await person.post("/auth/keys", { kind: "passkey", challenge: ask.challenge, ...phoneKey().make(ask) });
    expect(await minutes()).toBeGreaterThan(600);
    const cookie = made.cookies.find((c) => c.name === SESSION_COOKIE);
    expect(cookie?.value).toBe(session.sessionCookie);
    expect((cookie!.expires!.getTime() - Date.now()) / 60_000).toBeGreaterThan(600);
  });

  it("lets a browser without a fingerprint reader register, together with an app", async () => {
    const { res, id } = await invited();
    const person = as(sessionOf(res));
    const early = await addOwn(person);
    expect(early.made.status).toBe(409);
    const { secret } = await addApp(person);
    const { own, made } = await addOwn(person);
    expect(made.status, made.text).toBe(201);
    expect((await signIn((ask) => own.prove("signin", ask))).body.error.code).toBe("invalid_mfa_code");
    expect((await signIn((ask) => own.prove("signin", ask), { code: "000000" })).body.error.code).toBe("invalid_mfa_code");
    expect((await signIn((ask) => own.prove("signin", ask), { code: await code(id, secret) })).status).toBe(200);
  });

  it("refuses links that are old, replaced or made up, and disabled people", async () => {
    const admin = as(await login(t.app, tenant.admin.email));
    const user = await newUser("soc_analyst_t2");
    const link = async () => (await admin.post(`/users/${user.id}/link`)).body.url.split("#")[1] as string;
    const first = await link();
    const second = await link();
    expect((await post("/auth/links/open", { token: first })).status).toBe(410);
    await t.privileged.query("UPDATE sign_in_links SET expires_at = now() - interval '1 second' WHERE user_id = $1", [user.id]);
    expect((await post("/auth/links/open", { token: second })).status).toBe(410);
    expect((await post("/auth/links/open", { token: "nothing" })).status).toBe(410);
    const third = await link();
    await admin.patch(`/users/${user.id}`, { status: "disabled" });
    expect((await post("/auth/links/open", { token: third })).status).toBe(410);
    expect((await admin.post(`/users/${user.id}/link`)).status).toBe(409);
  });
});

describe("signing in with a key", () => {
  it("needs no e-mail address or password, and works once per challenge", async () => {
    const user = await newUser();
    const { phone } = await addPhone(as(await login(t.app, user.email)));
    const ask = (await post("/auth/keys/challenge")).body;
    expect(ask).toMatchObject({ origin: PUBLIC_URL, domain: "example.test", passkeys: true });
    const proof = phone.use(ask);
    const res = await post("/auth/keys/signin", { challenge: ask.challenge, proof });
    expect(res.status).toBe(200);
    expect(res.body.principal.id).toBe(user.id);
    expect((await as(sessionOf(res)).get("/auth/me")).body.session).toMatchObject({ method: "key", mfaVerified: true });
    const replay = await post("/auth/keys/signin", { challenge: ask.challenge, proof });
    expect(replay.status).toBe(400);
    expect(await lastAudit("auth.login")).toMatchObject({ outcome: "success", actor_id: user.id, details: { method: "key", kind: "passkey" } });
  });

  it("refuses strangers, look-alike sites and a disabled person's key, and records it", async () => {
    const user = await newUser();
    const { phone, key } = await addPhone(as(await login(t.app, user.email)));
    expect((await signIn((ask) => phoneKey().use(ask))).body.error.message).toContain("not known here");
    expect((await signIn((ask) => phone.use({ ...ask, origin: "https://soc.example.evil" }))).body.error.code).toBe("key_problem");
    expect(await lastAudit("auth.login", key.id)).toMatchObject({ outcome: "failure", actor_label: user.email });
    await t.privileged.query("UPDATE users SET status = 'disabled' WHERE id = $1", [user.id]);
    expect((await signIn((ask) => phone.use(ask))).body.error.message).toContain("not known here");
  });

  it("stops guessing of codes for a browser key, without locking the password", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { secret, recovery } = await addApp(client);
    const { own } = await addOwn(client);
    for (let i = 0; i < 5; i++) expect((await signIn((ask) => own.prove("signin", ask), { code: "000000" })).status).toBe(400);
    expect((await signIn((ask) => own.prove("signin", ask), { code: await code(user.id, secret) })).status).toBe(423);
    // Someone who only knows the address cannot lock the owner out of the other ways in.
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD, totp: await code(user.id, secret) })).status).toBe(200);
    // Recovery codes work however they are typed, once each.
    const typed = recovery[0]!.toUpperCase().replaceAll("-", " ");
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD, totp: typed })).status).toBe(200);
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD, totp: typed })).status).toBe(401);
  });

  it("does not let a password alone past someone's key", async () => {
    const user = await newUser();
    await addPhone(as(await login(t.app, user.email)));
    const res = await post("/auth/login", { email: user.email, password: TEST_PASSWORD });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe("key_required");
    expect((await post("/auth/login", { email: user.email, password: "wrong" })).body.error.code).toBe("invalid_credentials");
  });
});

describe("staying signed in", () => {
  it("is renewed by the browser it belongs to, so a copied cookie stops working", async () => {
    const user = await newUser();
    const tie = browserKey();
    const res = await post("/auth/login", { email: user.email, password: TEST_PASSWORD, browserKey: tie.raw });
    const session = sessionOf(res);
    const client = as(session);
    expect((await client.get("/auth/me")).status).toBe(200);
    await t.privileged.query("UPDATE sessions SET renewed_at = now() - interval '16 minutes' WHERE user_id = $1", [user.id]);
    const stale = await client.get("/auth/me");
    expect(stale.status).toBe(401);
    expect(stale.body.error.code).toBe("session_renew");
    // The thief has the cookies, not the key: neither renewal nor refresh helps.
    const { sessionId, nonce } = (await client.get("/auth/renew")).body;
    expect((await client.post("/auth/renew", { nonce, signature: browserKey().signRaw(`sciat-session/1\n${sessionId}\n${nonce}`) })).status).toBe(400);
    expect((await client.post("/auth/renew", { nonce })).status).toBe(400);
    expect((await client.post("/auth/refresh")).body.error.code).toBe("session_renew");
    expect((await client.get("/auth/me")).status).toBe(401);

    const signature = tie.signRaw(`sciat-session/1\n${sessionId}\n${nonce}`);
    const forged = `${Math.floor(Date.now() / 1000) - 5}.${nonce.split(".")[1]}`;
    expect((await client.post("/auth/renew", { nonce: forged, signature: tie.signRaw(`sciat-session/1\n${sessionId}\n${forged}`) })).status).toBe(400);
    expect((await client.post("/auth/renew", { nonce, signature })).status).toBe(200);
    expect((await client.get("/auth/me")).status).toBe(200);
  });

  it("can always be ended, also when it is due for renewal", async () => {
    const user = await newUser();
    const session = sessionOf(await post("/auth/login", { email: user.email, password: TEST_PASSWORD, browserKey: browserKey().raw }));
    await t.privileged.query("UPDATE sessions SET renewed_at = now() - interval '16 minutes' WHERE user_id = $1", [user.id]);
    expect((await api(t.app, { session, csrf: false }).post("/auth/logout")).status).toBe(204);
    expect((await as(session).get("/auth/renew")).status).toBe(200); // without the CSRF token nothing happened
    expect((await as(session).post("/auth/logout")).status).toBe(204);
    expect((await as(session).get("/auth/renew")).status).toBe(401);
  });

  it("signs someone out everywhere else, and an administrator can end it all", async () => {
    const user = await newUser("soc_analyst_t2");
    const here = as(await login(t.app, user.email));
    const there = as(await login(t.app, user.email));
    expect((await here.post("/auth/sessions/end-others")).body).toEqual({ ended: 1 });
    expect((await there.get("/auth/me")).status).toBe(401);
    const admin = as(await login(t.app, tenant.admin.email));
    expect((await admin.post(`/users/${user.id}/sign-out`)).body).toEqual({ ended: 1 });
    expect((await here.get("/auth/me")).status).toBe(401);
  });
});

describe("confirming a dangerous action", () => {
  it("covers exactly the request it was given for, once, and is written next to it", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { phone, key } = await addPhone(client);
    const asked = await client.post("/api-keys", { name: "for the scanner" });
    expect(asked.status).toBe(403);
    expect(asked.body.error).toMatchObject({ code: "mfa_step_up_required", details: { action: "create an API key", with: ["passkey"] } });
    const site = (await post("/auth/keys/challenge")).body;
    const ask = { ...site, challenge: asked.body.error.details.challenge };
    const proof = phone.use(ask);
    expect((await client.post("/auth/keys/confirm", { challenge: ask.challenge, proof })).status).toBe(200);
    expect((await client.post("/auth/keys/confirm", { challenge: ask.challenge, proof })).status).toBe(400);
    // Another request, even to the same address, is not covered.
    expect((await client.post("/api-keys", { name: "something else" })).status).toBe(403);
    const done = await client.post("/api-keys", { name: "for the scanner" });
    expect(done.status).toBe(201);
    expect((await client.post("/api-keys", { name: "for the scanner" })).status).toBe(403);
    expect(await lastAudit("apikey.created")).toMatchObject({ outcome: "success", details: { confirmedWith: key.name } });
  });

  it("is refused from another session, another person, or a key that does not check its owner", async () => {
    const user = await newUser();
    const mine = as(await login(t.app, user.email));
    const { secret } = await addApp(mine);
    const { phone } = await addPhone(mine);
    const other = as(sessionOf(await signIn((ask) => phone.use(ask))));
    await ageCode(user.id);
    const site = (await post("/auth/keys/challenge")).body;
    const waiting = async () => ({ ...site, challenge: (await mine.post("/api-keys", { name: "x" })).body.error.details.challenge });
    let ask = await waiting();
    expect((await other.post("/auth/keys/confirm", { challenge: ask.challenge, proof: phone.use(ask) })).status).toBe(400);
    const stranger = await addPhone(as(await login(t.app, (await newUser()).email)));
    ask = await waiting();
    expect((await mine.post("/auth/keys/confirm", { challenge: ask.challenge, proof: stranger.phone.use(ask) })).status).toBe(400);
    await mine.post("/auth/mfa/verify", { code: await code(user.id, secret) });
    const { own } = await addOwn(mine);
    await ageCode(user.id);
    ask = await waiting();
    expect((await mine.post("/auth/keys/confirm", { challenge: ask.challenge, proof: own.prove("confirm", ask) })).status).toBe(400);
    expect((await mine.post("/api-keys", { name: "x" })).status).toBe(403);
    // A code still covers the next few minutes.
    expect((await mine.post("/auth/mfa/verify", { code: await code(user.id, secret) })).status).toBe(200);
    expect((await mine.post("/api-keys", { name: "x" })).status).toBe(201);
    expect((await lastAudit("apikey.created")).details.confirmedWith).toBe("code");
  });

  it("protects giving and taking access", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { key } = await addPhone(client);
    const target = await newUser("soc_analyst_t2");
    const roles = [{ role: "soc_analyst_t2", organizationId: null }];
    for (const [method, url, body] of [
      ["post", "/users", { email: "someone@example.test", roles }],
      ["post", `/users/${target.id}/link`, {}],
      ["post", "/auth/keys/new", {}],
      ["post", "/auth/links", {}],
      ["patch", `/users/${target.id}`, { status: "disabled" }],
      ["put", "/auth/mfa/policy", { requireMfa: true }],
      ["delete", `/auth/keys/${key.id}`, undefined],
    ] as const) {
      const res = method === "delete" ? await client.delete(url) : await client[method](url, body);
      expect(res.body.error.code, url).toBe("mfa_step_up_required");
    }
  });
});

describe("a phone opening a computer", () => {
  const ua = { "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0" };

  it("signs the computer in after the number on its screen is typed on the phone", async () => {
    const user = await newUser();
    const { phone, key } = await addPhone(as(await login(t.app, user.email)));
    const tie = browserKey();
    const shown = (await post("/auth/phone", { browserKey: tie.raw }, ua)).body;
    expect(shown.url).toBe(`${PUBLIC_URL}/phone#${shown.id}`);
    expect((await post(`/auth/phone/${shown.id}/collect`, { secret: shown.secret })).body).toEqual({ status: "waiting" });
    expect((await post(`/auth/phone/${shown.id}/collect`, { secret: "guess" })).status).toBe(403);
    const asked = (await call(t.app, "GET", `/auth/phone/${shown.id}`)).body;
    expect(asked).toMatchObject({ purpose: "signin", browser: "Firefox on Linux", sameNetwork: true });
    expect(JSON.stringify(asked)).not.toContain(shown.number + '"');
    const wrong = shown.number === "10" ? "11" : "10";
    expect((await post(`/auth/phone/${shown.id}/approve`, { number: wrong, challenge: asked.challenge, proof: phone.use(asked) })).body.error.message).toContain("not the number");
    const again = (await call(t.app, "GET", `/auth/phone/${shown.id}`)).body;
    const yes = await post(`/auth/phone/${shown.id}/approve`, { number: shown.number, challenge: again.challenge, proof: phone.use(again) });
    expect(yes.status, yes.text).toBe(200);
    const opened = await post(`/auth/phone/${shown.id}/collect`, { secret: shown.secret });
    expect(opened.body.status).toBe("approved");
    expect((await as(sessionOf(opened)).get("/auth/me")).body).toMatchObject({ principal: { id: user.id }, session: { method: "phone" } });
    expect((await post(`/auth/phone/${shown.id}/collect`, { secret: shown.secret })).status).toBe(410);
    expect(await lastAudit("auth.phone_approved", user.id)).toMatchObject({ details: { key: key.name, computer: "Firefox on Linux", for: "sign in" } });
  });

  it("gives up after three wrong numbers, and when the person says no", async () => {
    const user = await newUser();
    const { phone } = await addPhone(as(await login(t.app, user.email)));
    const shown = (await post("/auth/phone")).body;
    const wrong = shown.number === "10" ? "11" : "10";
    for (const status of [400, 400, 400, 410]) {
      const asked = (await call(t.app, "GET", `/auth/phone/${shown.id}`)).body;
      expect((await post(`/auth/phone/${shown.id}/approve`, { number: wrong, challenge: asked.challenge, proof: phone.use(asked) })).status).toBe(status);
    }
    expect((await call(t.app, "GET", `/auth/phone/${shown.id}`)).status).toBe(410);

    const second = (await post("/auth/phone")).body;
    expect((await post(`/auth/phone/${second.id}/refuse`)).status).toBe(200);
    expect((await post(`/auth/phone/${second.id}/collect`, { secret: second.secret })).body).toEqual({ status: "refused" });
    const asked = (await call(t.app, "GET", `/auth/phone/${second.id}`)).body;
    expect((await post(`/auth/phone/${second.id}/approve`, { number: second.number, challenge: asked.challenge, proof: phone.use(asked) })).status).toBe(400);
  });

  it("confirms one action on the computer, by its owner only", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { phone, key } = await addPhone(client);
    const stranger = await addPhone(as(await login(t.app, (await newUser()).email)));
    const challenge = (await client.post("/api-keys", { name: "by phone" })).body.error.details.challenge;
    expect((await post("/auth/phone", { confirm: challenge })).status).toBe(401);
    const shown = (await client.post("/auth/phone", { confirm: challenge })).body;
    const answer = async (who: typeof phone) => {
      const asked = (await call(t.app, "GET", `/auth/phone/${shown.id}`)).body;
      expect(asked).toMatchObject({ purpose: "confirm", action: "create an API key" });
      return post(`/auth/phone/${shown.id}/approve`, { number: shown.number, challenge: asked.challenge, proof: who.use(asked) });
    };
    expect((await answer(stranger.phone)).body.error.message).toContain("someone else");
    expect((await answer(phone)).status).toBe(200);
    expect((await client.post(`/auth/phone/${shown.id}/collect`, { secret: shown.secret })).body).toEqual({ status: "approved" });
    expect((await client.post("/api-keys", { name: "by phone" })).status).toBe(201);
    expect((await lastAudit("apikey.created")).details.confirmedWith).toBe(`${key.name} (phone)`);
  });
});

describe("a person's own keys", () => {
  it("can be named and removed, and removal signs out where the key was used", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { phone, key } = await addPhone(client);
    const opened = as(sessionOf(await signIn((ask) => phone.use(ask))));
    expect((await client.patch(`/auth/keys/${key.id}`, { name: "My phone" })).body.name).toBe("My phone");
    const ask = { ...(await post("/auth/keys/challenge")).body, challenge: (await client.delete(`/auth/keys/${key.id}`)).body.error.details.challenge };
    await client.post("/auth/keys/confirm", { challenge: ask.challenge, proof: phone.use(ask) });
    expect((await client.delete(`/auth/keys/${key.id}`)).status).toBe(204);
    expect((await opened.get("/auth/me")).status).toBe(401);
    expect((await client.get("/auth/keys")).body.items).toEqual([]);
    // Its name in the pre-sign-in directory is gone too, so it could be registered again.
    expect((await t.privileged.query("SELECT 1 FROM auth_lookup WHERE subject_id = $1", [key.id])).rowCount).toBe(0);
  });

  it("belong to one person: others cannot see, rename, remove or re-register them", async () => {
    const owner = as(await login(t.app, (await newUser()).email));
    const { phone, key } = await addPhone(owner);
    const elsewhere = await createTenant(t, { orgs: 1 });
    for (const email of [(await newUser()).email, elsewhere.admin.email]) {
      const other = as(await login(t.app, email));
      expect((await other.get("/auth/keys")).body.items).toEqual([]);
      expect((await other.patch(`/auth/keys/${key.id}`, { name: "mine" })).status).toBe(404);
      expect((await other.delete(`/auth/keys/${key.id}`)).status).toBe(404);
      const ask = (await other.post("/auth/keys/new")).body;
      expect((await other.post("/auth/keys", { kind: "passkey", challenge: ask.challenge, ...phone.make(ask) })).status).toBe(409);
    }
  });

  it("replace the password only when losing one device cannot lock the owner out", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    expect((await client.post("/auth/password/off")).status).toBe(409);
    const { phone, key } = await addPhone(client);
    expect((await client.post("/auth/password/off")).status).toBe(409);
    const confirmed = async (go: () => Promise<Res>) => {
      const ask = { ...(await post("/auth/keys/challenge")).body, challenge: (await go()).body.error.details.challenge };
      expect((await client.post("/auth/keys/confirm", { challenge: ask.challenge, proof: phone.use(ask) })).status).toBe(200);
      return go();
    };
    const second = phoneKey();
    const ask = (await confirmed(() => client.post("/auth/keys/new"))).body;
    const added = await client.post("/auth/keys", { kind: "passkey", challenge: ask.challenge, name: "Second", ...second.make(ask) });
    expect(added.status).toBe(201);
    expect((await confirmed(() => client.post("/auth/password/off"))).status).toBe(204);
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD })).body.error.code).toBe("invalid_credentials");
    expect((await client.get("/auth/me")).body.user).toMatchObject({ hasPassword: false, keys: 2 });
    expect((await confirmed(() => client.delete(`/auth/keys/${added.body.id}`))).status).toBe(204);
    const last = await client.delete(`/auth/keys/${key.id}`);
    expect(last.status).toBe(409);
    expect(last.body.error.message).toContain("only way into your account");
  });

  it("keeps the app while a browser or paper key needs its codes, and only one paper key", async () => {
    const user = await newUser();
    const client = as(await login(t.app, user.email));
    const { secret, recovery } = await addApp(client);
    const first = await addOwn(client, "written");
    expect(first.made.body.name).toBe("Spare key");
    const second = await addOwn(client, "written");
    expect((await client.get("/auth/keys")).body.items.map((k: Json) => k.id)).toEqual([second.made.body.id]);
    expect((await signIn((ask) => first.own.prove("signin", ask), { code: await code(user.id, secret) })).body.error.message).toContain("not known here");
    expect((await client.post("/auth/mfa/totp/disable", { code: await code(user.id, secret) })).body.error.code).toBe("mfa_needed_by_key");
    const fresh = (await client.post("/auth/mfa/recovery-codes")).body.recoveryCodes as string[];
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD, totp: recovery[1] })).status).toBe(401);
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD, totp: fresh[1] })).status).toBe(200);
  });
});

describe("administrators", () => {
  it("cannot open the account of someone with more rights than theirs", async () => {
    const org = tenant.orgIds[0]!;
    const orgAdmin = as(await login(t.app, (await createUser(t, tenant.tenantId, { roles: [{ role: "org_admin", organizationId: org }], organizationId: org })).email));
    expect((await orgAdmin.post(`/users/${tenant.admin.id}/link`)).status).toBe(404);
    const analyst = as(await login(t.app, (await newUser("soc_analyst_t2")).email));
    expect((await analyst.post(`/users/${tenant.admin.id}/link`)).status).toBe(403);
    const admin = await login(t.app, tenant.admin.email);
    expect((await as(admin).post(`/users/${tenant.admin.id}/link`)).status).toBe(400);
    const apiKey = await createApiKey(t.app, admin.token, { organizationId: null, roles: ["mssp_admin"] });
    expect((await api(t.app, { apiKey: apiKey.key }).post(`/users/${(await newUser()).id}/link`)).status).toBe(403);
    expect((await api(t.app, { apiKey: apiKey.key }).post("/auth/keys/new")).status).toBe(403);
  });

  it("give someone who lost everything a fresh start", async () => {
    const user = await newUser("soc_analyst_t2");
    const theirs = as(await login(t.app, user.email));
    const { phone } = await addPhone(theirs);
    const admin = as(await login(t.app, tenant.admin.email));
    const listed = (await admin.get(`/users/${user.id}`)).body;
    expect(listed).toMatchObject({ twoStep: true, mfaEnabled: false, keys: 1, hasPassword: true });
    const link = await admin.post(`/users/${user.id}/link`, { reset: true });
    expect(link.status).toBe(201);
    expect((await theirs.get("/auth/me")).status).toBe(401);
    expect((await signIn((ask) => phone.use(ask))).status).toBe(400);
    expect((await post("/auth/login", { email: user.email, password: TEST_PASSWORD })).status).toBe(401);
    expect((await post("/auth/links/open", { token: link.body.url.split("#")[1] })).status).toBe(200);
  });

  it("have a way back in from the server when every key is lost", async () => {
    const user = await newUser();
    const url = await signInLink(t.db, t.config, user.email.toUpperCase(), true);
    expect(url.startsWith(`${PUBLIC_URL}/register#`)).toBe(true);
    expect((await post("/auth/links/open", { token: url.split("#")[1] })).status).toBe(200);
    await expect(signInLink(t.db, t.config, "nobody@example.test", false)).rejects.toThrow("no user");
  });

  it("requiring two steps counts a key, and stops a password alone", async () => {
    const strict = await createTenant(t, { orgs: 1 });
    const admin = as(await login(t.app, strict.admin.email));
    expect((await admin.put("/auth/mfa/policy", { requireMfa: true })).body.error.code).toBe("mfa_setup_first");
    const { phone } = await addPhone(admin);
    expect((await admin.get("/auth/mfa/policy")).body).toMatchObject({ usersWithMfa: 1, usersWithoutMfa: 0 });
    const ask = { ...(await post("/auth/keys/challenge")).body, challenge: (await admin.put("/auth/mfa/policy", { requireMfa: true })).body.error.details.challenge };
    await admin.post("/auth/keys/confirm", { challenge: ask.challenge, proof: phone.use(ask) });
    expect((await admin.put("/auth/mfa/policy", { requireMfa: true })).status).toBe(200);
    expect((await admin.get("/incidents")).status).toBe(200);

    const plain = await createUser(t, strict.tenantId, { roles: [{ role: "soc_analyst_t2", organizationId: null }] });
    const client = as(await login(t.app, plain.email));
    expect((await client.get("/incidents")).body.error.code).toBe("mfa_enrollment_required");
    await addPhone(client);
    expect((await client.get("/incidents")).status).toBe(200);
  });
});

describe("the visitor's address", () => {
  it("comes from our own proxy, not from what the visitor claims", async () => {
    const behind = await createTestApp({ env: { TRUST_PROXY: "true" } });
    try {
      const at = await createTenant(behind, { orgs: 1 });
      const res = await call(behind.app, "POST", "/auth/login", { body: { email: at.admin.email, password: TEST_PASSWORD }, headers: { "x-forwarded-for": "203.0.113.7, 198.51.100.4" } });
      const { rows } = await behind.privileged.query("SELECT ip FROM sessions WHERE user_id = $1", [res.body.principal.id]);
      expect(rows[0].ip).toBe("198.51.100.4");
    } finally {
      await behind.close();
    }
  });
});
