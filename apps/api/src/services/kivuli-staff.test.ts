import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { api, call, createApiKey, createTenant, createTestApp, createUser, login, type Json, type TestApp, type TestTenant, type TestUser } from "../test/harness.js";
import { phoneKey } from "../test/keys.js";

/** A stand-in Kivuli that keeps every staff list it is sent. */
const kivuli = { lists: [] as Json[], linked: [] as string[], opened: [] as string[], down: false, delay: 0 };
const fakeKivuli = (async (input: string | URL | Request, init?: RequestInit) => {
  const path = new URL(input instanceof Request ? input.url : String(input)).pathname.replace("/api/bloody/sync/", "");
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const body = init?.body ? (JSON.parse(String(init.body)) as Json) : null;
  if (kivuli.down) return json({ detail: "down" }, 500);
  if (path === "staff") {
    if (kivuli.delay) await new Promise((r) => setTimeout(r, kivuli.delay));
    kivuli.lists.push(body);
    return json({ ok: true, linked: kivuli.linked });
  }
  if (path === "open") {
    if (!kivuli.linked.includes(body.person_id)) return json({ detail: "This person has no Kivuli account yet" }, 404);
    kivuli.opened.push(body.person_id);
    return json({ url: "https://kivuli.example/from-bloody#one-time" });
  }
  if (path === "handoffs") return json({ waiting: [], open: [] });
  if (path === "indicators") return json({ complete: true, items: [] });
  return json({ ok: true, platform: "kivuli" });
}) as typeof fetch;

let t: TestApp;
let tenant: TestTenant;
let admin: ReturnType<typeof api>;
let analyst: TestUser;
let integrationId: string;

const listed = () => kivuli.lists.at(-1).people as Json[];
const find = (id: string) => listed().find((p) => p.id === id);
const signedIn = async (user: TestUser) => api(t.app, { session: await login(t.app, user.email) });
const settled = () => t.services.kivuli.idle();

beforeAll(async () => {
  t = await createTestApp({ env: { PUBLIC_URL: "https://soc.example.test", PASSKEY_DOMAIN: "example.test" }, deps: { fetch: fakeKivuli, hostResolver: false } });
  tenant = await createTenant(t, { orgs: 1 });
  admin = await signedIn(tenant.admin);
  analyst = await createUser(t, tenant.tenantId, { roles: [{ role: "soc_analyst_t2", organizationId: null }], displayName: "Amina" });
  const res = await admin.post("/integrations", { kind: "kivuli", name: "Kivuli", endpoint: "https://kivuli.example/api", credential: "kv_test" });
  expect(res.status, res.text).toBe(201);
  integrationId = res.body.id;
});
beforeEach(async () => {
  await settled();
  Object.assign(kivuli, { lists: [], linked: [analyst.id], opened: [], down: false, delay: 0 });
});
afterAll(async () => {
  await t?.close();
});

async function addPhone(client: ReturnType<typeof api>) {
  const phone = phoneKey({ synced: true });
  const ask = (await client.post("/auth/keys/new")).body;
  const made = await client.post("/auth/keys", { kind: "passkey", challenge: ask.challenge, name: "Pixel", ...phone.make(ask) });
  expect(made.status, made.text).toBe(201);
  return { phone, id: made.body.id as string };
}

describe("one staff list for both platforms", () => {
  it("lists whoever works across all organizations, by role or by team, and nobody else", async () => {
    const org = tenant.orgIds[0]!;
    const client = await createUser(t, tenant.tenantId, { roles: [{ role: "ciso", organizationId: org }], organizationId: org });
    const onlooker = await createUser(t, tenant.tenantId, { roles: [{ role: "customer_viewer", organizationId: null }] });
    const inTeam = await createUser(t, tenant.tenantId, { roles: [] });
    const team = await t.privileged.query("INSERT INTO teams (tenant_id, name) VALUES ($1, 'Night shift') RETURNING id", [tenant.tenantId]);
    await t.privileged.query("INSERT INTO team_members (team_id, user_id, tenant_id) VALUES ($1, $2, $3)", [team.rows[0].id, inTeam.id, tenant.tenantId]);
    await t.privileged.query("INSERT INTO role_bindings (tenant_id, principal_kind, principal_id, role) VALUES ($1, 'team', $2, 'soc_analyst_t1')", [tenant.tenantId, team.rows[0].id]);
    const elsewhere = await createTenant(t, { orgs: 1 });

    await t.services.kivuli.syncDue(tenant.tenantId);
    expect(kivuli.lists.at(-1)).toMatchObject({ passkey_domain: "example.test", address: "https://soc.example.test" });
    expect(listed().map((p) => p.id).sort()).toEqual([tenant.admin.id, analyst.id, inTeam.id].sort());
    expect(find(analyst.id)).toEqual({ id: analyst.id, email: analyst.email, name: "Amina", active: true, keys: [], signed_out_at: null });
    for (const other of [client, onlooker, elsewhere.admin]) expect(JSON.stringify(kivuli.lists)).not.toContain(other.email);
  });

  it("tells Kivuli at once about a new key, a sign-out, a closed account and a reopened one", async () => {
    const person = await createUser(t, tenant.tenantId, { roles: [{ role: "threat_hunter", organizationId: null }] });
    const mine = await signedIn(person);
    const { phone, id } = await addPhone(mine);
    await settled();
    // Only what recognises the key, never anything that could sign with it.
    expect(find(person.id).keys).toEqual([{ id: phone.id, public_key: phone.publicKey, name: "Pixel", synced: true }]);

    const before = Date.now();
    expect((await admin.post(`/users/${person.id}/sign-out`)).body.ended).toBe(1);
    await settled();
    expect(Date.parse(find(person.id).signed_out_at)).toBeGreaterThanOrEqual(before - 1000);
    await admin.patch(`/users/${person.id}`, { status: "disabled" });
    await settled();
    expect(find(person.id).active).toBe(false);
    await admin.patch(`/users/${person.id}`, { status: "active" });
    await settled();
    expect(find(person.id).active).toBe(true);

    await t.privileged.query("DELETE FROM sign_in_keys WHERE id = $1", [id]);
    await admin.delete(`/users/${person.id}/roles?role=threat_hunter`);
    await settled();
    expect(find(person.id)).toBeUndefined();
  });

  it("never lets an older list arrive after a newer one", async () => {
    const person = await createUser(t, tenant.tenantId, { roles: [{ role: "threat_hunter", organizationId: null }] });
    kivuli.delay = 60;
    const tick = t.services.kivuli.syncDue(tenant.tenantId);
    await admin.patch(`/users/${person.id}`, { status: "disabled" });
    await Promise.all([tick, settled()]);
    await settled();
    expect(find(person.id).active).toBe(false);
  });

  it("keeps working when Kivuli is down, and says nothing for a connection made for one client", async () => {
    kivuli.down = true;
    expect((await admin.patch(`/users/${analyst.id}`, { displayName: "Amina W." })).status).toBe(200);
    await settled();
    kivuli.down = false;
    await t.privileged.query("UPDATE integrations SET organization_id = $2 WHERE id = $1", [integrationId, tenant.orgIds[0]]);
    await t.services.kivuli.syncDue(tenant.tenantId);
    expect(kivuli.lists).toEqual([]);
    expect((await (await signedIn(analyst)).get("/auth/me")).body.user.kivuli).toBe(false);
    await t.privileged.query("UPDATE integrations SET organization_id = NULL WHERE id = $1", [integrationId]);
  });
});

describe("opening Kivuli from here", () => {
  it("offers it to people with a Kivuli account, also after the hourly run", async () => {
    await t.services.kivuli.syncDue(tenant.tenantId);
    expect((await (await signedIn(analyst)).get("/auth/me")).body.user.kivuli).toBe(true);
    expect((await admin.get("/auth/me")).body.user.kivuli).toBe(false);
    expect((await admin.post(`/integrations/${integrationId}/sync`, {})).status).toBe(200);
    expect((await (await signedIn(analyst)).get("/auth/me")).body.user.kivuli).toBe(true);
  });

  it("needs more than a password, then one touch of the key each time", async () => {
    const mine = await signedIn(analyst);
    expect((await mine.post("/auth/kivuli")).body.error.code).toBe("mfa_setup_first");
    const { phone } = await addPhone(mine);

    const ask = await mine.post("/auth/kivuli");
    expect(ask.body.error).toMatchObject({ code: "mfa_step_up_required", details: { action: "open Kivuli", with: ["passkey"] } });
    expect(kivuli.opened).toEqual([]);
    const site = (await call(t.app, "POST", "/auth/keys/challenge")).body;
    const { challenge } = ask.body.error.details;
    expect((await mine.post("/auth/keys/confirm", { challenge, proof: phone.use({ ...site, challenge }) })).status).toBe(200);
    expect((await mine.post("/auth/kivuli")).body).toEqual({ url: "https://kivuli.example/from-bloody#one-time" });
    expect(kivuli.opened).toEqual([analyst.id]);
    expect((await mine.post("/auth/kivuli")).body.error.code).toBe("mfa_step_up_required");

    // A stolen session cannot add its own app to answer with either.
    expect((await mine.post("/auth/mfa/totp/enroll")).body.error).toMatchObject({ code: "mfa_step_up_required", details: { action: "add an authenticator app to your account" } });
  });

  it("says what is missing for someone without a Kivuli account, and is not for API keys", async () => {
    const { phone } = await addPhone(admin);
    const { challenge } = (await admin.post("/auth/kivuli")).body.error.details;
    const site = (await call(t.app, "POST", "/auth/keys/challenge")).body;
    await admin.post("/auth/keys/confirm", { challenge, proof: phone.use({ ...site, challenge }) });
    expect((await admin.post("/auth/kivuli")).body.error.code).toBe("kivuli_no_access");
    const other = await createTenant(t, { orgs: 1 });
    const { key } = await createApiKey(t.app, (await login(t.app, other.admin.email)).token, { organizationId: null, roles: ["api_service"] });
    expect((await api(t.app, { apiKey: key }).post("/auth/kivuli")).status).toBe(403);
  });
});
