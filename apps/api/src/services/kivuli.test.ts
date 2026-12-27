import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { api, createTenant, createTestApp, createUser, dnsEvent, login, minutesAgo, type Json, type TestApp, type TestTenant } from "../test/harness.js";

const KEY = "kv_link-key-that-must-not-leak";
const FAR = "2027-06-01T00:00:00+00:00";

/** A stand-in Kivuli holding exactly what the real one would send, and recording what it is told. */
const kivuli = {
  down: false,
  keyRevoked: false,
  calls: 0,
  indicators: [] as Json[],
  complete: true,
  organisations: [] as Json[],
  waiting: [] as Json[],
  open: [] as Json[],
  reports: [] as Array<{ id: number; body: Json }>,
};
const fakeKivuli = (async (input: string | URL | Request, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  kivuli.calls++;
  if (kivuli.down) return json({ detail: "down" }, 503);
  if (kivuli.keyRevoked || new Headers(init?.headers).get("authorization") !== `Bearer ${KEY}`) return json({ detail: "Invalid or expired API key" }, 401);
  const p = url.pathname.replace("/api/bloody/sync/", "");
  const body = init?.body ? (JSON.parse(String(init.body)) as Json) : null;
  if (p === "health") return json({ ok: true, platform: "kivuli" });
  if (p === "staff") return json({ ok: true, linked: [] });
  if (p === "organisations") return (kivuli.organisations = body.organisations), json({ ok: true });
  if (p === "indicators") return json({ complete: kivuli.complete, count: kivuli.indicators.length, items: kivuli.indicators });
  if (p === "handoffs") return json({ waiting: kivuli.waiting, open: kivuli.open });
  if (p === "context") return json({ known: true, harmless: false, first_seen: "2026-12-01T00:00:00+00:00", last_seen: null, listed_by: ["ThreatFox"], malware: ["QakBot"], actors: ["Akira"], victims: ["Other Client Ltd"], notes: [], findings: [], mentions: 1, url: null });
  const m = /^handoffs\/(\d+)$/.exec(p);
  if (m) {
    const id = Number(m[1]);
    kivuli.reports.push({ id, body });
    kivuli.waiting = kivuli.waiting.filter((h) => h.id !== id);
    kivuli.open = kivuli.open.filter((h) => h.id !== id);
    if (body.state === "open" && !["remediated", "closed", "false_positive"].includes(body.incident_status)) kivuli.open.push({ id, incident_id: body.incident_id, incident_status: body.incident_status });
    return json({ ok: true });
  }
  return json({ detail: "not found" }, 404);
}) as typeof fetch;

const indicator = (type: string, value: string, extra: Json = {}): Json => ({
  type, value, source: "ThreatFox", confidence: 80, severity: "high", malware: "QakBot", actor: null, tags: [], note: null, tlp: "amber", first_seen: "2026-12-01T00:00:00+00:00", last_seen: "2026-12-26T00:00:00+00:00", expires_at: FAR, ...extra,
});
const handoff = (id: number, organisationId: string, extra: Json = {}): Json => ({
  id, organisation_id: organisationId, title: "Leaked sign-in details: 2 accounts at bank.example", severity: "high", created_at: "2026-12-26T00:00:00+00:00", domain: "bank.example", total: 2,
  accounts: ["amina@bank.example", "joe@bank.example"],
  items: ["amina", "joe"].map((u) => ({ identity: `${u}@bank.example`, service: "vpn.bank.example", kind: "credential", password: true, seen: "2026-12-20T00:00:00+00:00", source: "Leak forum" })),
  steps: ["Reset the password of each account listed, and sign it out everywhere."], link: "https://kivuli.example/findings/1", ...extra,
});

let t: TestApp;
let tenant: TestTenant;
let admin: ReturnType<typeof api>;
let integrationId: string;
let clock = 0;

const sql = <T = Json>(q: string, params: unknown[] = []): Promise<T[]> => t.db.withTenant(tenant.tenantId, async (tx) => (await tx.query(q, params)).rows as T[]);
const sync = () => admin.post(`/integrations/${integrationId}/sync`, {});

beforeAll(async () => {
  t = await createTestApp({ deps: { fetch: fakeKivuli, hostResolver: false, now: () => Date.now() + clock } });
  tenant = await createTenant(t, { orgs: 2, plan: "mssp" });
  admin = api(t.app, { token: (await login(t.app, tenant.admin.email)).token });
  const res = await admin.post("/integrations", { kind: "kivuli", name: "Kivuli", endpoint: "https://kivuli.example/api", credential: KEY });
  expect(res.status).toBe(201);
  integrationId = res.body.id;
});
afterAll(async () => {
  await t?.close();
});

describe("Kivuli link: indicators", () => {
  it("needs a key and an address, and never shows the key again", async () => {
    expect((await admin.post("/integrations", { kind: "kivuli", name: "No address", credential: KEY })).status).toBe(400);
    expect(JSON.stringify((await admin.get(`/integrations/${integrationId}`)).body)).not.toContain(KEY);
    expect((await admin.post(`/integrations/${integrationId}/health`, {})).body.health).toMatchObject({ status: "healthy", ok: true });
  });

  it("matches a new indicator against events already stored, and says so", async () => {
    const ingest = await admin.post("/ingest/events", { organizationId: tenant.orgIds[0], events: [dnsEvent("pc-1", minutesAgo(90), "10.0.0.5", "c2.evil.example")] });
    expect(ingest.status).toBeLessThan(300);
    kivuli.indicators = [indicator("domain", "c2.evil.example"), indicator("ip", "198.51.100.23"), indicator("ip", "198.51.100.24"), indicator("ip", "198.51.100.25", { tlp: "red" })];
    const res = await sync();
    expect(res.status).toBe(200);
    expect(res.body.intel).toMatchObject({ received: 4, created: 3, updated: 0, revoked: 0 });
    expect(await sql("SELECT i.value FROM indicator_matches m JOIN indicators i ON i.id = m.indicator_id")).toEqual([{ value: "c2.evil.example" }]);
    expect(kivuli.organisations.map((o) => o.id).sort()).toEqual([...tenant.orgIds].sort());
  });

  it("saves only what changed, withdraws what Kivuli dropped, and respects an analyst's own decision", async () => {
    expect((await sync()).body.intel).toMatchObject({ created: 0, updated: 0, revoked: 0 });
    await sql("UPDATE indicators SET revoked = true WHERE value = '198.51.100.24' RETURNING id");
    kivuli.indicators = [indicator("domain", "c2.evil.example", { confidence: 95 }), indicator("ip", "198.51.100.24", { confidence: 99 })];
    expect((await sync()).body.intel).toMatchObject({ created: 0, updated: 1, revoked: 1 });
    expect(await sql("SELECT value, revoked FROM indicators ORDER BY value")).toEqual([
      { value: "198.51.100.23", revoked: true },
      { value: "198.51.100.24", revoked: true },
      { value: "c2.evil.example", revoked: false },
    ]);
    // Listed again by Kivuli: a withdrawn entry comes back, the analyst's one still does not.
    kivuli.indicators.push(indicator("ip", "198.51.100.23"));
    await sync();
    expect(await sql("SELECT value, revoked, tags FROM indicators WHERE type = 'ip' ORDER BY value")).toEqual([
      { value: "198.51.100.23", revoked: false, tags: ["feed:ThreatFox"] },
      { value: "198.51.100.24", revoked: true, tags: ["feed:ThreatFox"] },
    ]);
  });

  it("stores two spellings of one link once, and does not rewrite it on every run", async () => {
    const kept = kivuli.indicators;
    kivuli.indicators = [...kept, indicator("url", "https://Evil.example/a", { confidence: 90 }), indicator("url", "https://evil.example/a#top", { confidence: 60 })];
    expect((await sync()).body.intel).toMatchObject({ created: 1 });
    expect((await sync()).body.intel).toMatchObject({ created: 0, updated: 0, revoked: 0 });
    expect(await sql("SELECT confidence::int FROM indicators WHERE type = 'url'")).toEqual([{ confidence: 90 }]);
    kivuli.indicators = kept;
  });

  it("withdraws nothing when the list is empty or cut short", async () => {
    const kept = kivuli.indicators;
    kivuli.indicators = [];
    expect((await sync()).body.intel.revoked).toBe(0);
    kivuli.indicators = kept.slice(0, 1);
    kivuli.complete = false;
    expect((await sync()).body.intel.revoked).toBe(0);
    kivuli.indicators = kept;
    kivuli.complete = true;
  });
});

describe("Kivuli link: leaked accounts", () => {
  let incidentId: string;

  it("opens one incident in the chosen organisation, links known accounts and drafts the reset request for approval", async () => {
    const org = tenant.orgIds[0]!;
    const [identity] = await sql("INSERT INTO identities (tenant_id, organization_id, provider, principal) VALUES ($1, $2, 'entra', 'Amina@Bank.example') RETURNING id", [tenant.tenantId, org]);
    await sql("INSERT INTO identities (tenant_id, organization_id, provider, principal) VALUES ($1, $2, 'entra', 'joe@bank.example') RETURNING id", [tenant.tenantId, tenant.orgIds[1]]);
    await sql("INSERT INTO notification_channels (tenant_id, organization_id, name, kind, config) VALUES ($1, $2, 'Client IT', 'email', '{\"to\":[\"it@bank.example\"]}') RETURNING id", [tenant.tenantId, org]);
    kivuli.waiting = [handoff(7, org)];
    await sync();

    const incidents = await sql("SELECT * FROM incidents");
    expect(incidents).toHaveLength(1);
    // Joe exists only in the other client's directory, so he must not be linked here.
    expect(incidents[0]).toMatchObject({ organization_id: org, source: "integration", external_source: "kivuli", external_ref: "handoff:7", identity_ids: [identity.id] });
    expect(incidents[0].summary).toContain("amina@bank.example on vpn.bank.example: leaked password");
    incidentId = incidents[0].id;

    const actions = await sql("SELECT action, status, parameters FROM response_actions");
    expect(actions).toHaveLength(1);
    expect(actions[0]).toMatchObject({ action: "send_email", status: "pending_approval" });
    expect(actions[0].parameters.body).toContain("joe@bank.example");
    expect(kivuli.reports.at(-1)).toMatchObject({ id: 7, body: { state: "open", incident_id: incidentId, incident_status: "new", incident_url: expect.stringMatching(new RegExp(`/incidents/${incidentId}$`)) } });
  });

  it("never opens the same leak twice, even when Kivuli missed the report", async () => {
    kivuli.waiting = [handoff(7, tenant.orgIds[0]!)];
    kivuli.open = [];
    await Promise.all([sync(), sync()]);
    expect(await sql("SELECT id FROM incidents")).toHaveLength(1);
    expect(await sql("SELECT id FROM response_actions")).toHaveLength(1);
  });

  it("reports progress when it changes, and only then", async () => {
    kivuli.reports = [];
    await sync();
    expect(kivuli.reports).toEqual([]);
    expect((await admin.patch(`/incidents/${incidentId}`, { status: "remediated" })).status).toBe(200);
    await sync();
    expect(kivuli.reports).toMatchObject([{ id: 7, body: { incident_status: "remediated" } }]);
    expect(kivuli.open).toEqual([]);
  });

  it("refuses another account's organisation and one it cannot read, and still handles the rest", async () => {
    const other = await createTenant(t, { orgs: 1 });
    kivuli.reports = [];
    kivuli.waiting = [handoff(8, other.orgIds[0]!), handoff(9, randomUUID()), { id: 10, nonsense: true }, handoff(11, tenant.orgIds[1]!)];
    await sync();
    const byId = Object.fromEntries(kivuli.reports.map((r) => [r.id, r.body]));
    expect([byId[8].state, byId[9].state, byId[10].state, byId[11].state]).toEqual(["refused", "refused", "refused", "open"]);
    expect(byId[11].note).toContain("contact them yourself");
    expect(await t.db.withTenant(other.tenantId, async (tx) => (await tx.query("SELECT id FROM incidents")).rows)).toEqual([]);
  });
});

describe("Kivuli link: schedule and questions", () => {
  it("collects leaks on every tick, indicators hourly, and rests after a failure", async () => {
    const due = () => t.services.kivuli.syncDue(tenant.tenantId);
    kivuli.calls = 0;
    await due();
    expect(kivuli.calls).toBe(3); // organisations, hand-offs and staff
    clock = 61 * 60_000;
    kivuli.calls = 0;
    await due();
    expect(kivuli.calls).toBe(4);

    kivuli.down = true;
    await due();
    const [failing] = await sql("SELECT status, last_error FROM integrations WHERE id = $1", [integrationId]);
    expect(failing.status).toBe("failing");
    expect(failing.last_error).not.toContain(KEY);
    kivuli.down = false;
    expect(await due()).toBe(0);
    clock += 6 * 60_000;
    expect(await due()).toBe(1);
    expect((await sql("SELECT status, last_error FROM integrations WHERE id = $1", [integrationId]))[0]).toEqual({ status: "healthy", last_error: null });
  });

  it("answers analysts, never a customer's own login, and says when it is not connected", async () => {
    clock = 0; // sign-ins made before the clock moved have expired by then
    const q = "/intel/kivuli?type=ip&value=198.51.100.23";
    expect((await admin.get(q)).body).toMatchObject({ connected: true, known: true, actors: ["Akira"], victims: ["Other Client Ltd"] });
    for (const role of ["customer_viewer", "threat_hunter"] as const) {
      const person = await createUser(t, tenant.tenantId, { roles: [{ role, organizationId: tenant.orgIds[0]! }], organizationId: tenant.orgIds[0]! });
      const res = await api(t.app, { token: (await login(t.app, person.email)).token }).get(q);
      expect(res.status).toBe(403);
      expect(JSON.stringify(res.body)).not.toContain("Akira");
    }
    kivuli.keyRevoked = true;
    expect((await admin.get(q)).body.error).toMatchObject({ code: "kivuli_key_refused" });
    kivuli.keyRevoked = false;
    await admin.patch(`/integrations/${integrationId}`, { enabled: false });
    expect((await admin.get(q)).body).toEqual({ connected: false });
  });
});
