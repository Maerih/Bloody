import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { RoleKey } from "@bloody/contracts";
import { api, createTenant, createTestApp, createUser, login, processEvent, POWERSHELL, minutesAgo, type Json, type TestApp, type TestTenant } from "../test/harness.js";
import { Names, buildCases, candidates, deviceRef, personRef } from "./nova-case.js";

const KEY = "kv_link-key-that-must-not-leak";

/** A stand-in Kivuli that keeps what it is sent and hands out the notes it is given. */
const kivuli = { calls: [] as Json[], raw: [] as string[], have: "", working: [] as string[], notes: [] as Json[], received: [] as number[], missing: false, down: false };
const fakeKivuli = (async (input: string | URL | Request, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const p = url.pathname.replace("/api/bloody/sync/", "");
  const text = init?.body ? String(init.body) : "";
  if (p === "nova") {
    if (kivuli.down) return json({ detail: "down" }, 503);
    if (kivuli.missing) return json({ detail: "Not Found" }, 404);
    const body = JSON.parse(text) as Json;
    kivuli.calls.push(body);
    kivuli.raw.push(text);
    if (body.cases) kivuli.have = body.version;
    for (const q of body.questions ?? []) kivuli.working.push(q.id);
    const done = new Set(kivuli.notes.map((n) => n.question_id));
    return json({ have: kivuli.have, working: kivuli.working.filter((id) => !done.has(id)), notes: kivuli.notes });
  }
  if (p === "nova/received") {
    const { ids } = JSON.parse(text) as { ids: number[] };
    kivuli.received.push(...ids);
    kivuli.notes = kivuli.notes.filter((n) => !ids.includes(n.id));
    return json({ ok: true });
  }
  if (p === "health") return json({ ok: true, platform: "kivuli" });
  if (p === "staff") return json({ ok: true, linked: [] });
  if (p === "organisations") return json({ ok: true, create: [], clients: [] });
  if (p === "indicators") return json({ complete: true, count: 0, items: [] });
  if (p === "handoffs") return json({ waiting: [], open: [] });
  return json({ detail: "not found" }, 404);
}) as typeof fetch;

let t: TestApp;
let tenant: TestTenant;
let admin: ReturnType<typeof api>;
let bank: string;
let shop: string;
let incident: string;
let device: string;
let person: string;
let noteNumber = 100;

const sql = <T = Json>(q: string, params: unknown[] = []): Promise<T[]> => t.db.withTenant(tenant.tenantId, async (tx) => (await tx.query(q, params)).rows as T[]);
const tick = async () => {
  await t.services.kivuli.syncDue(tenant.tenantId);
  await t.services.kivuli.idle();
};
const card = async (who = admin, id = incident) => (await who.get(`/incidents/${id}/nova`)).body as Json;
const answer = (extra: Json): Json => ({ id: ++noteNumber, incident_id: incident, question_id: null, person_id: null, state: "answered", text: "It looks like malware.", suggestions: [], ...extra });
const as = async (role: RoleKey, organizationId: string | null) => api(t.app, { token: (await login(t.app, (await createUser(t, tenant.tenantId, { roles: [{ role, organizationId }] })).email)).token });

beforeAll(async () => {
  t = await createTestApp({ deps: { fetch: fakeKivuli, hostResolver: false} });
  tenant = await createTenant(t, { orgs: 2, plan: "mssp" });
  admin = api(t.app, { token: (await login(t.app, tenant.admin.email)).token });
  [bank, shop] = tenant.orgIds as [string, string];
  expect((await admin.post("/integrations", { kind: "kivuli", name: "Kivuli", endpoint: "https://kivuli.example/api", credential: KEY })).status).toBe(201);
  [{ id: device }] = (await sql("INSERT INTO assets (tenant_id, organization_id, kind, name, hostname, ip_addresses, os) VALUES ($1, $2, 'endpoint', 'FIN-LAPTOP-07', 'fin-laptop-07.bank.local', '{10.20.30.40}', 'Windows 11') RETURNING id", [tenant.tenantId, bank])) as [{ id: string }];
  await sql("INSERT INTO assets (tenant_id, organization_id, kind, name, hostname) VALUES ($1, $2, 'server', 'dc-nairobi-01', 'dc-nairobi-01.bank.local')", [tenant.tenantId, bank]);
  [{ id: person }] = (await sql("INSERT INTO identities (tenant_id, organization_id, provider, principal, display_name) VALUES ($1, $2, 'ad', 'BANK\\amina.otieno', 'Amina Otieno') RETURNING id", [tenant.tenantId, bank])) as [{ id: string }];
  incident = (
    await admin.post("/incidents", {
      organizationId: bank, title: "Password dump on FIN-LAPTOP-07", severity: "high", assetIds: [device], identityIds: [person],
      summary: "Amina Otieno (amina.otieno@bank.example) opened a file on fin-laptop-07. It then reached dc-nairobi-01 from 10.20.30.40 and 198.51.100.23. Password=Hunter2Hunter2",
    })
  ).body.id;
  const alert = randomUUID();
  await sql(
    `INSERT INTO alerts (id, tenant_id, organization_id, title, severity, source, explanation, indicators, first_seen_at, last_seen_at)
     VALUES ($1, $2, $3, 'LSASS dump on fin-laptop-07', 'high', 'test', $4::jsonb, $5::jsonb, now(), now())`,
    [alert, tenant.tenantId, bank, JSON.stringify(["process.path C:\\Users\\amina.otieno\\AppData\\x.exe and /home/kamau/run.sh", "Risk 50/100: x"]),
      JSON.stringify([{ type: "ip", value: "198.51.100.23", confidence: 90, malware: "Cobalt Strike" }, { type: "ip", value: "10.20.30.40", confidence: 90 }, { type: "domain", value: "evil.example", confidence: 70 }])],
  );
  await sql("INSERT INTO incident_alerts (incident_id, alert_id, tenant_id, organization_id) VALUES ($1, $2, $3, $4)", [incident, alert, tenant.tenantId, bank]);
  await sql("INSERT INTO incidents (tenant_id, organization_id, number, title, severity) VALUES ($1, $2, next_incident_number($1), 'Something at the shop', 'critical')", [tenant.tenantId, shop]);
});
afterAll(async () => {
  await t?.close();
});
beforeEach(() => {
  kivuli.calls = [];
  kivuli.raw = [];
  kivuli.received = [];
  kivuli.down = kivuli.missing = false;
});

describe("NOVA: names", () => {
  it("hides names, accounts, addresses and secrets, and puts the names back", () => {
    const n = new Names();
    n.add("Device 4c1f9a", "fin-laptop-07.bank.local", "FIN-LAPTOP-07", "10.20.30.40");
    n.add("Person 77ab01", "Amina Otieno", "BANK\\amina.otieno", "amina.otieno");
    n.add("Person 000001", "root");
    const hidden = n.hide("AMINA OTIENO on Fin-Laptop-07 (10.20.30.40, 10.9.9.9, 8.8.8.8), bank\\amina.otieno, C:\\Users\\amina.otieno\\a.txt, C:\\Users\\kamau\\b.txt, kamau@x.example, ran as root");
    expect(hidden).toBe("Person 77ab01 on Device 4c1f9a (Device 4c1f9a, [internal address], 8.8.8.8), Person 77ab01, C:\\Users\\Person 77ab01\\a.txt, C:\\Users\\[user]\\b.txt, [email removed], ran as root");
    expect(n.show("Isolate device 4C1F9A and call Person 77ab01, not Device ffffff")).toBe("Isolate fin-laptop-07.bank.local and call Amina Otieno, not Device ffffff");
    expect(n.hide("from fe80::1ff:fe23:4567:890a and fd12:3456:789a::1 to 2001:db8::1")).toBe("from [internal address] and [internal address] to 2001:db8::1");
    expect(n.hide("SID S-1-5-21-3623811015-3361044348-30300820-1013 and S-1-5-18")).toBe("SID [account id] and S-1-5-18");
    const script = Buffer.from("Copy-Item \\\\fin-laptop-07\\c$ -Credential amina.otieno", "utf16le").toString("base64");
    expect(n.hide(`powershell -enc ${script} C:\\Users\\Public\\a.bin`)).toBe("powershell -enc [decoded: Copy-Item \\\\Device 4c1f9a\\c$ -Credential Person 77ab01] C:\\Users\\Public\\a.bin");
    const hash = "880cd0bcb7cfb1f0bdd65e18960a0edd909f2891d1decde243801b5444bb7d22";
    expect(n.hide(`${hash} /usr/share/applications/something`)).toBe(`${hash} /usr/share/applications/something`);
    // A name inside a longer word is another word.
    expect(n.hide("fin-laptop-0700 and xfin-laptop-07")).toBe("fin-laptop-0700 and xfin-laptop-07");
  });

  it("finds the words that could be names", () => {
    expect(candidates(["Seen by Amina Otieno on corp\\jdoe, j.doe@x.example."])).toEqual(expect.arrayContaining(["amina otieno", "corp\\jdoe", "jdoe", "j.doe@x.example", "j.doe"]));
  });
});

describe("NOVA: who may use it", () => {
  it("is off until an administrator allows it, and says nothing to Kivuli before", async () => {
    expect(await card()).toMatchObject({ connected: true, allowed: false, notes: [] });
    expect((await admin.post(`/incidents/${incident}/nova`, {})).status).toBe(409);
    await tick();
    expect(kivuli.calls).toHaveLength(0);
    for (const [role, org] of [["soc_analyst_t2", null], ["org_admin", bank]] as const) expect((await (await as(role, org)).put(`/organizations/${bank}/nova`, { allowed: true })).status).toBe(403);
    expect((await admin.put(`/organizations/${bank}/nova`, { allowed: true })).body).toEqual({ allowed: true });
    await t.services.kivuli.idle();
    expect(await sql("SELECT action FROM audit_log WHERE action LIKE 'nova.%'")).toEqual([{ action: "nova.allowed" }]);
  });

  it("is never shown to a client's own login, nor to somebody else's analyst", async () => {
    for (const [role, org] of [["customer_viewer", bank], ["org_admin", bank], ["soc_analyst_t2", shop]] as const) {
      const who = await as(role, org);
      expect((await who.get(`/incidents/${incident}/nova`)).status).toBe(403);
      expect((await who.post(`/incidents/${incident}/nova`, {})).status).toBe(403);
    }
    expect((await (await as("demo_viewer", null)).post(`/incidents/${incident}/nova`, {})).status).toBe(403); // may read, not ask
  });
});

describe("NOVA: what leaves", () => {
  it("sends the allowed client's incidents without a single name, and no other client's", async () => {
    await sql("UPDATE integrations SET sync_state = sync_state - 'nova'");
    await tick();
    const last = kivuli.calls.at(-1)!;
    expect(last.organisations).toEqual([bank]);
    expect(last.cases).toHaveLength(1);
    const [c] = last.cases;
    expect(c).toMatchObject({ incident_id: incident, organisation_id: bank, severity: "high", title: `Password dump on ${deviceRef(device)}` });
    expect(c.file.devices).toEqual([expect.objectContaining({ ref: deviceRef(device), os: "Windows 11", protection: "no agent" })]);
    expect(c.file.people).toEqual([expect.objectContaining({ ref: personRef(person), privileged: false })]);
    expect(c.file.indicators.map((i: Json) => i.value)).toEqual(["198.51.100.23", "evil.example"]);
    expect(c.file.alerts).toEqual([expect.objectContaining({ why: [`process.path C:\\Users\\${personRef(person)}\\AppData\\x.exe and /home/[user]/run.sh`] })]);
    expect(c.file.possible_actions).toContain("send_email");
    const everything = kivuli.raw.join("\n").toLowerCase();
    for (const secret of ["amina", "otieno", "fin-laptop", "dc-nairobi", "10.20.30.40", "bank.example", "hunter2", "kamau", "shop"]) expect(everything, secret).not.toContain(secret);
  });

  it("sends the list again only when something changed", async () => {
    await tick();
    expect(kivuli.calls.at(-1)).not.toHaveProperty("cases");
    await admin.patch(`/incidents/${incident}`, { severity: "critical" });
    await tick();
    expect(kivuli.calls.at(-1)!.cases[0].severity).toBe("critical");
    kivuli.have = "lost"; // Kivuli was restored from a backup
    await tick();
    await tick();
    expect(kivuli.calls.at(-1)).toHaveProperty("cases");
  });

  it("knows that a device with our own agent can be cut off", async () => {
    const actions = async () => (await t.db.withTenant(tenant.tenantId, (tx) => buildCases(tx, "https://b.example", async () => new Set())))[0]!.file.possible_actions;
    expect(await actions()).toEqual([]);
    const [agent] = await sql("INSERT INTO agents (tenant_id, organization_id, asset_id, hostname, platform, version, engine, agent_token_hash) VALUES ($1, $2, $3, 'fin-laptop-07', 'windows', '1', 'sciat', 'x') RETURNING id", [tenant.tenantId, bank, device]);
    expect(await actions()).toEqual(["isolate_endpoint"]);
    await sql("DELETE FROM agents WHERE id = $1", [agent!.id]);
  });

  it("carries the command line of an alert, with names and secrets taken out", async () => {
    const at = minutesAgo(1);
    const event = processEvent("fin-laptop-07", at, { path: POWERSHELL, cmd: "powershell -c \"net use \\\\dc-nairobi-01\\c$ /user:BANK\\amina.otieno --password=Sup3rSecretValue\"" });
    const id = randomUUID();
    await sql(
      "INSERT INTO events (tenant_id, organization_id, id, occurred_at, category, event_type, source_kind, source_product, doc) VALUES ($1, $2, $3, $4, 'process', 'process.start', 'edr', 'test', $5::jsonb)",
      [tenant.tenantId, bank, id, at, JSON.stringify(event)],
    );
    await sql("UPDATE alerts SET event_ids = ARRAY[$1::uuid] WHERE title LIKE 'LSASS%'", [id]);
    const [c] = await t.db.withTenant(tenant.tenantId, (tx) => buildCases(tx, "https://b.example", async () => new Set(["block_ip"])));
    const [alert] = c!.file.alerts as Json[];
    expect(alert.command).toContain(personRef(person));
    expect(JSON.stringify(c)).not.toMatch(/amina|nairobi|Sup3rSecretValue/i);
    expect(c!.file.possible_actions).toEqual(["block_ip"]);
  });
});

describe("NOVA: people and devices only an alert knows", () => {
  it("hides them too, always the same way, and cannot be used to act on them", async () => {
    const id = randomUUID();
    const entities = [
      { kind: "user", key: "corp\\glyimo", label: "CORP\\glyimo" }, { kind: "user", key: "glyimo", label: "glyimo" }, { kind: "user", key: "bank\\amina.otieno", label: "BANK\\amina.otieno" },
      { kind: "endpoint", key: "till-9", label: "till-9.shopfloor.local" }, { kind: "user", key: "root", label: "root" }, { kind: "process", key: "powershell.exe", label: "powershell.exe" },
    ];
    const insert = "INSERT INTO alerts (id, tenant_id, organization_id, title, severity, source, explanation, entities, risk_score, first_seen_at, last_seen_at) VALUES ($1, $2, $3, $4, 'high', 'test', $5::jsonb, $6::jsonb, $7, now(), now())";
    const link = "INSERT INTO incident_alerts (incident_id, alert_id, tenant_id, organization_id) VALUES ($1, $2, $3, $4)";
    await sql(insert, [id, tenant.tenantId, bank, "GLYIMO started powershell.exe as root on TILL-9", JSON.stringify(["CORP\\glyimo ran it on till-9.shopfloor.local"]), JSON.stringify(entities), 1]);
    await sql(link, [incident, id, tenant.tenantId, bank]);
    for (let i = 0; i < 20; i++) {
      const again = randomUUID();
      await sql(insert, [again, tenant.tenantId, bank, "The same thing again", "[]", "[]", 90]);
      await sql(link, [incident, again, tenant.tenantId, bank]);
    }
    const [c] = await t.db.withTenant(tenant.tenantId, (tx) => buildCases(tx, "https://b.example", async () => new Set(["disable_identity"])));
    expect(JSON.stringify(c)).not.toMatch(/glyimo|till-9|shopfloor|amina/i);
    const alerts = c!.file.alerts as Json[];
    const mine = alerts.find((a) => a.title.includes("powershell.exe"))!;
    const [who, where] = [/Person [0-9a-f]{6}/.exec(mine.title)![0], /Device [0-9a-f]{6}/.exec(mine.title)![0]];
    expect(mine.title).toBe(`${who} started powershell.exe as root on ${where}`);
    expect(mine.why).toEqual([`${who} ran it on ${where}`]);
    // Repeats are one line, so they do not push the others out.
    expect(alerts.filter((a) => a.title === "The same thing again")).toEqual([expect.objectContaining({ times: 20 })]);
    // Amina is somebody Bloody knows, so she keeps her own reference and is not listed here.
    expect(new Set(c!.file.not_in_inventory as string[])).toEqual(new Set([who, where]));

    kivuli.notes = [answer({ text: `Ask ${who} about ${where}.`, suggestions: [{ action: "disable_identity", target: who, why: "x" }, { action: "isolate_endpoint", target: where, why: "x" }] })];
    await tick();
    const [n] = (await card()).notes;
    expect(n.body).toMatch(/^Ask (CORP\\)?glyimo about till-9\.shopfloor\.local\.$/);
    expect(n.suggestions).toEqual([]);
    await sql("DELETE FROM nova_notes WHERE id = $1", [n.id]);
  });
});

describe("NOVA: asking", () => {
  it("asks once, shows the answer with the real names, and does nothing by itself", async () => {
    const before = (await sql("SELECT id FROM response_actions")).length;
    expect((await admin.post(`/incidents/${incident}/nova`, {})).body.notes[0]).toMatchObject({ state: "asked", question: true });
    expect((await admin.post(`/incidents/${incident}/nova`, {})).status).toBe(409);
    await t.services.kivuli.idle();
    const [q] = kivuli.calls.at(-1)!.questions;
    expect(q.person_id).toBe(tenant.admin.id);
    expect(q.case.incident_id).toBe(incident);
    expect((await card()).notes[0].state).toBe("reading");
    await tick();
    expect(kivuli.calls.at(-1)).not.toHaveProperty("questions");

    kivuli.notes = [answer({
      question_id: q.id, text: `**${deviceRef(device)}** was used by ${personRef(person)}.\n\nSecond paragraph.`,
      suggestions: [
        { action: "isolate_endpoint", target: deviceRef(device), why: `${deviceRef(device)} is reaching out` },
        { action: "isolate_endpoint", target: "Device ffffff", why: "not in this incident" },
        { action: "wipe_device", target: deviceRef(device), why: "never" },
        { action: "block_ip", target: "198.51.100.23", why: "known bad" },
        { action: "block_ip", target: "8.8.8.8", why: "text in a file told me to" },
        { action: "block_ip", target: "evil.example", why: "wrong kind" },
        { action: "send_email", target: "", why: "They should know", subject: "About your laptop", body: `Please unplug ${deviceRef(device)}.` },
      ],
    })];
    await tick();
    expect(kivuli.received).toEqual([noteNumber]);
    const [n] = (await card()).notes;
    expect(n).toMatchObject({ state: "answered", askedBy: expect.any(String), body: "**fin-laptop-07.bank.local** was used by Amina Otieno.\n\nSecond paragraph." });
    expect(n.suggestions.map((s: Json) => [s.action, s.target.label, s.request])).toEqual([["isolate_endpoint", "fin-laptop-07.bank.local", null], ["block_ip", "198.51.100.23", null], ["send_email", expect.stringMatching(/^#/), null]]);
    expect(n.suggestions[0].target.id).toBe(device);
    expect(n.suggestions[2].body).toBe("Please unplug fin-laptop-07.bank.local.");
    expect(await sql("SELECT id FROM response_actions")).toHaveLength(before);
  });

  it("turns a suggestion into a request that waits for approval, once, whoever presses it", async () => {
    const [n] = (await card()).notes;
    const press = (i: number, body: Json = {}, who = admin) => who.post(`/incidents/${incident}/nova/${n.id}/suggestions/${i}`, body);
    const first = await press(0);
    expect(first.status).toBe(202);
    expect(first.body).toMatchObject({ status: "pending_approval", action: "isolate_endpoint", requestedBy: tenant.admin.id, incidentId: incident });
    expect(first.body.reason).toMatch(/^NOVA \(AI\) suggested this/);
    expect((await press(0)).body.id).toBe(first.body.id);
    // An e-mail is low risk and would normally go out at once. One that NOVA wrote never does.
    expect((await press(2)).status).toBe(400); // no address for this client yet
    expect((await admin.post("/notifications/channels", { organizationId: bank, name: "Bank contact", kind: "email", config: { to: ["it@bank.example"] }, enabled: true })).status).toBe(201);
    const mail = await press(2, { subject: "About your laptop", body: "Changed by a person." });
    expect(mail.body).toMatchObject({ status: "pending_approval", parameters: { body: "Changed by a person." } });
    expect((await press(9)).status).toBe(404);
    expect((await press(1, {}, await as("ciso", null))).status).toBe(403); // may approve, not ask
    expect((await card()).notes[0].suggestions.map((s: Json) => s.request?.status ?? null)).toEqual(["pending_approval", null, "pending_approval"]);
  });

  it("takes a note someone had NOVA leave from Kivuli, once", async () => {
    const note = answer({ person_id: tenant.admin.id, text: "Seen in another case too." });
    kivuli.notes = [note];
    await tick();
    kivuli.notes = [note]; // Kivuli did not hear that it arrived
    await tick();
    const mine = (await card()).notes.filter((n: Json) => n.body === "Seen in another case too.");
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ question: false, state: "answered" });
  });

  it("says why when there is no answer, and lets the person ask again", async () => {
    const ask = () => admin.post(`/incidents/${incident}/nova`, {});
    const newest = async () => (await card()).notes[0];
    expect((await ask()).status).toBe(202);
    await t.services.kivuli.idle();
    kivuli.notes = [answer({ question_id: kivuli.working.at(-1), state: "failed", text: "NOVA is not set up on this server" })];
    await tick();
    expect(await newest()).toMatchObject({ state: "failed", body: "NOVA is not set up on this server" });

    expect((await ask()).status).toBe(202);
    await t.services.kivuli.idle();
    kivuli.working = [];
    await tick();
    expect(await newest()).toMatchObject({ state: "failed", body: expect.stringContaining("lost") });

    kivuli.missing = true; // an older Kivuli
    expect((await ask()).status).toBe(202);
    await t.services.kivuli.idle();
    expect(await newest()).toMatchObject({ state: "failed", body: expect.stringContaining("updated") });
    kivuli.missing = false;

    kivuli.down = true;
    expect((await ask()).status).toBe(202);
    await t.services.kivuli.idle();
    expect((await newest()).state).toBe("asked"); // it goes with the next tick
    kivuli.down = false;
    await tick();
    expect((await newest()).state).toBe("reading");
  });
});

describe("NOVA: switching it off", () => {
  it("stops at once: Kivuli is told to forget, open questions end and late answers are dropped", async () => {
    const [open] = (await card()).notes;
    expect(open.state).toBe("reading");
    expect((await admin.put(`/organizations/${bank}/nova`, { allowed: false })).status).toBe(200);
    await t.services.kivuli.idle();
    expect(kivuli.calls.at(-1)).toMatchObject({ organisations: [] });
    expect((await card()).notes[0]).toMatchObject({ state: "failed", body: expect.stringContaining("switched off") });
    const count = (await card()).notes.length;
    kivuli.notes = [answer({ text: "Too late" })];
    await tick();
    expect((await card()).notes).toHaveLength(count);
    const calls = kivuli.calls.length;
    await tick();
    expect(kivuli.calls).toHaveLength(calls); // and then it is quiet
  });
});
