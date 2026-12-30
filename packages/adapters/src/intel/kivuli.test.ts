import { describe, expect, it } from "vitest";
import { createKivuliClient, exchangeNova, kivuliIndicatorToRecord, kivuliRef, sendOrganisations } from "./kivuli.js";
import { IndicatorRecord } from "./types.js";

const base = {
  type: "ip", value: "198.51.100.23", source: "Feodo Tracker", confidence: 90, severity: "high", malware: "QakBot", actor: null, tags: ["c2"], note: null, tlp: "amber",
  first_seen: "2026-12-01T00:00:00.123456+00:00", last_seen: "2026-12-26T00:00:00+00:00", expires_at: "2027-01-09T00:00:00+00:00",
};

describe("Kivuli connector", () => {
  it("maps an indicator and keeps Kivuli's own confidence, severity and expiry", () => {
    const r = kivuliIndicatorToRecord(base);
    expect(IndicatorRecord.safeParse(r).success).toBe(true);
    expect(r).toMatchObject({ source: "kivuli", confidence: 90, severity: "high", malware: "QakBot", tlp: "amber", expiresAt: "2027-01-09T00:00:00.000Z", tags: ["feed:Feodo Tracker", "c2"], externalRef: kivuliRef("ip", "198.51.100.23") });
  });

  it("refuses records too sensitive to share, invalid values and unknown shapes", () => {
    expect(kivuliIndicatorToRecord({ ...base, tlp: "red" })).toBe("marked too sensitive to share");
    expect(kivuliIndicatorToRecord({ ...base, tlp: "amber+strict" })).toBe("marked too sensitive to share");
    expect(kivuliIndicatorToRecord({ ...base, value: "not an address" })).toBe("invalid ip value");
    expect(kivuliIndicatorToRecord({ value: "x" })).toMatch(/^unexpected shape/);
    expect(kivuliIndicatorToRecord(null)).toMatch(/^unexpected shape/);
  });

  it("treats two spellings of one value as one indicator", () => {
    const [a, b] = ["Evil.Example", "evil.example."].map((value) => kivuliIndicatorToRecord({ ...base, type: "domain", value }));
    expect(a).toMatchObject({ value: "evil.example" });
    expect((b as { externalRef: string }).externalRef).toBe((a as { externalRef: string }).externalRef);
  });

  it("gives a long link a short, stable reference", () => {
    const url = `https://evil.example/${"a".repeat(1900)}`;
    expect(kivuliRef("url", url)).toHaveLength("kivuli:url:".length + 64);
    expect(kivuliRef("url", url)).not.toBe(kivuliRef("url", `${url}b`));
  });
});

describe("the shared client list", () => {
  const answering = (body: unknown, sent: unknown[] = []) =>
    createKivuliClient({
      baseUrl: "https://kivuli.example/api", key: "kv_test", resolveHost: false,
      fetch: (async (_url: unknown, init?: RequestInit) => (sent.push(JSON.parse(String(init?.body))), new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } }))) as typeof fetch,
    });
  const org = { id: "0b8f7a3e-5a51-4c44-9d3a-111111111111", name: "Acme" };

  it("still works with a Kivuli that has none", async () => {
    const sent: unknown[] = [];
    expect(await sendOrganisations(answering({ ok: true }, sent), [org])).toEqual({ create: [], clients: [] });
    expect(sent).toEqual([{ organisations: [org] }]);
  });

  it("passes over entries it cannot read, and a link that is not a web address", async () => {
    const client = { organisation_id: org.id, client_id: 5, name: "Acme", url: "https://kivuli.example/clients/5", domains: [], open_alerts: 0, urgent_alerts: 0, leaked_logins: 0, grade: null, contact: [] };
    const answer = await sendOrganisations(answering({ ok: true, create: [{ client_id: 1, name: " \u0000 " }, { client_id: 2, name: "Beta" }], clients: [client, { ...client, url: "javascript:alert(1)" }] }), [org]);
    expect(answer).toEqual({ create: [{ client_id: 2, name: "Beta", industry: "" }], clients: [client] });
  });
});

describe("NOVA's answers", () => {
  const answering = (body: unknown) =>
    createKivuliClient({ baseUrl: "https://kivuli.example/api", key: "kv_test", resolveHost: false, fetch: (async () => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } })) as typeof fetch });
  const id = "0b8f7a3e-5a51-4c44-9d3a-111111111111";
  const note = { id: 1, incident_id: id, question_id: id, person_id: null, state: "answered", text: "One\r\n\r\nTwo\u0000\u001b[31m", suggestions: [{ action: "block_ip", target: "198.51.100.23", why: "x" }] };
  const ask = (body: unknown) => exchangeNova(answering(body), { organisations: [id], version: "v1" });

  it("keeps the lines and drops characters that do not belong in text", async () => {
    const { have, notes } = await ask({ have: "v1", working: [], notes: [note] });
    expect(have).toBe("v1");
    expect(notes[0]!.text).toBe("One\n\nTwo [31m");
  });

  it("passes over a note it cannot read and refuses an answer that is something else", async () => {
    const { notes } = await ask({ have: "", working: [], notes: [{ ...note, state: "working" }, { ...note, incident_id: "x" }, null, { ...note, id: 2 }] });
    expect(notes.map((n) => n.id)).toEqual([2]);
    await expect(ask({ ok: true })).rejects.toThrow(/NOVA's answer/);
  });
});
