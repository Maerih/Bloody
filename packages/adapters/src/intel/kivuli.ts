import { createHash } from "node:crypto";
import { IndicatorType, Severity } from "@bloody/contracts";
import { z } from "zod";
import { EngineClient, EngineError, type EngineClientOptions } from "../http/client.js";
import { runHealthCheck, type HealthCheckResult } from "../http/health.js";
import { buildIndicatorRecord, parseTlp, type IndicatorRecord, type IntelParseResult } from "./types.js";

/**
 * Kivuli connector — SCIAT's own dark-web intelligence platform. Bloody always calls Kivuli
 * (`<endpoint>/bloody/sync/*`, bearer key made on Kivuli's Bloody link page); Kivuli never calls
 * back. It collects the complete list of indicators worth matching, asks what is known about one
 * observable, picks up leaked accounts an analyst handed over to become incidents, and tells Kivuli
 * who works here, so one key and one account open and close both platforms. The list of clients is
 * kept in Kivuli: each side is told what the other knows about the ones they share. NOVA, the agent
 * in Kivuli, reads the incidents of the clients it may help with and answers questions about them.
 */

export const KIVULI_SOURCE = "kivuli";

const Text = (max: number) => z.string().transform((s) => s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, max));
const When = z.string().datetime({ offset: true }).transform((s) => new Date(s).toISOString());

const RemoteIndicator = z.object({
  type: IndicatorType,
  value: z.string().min(1).max(2048),
  source: Text(200),
  confidence: z.number(),
  severity: Severity,
  malware: Text(200).nullable(),
  actor: Text(200).nullable(),
  tags: z.array(Text(100)).max(100),
  note: Text(1000).nullable(),
  tlp: z.string(),
  first_seen: When,
  last_seen: When,
  expires_at: When,
});

export const KivuliHandoff = z.object({
  id: z.number().int().positive(),
  organisation_id: z.guid(),
  title: Text(300),
  severity: Severity,
  created_at: When,
  domain: Text(255),
  total: z.number().int().nonnegative(),
  accounts: z.array(Text(320)).max(200),
  items: z.array(z.object({ identity: Text(320), service: Text(500), kind: Text(40), password: z.boolean(), seen: When, source: Text(200) })).max(200),
  steps: z.array(Text(500)).max(20),
  link: z.string().max(2048),
});
export type KivuliHandoff = z.infer<typeof KivuliHandoff>;

const Handoffs = z.object({
  waiting: z.array(z.unknown()).max(200),
  open: z.array(z.object({ id: z.number().int().positive(), incident_id: z.guid(), incident_status: z.string().max(20) })).max(200),
});

export const KivuliContext = z.object({
  known: z.boolean(),
  harmless: z.boolean(),
  first_seen: When.nullable(),
  last_seen: When.nullable(),
  listed_by: z.array(Text(200)),
  malware: z.array(Text(200)),
  actors: z.array(Text(200)),
  victims: z.array(Text(300)),
  notes: z.array(Text(2000)),
  findings: z.array(z.object({ title: Text(500), source: Text(200), date: When, url: z.string().url().max(2048) })),
  mentions: z.number(),
  url: z.string().url().max(2048).nullable(),
});
export type KivuliContext = z.infer<typeof KivuliContext>;

export interface KivuliReport {
  state: "open" | "refused";
  incident_id?: string;
  incident_number?: number;
  incident_status?: string;
  incident_url?: string;
  note?: string;
}

export function createKivuliClient(opts: Omit<EngineClientOptions, "engine" | "auth"> & { key: string }): EngineClient {
  const { key, ...rest } = opts;
  return new EngineClient({ ...rest, engine: KIVULI_SOURCE, auth: { kind: "bearer", token: key } });
}

function checked<S extends z.ZodTypeAny>(schema: S, data: unknown, what: string): z.output<S> {
  const r = schema.safeParse(data);
  if (!r.success) throw new EngineError("invalid_response", `Kivuli sent ${what} in an unexpected shape`, { engine: KIVULI_SOURCE, retryable: false });
  return r.data;
}

/** Stable per type and value, whatever its length, so a later list can be compared with the stored one. */
export function kivuliRef(type: string, value: string): string {
  return `kivuli:${type}:${createHash("sha256").update(value).digest("hex")}`;
}

export function kivuliIndicatorToRecord(raw: unknown): IndicatorRecord | string {
  const p = RemoteIndicator.safeParse(raw);
  if (!p.success) return `unexpected shape: ${p.error.issues.map((i) => i.path.join(".")).join(", ")}`;
  const i = p.data;
  const tlp = parseTlp(i.tlp);
  if (tlp === "red" || tlp === "amber+strict") return "marked too sensitive to share";
  const record = buildIndicatorRecord({
    type: i.type,
    value: i.value,
    externalRef: KIVULI_SOURCE,
    source: KIVULI_SOURCE,
    confidence: i.confidence,
    severity: i.severity,
    firstSeenAt: i.first_seen,
    lastSeenAt: i.last_seen,
    expiresAt: i.expires_at,
    threatActor: i.actor,
    malware: i.malware,
    tags: [`feed:${i.source}`, ...i.tags],
    description: i.note,
    tlp,
    scoring: [`confidence ${Math.round(i.confidence)} and severity ${i.severity} set by Kivuli from ${i.source}`],
  });
  // The reference follows the tidied value, so two spellings of one name are one indicator.
  return typeof record === "string" ? record : { ...record, externalRef: kivuliRef(record.type, record.value) };
}

/** The whole current list. `complete` is false when Kivuli had to cut it, so nothing may be withdrawn from it. */
export async function pullKivuliIndicators(client: EngineClient): Promise<IntelParseResult & { complete: boolean }> {
  const res = await client.get<unknown>("/bloody/sync/indicators", { timeoutMs: 60_000 });
  const data = checked(z.object({ complete: z.boolean(), items: z.array(z.unknown()).max(20_000) }), res.data, "its indicators");
  const out: IntelParseResult & { complete: boolean } = { records: [], skipped: [], complete: data.complete };
  for (const item of data.items) {
    const r = kivuliIndicatorToRecord(item);
    if (typeof r === "string") out.skipped.push({ ref: String((item as { value?: unknown } | null)?.value ?? "?").slice(0, 200), reason: r });
    else out.records.push(r);
  }
  return out;
}

export interface KivuliOrganisation {
  id: string;
  name: string;
  /** The Kivuli client it was made for. */
  client_id?: number;
  industry?: string;
  url?: string;
  devices?: number;
  incidents?: number;
  urgent?: number;
}

/** A client someone in Kivuli asked to have here too. */
const KivuliNewClient = z.object({ client_id: z.number().int().positive(), name: Text(200).pipe(z.string().min(1)), industry: Text(100).default("") });
export type KivuliNewClient = z.infer<typeof KivuliNewClient>;

/** How a client looks from outside, and who there reads our mail. */
export const KivuliClientView = z.object({
  organisation_id: z.guid(),
  client_id: z.number().int().positive(),
  name: Text(200),
  url: z.string().url().max(2048).regex(/^https?:/),
  domains: z.array(Text(255)).max(100),
  open_alerts: z.number().int().nonnegative(),
  urgent_alerts: z.number().int().nonnegative(),
  leaked_logins: z.number().int().nonnegative(),
  grade: Text(4).nullable(),
  contact: z.array(Text(254)).max(5),
});
export type KivuliClientView = z.infer<typeof KivuliClientView>;

const each = <S extends z.ZodTypeAny>(schema: S, items: unknown[]): z.output<S>[] => items.flatMap((i) => (({ success, data }) => (success ? [data] : []))(schema.safeParse(i)));

/**
 * Our organisations, and the clients we could not take on. Answers with the ones to make here and
 * the clients both platforms share. An older Kivuli answers with neither, and an entry it words
 * differently one day is passed over: leaked accounts must not wait for that.
 */
export async function sendOrganisations(client: EngineClient, organisations: KivuliOrganisation[], refused: Array<{ client_id: number; reason: string }> = []): Promise<{ create: KivuliNewClient[]; clients: KivuliClientView[] }> {
  const json = { organisations: organisations.map((o) => ({ ...o, name: o.name.slice(0, 200) })), ...(refused.length > 0 ? { refused: refused.map((r) => ({ ...r, reason: r.reason.slice(0, 300) })) } : {}) };
  const res = await client.post<unknown>("/bloody/sync/organisations", { json, retry: true });
  const data = checked(z.object({ create: z.array(z.unknown()).max(50).default([]), clients: z.array(z.unknown()).max(2000).default([]) }), res.data, "its answer to the organisations");
  return { create: each(KivuliNewClient, data.create), clients: each(KivuliClientView, data.clients) };
}

/** Someone who works across all organisations. Keys are the public halves of their phone keys: enough to check a sign-in, never to make one. */
export interface KivuliColleague {
  id: string;
  email: string;
  name: string;
  active: boolean;
  keys: Array<{ id: string; public_key: string; name: string; synced: boolean }>;
  signed_out_at: string | null;
}

/** The whole staff list: whoever is missing loses access there. Answers with the people who have a Kivuli account. */
export async function sendStaff(client: EngineClient, staff: { people: KivuliColleague[]; passkey_domain: string; address: string }): Promise<string[]> {
  const res = await client.post<unknown>("/bloody/sync/staff", { json: staff, retry: true });
  return checked(z.object({ linked: z.array(z.guid()).max(500) }), res.data, "its answer to the staff list").linked;
}

/** A one-time address that signs this person in to Kivuli. Only ask for it once they have shown it is them. */
export async function openKivuli(client: EngineClient, personId: string): Promise<string> {
  const res = await client.post<unknown>("/bloody/sync/open", { json: { person_id: personId } });
  return checked(z.object({ url: z.string().url().max(2048).regex(/^https?:/) }), res.data, "its address").url;
}

/** NOVA's words: several lines, and nothing a page or an e-mail could trip over. */
const Prose = (max: number) => z.string().transform((s) => s.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0009\u000b-\u001f\u007f]+/g, " ").trim().slice(0, max));

/** Something NOVA wrote about an incident: the answer to a question asked here, or a note someone there had it leave. */
const NovaNote = z.object({
  id: z.number().int().positive(),
  incident_id: z.guid(),
  question_id: z.guid().nullable(),
  person_id: z.guid().nullable(),
  state: z.enum(["answered", "failed"]),
  text: Prose(12_000),
  suggestions: z.array(z.object({ action: Text(40), target: Text(300).default(""), why: Text(600).default(""), subject: Text(200).optional(), body: Prose(8000).optional() })).max(20).default([]),
});
export type NovaNote = z.infer<typeof NovaNote>;

export interface NovaExchange {
  /** Organisations NOVA may help with. What Kivuli holds about any other is deleted there. */
  organisations: string[];
  /** Names this list of incidents, so it is sent only when it changed. */
  version: string;
  cases?: unknown[];
  questions?: Array<{ id: string; person_id: string; case: unknown }>;
}

/** Hand NOVA the open incidents it may read and what was asked about them; collect what it wrote. */
export async function exchangeNova(client: EngineClient, body: NovaExchange): Promise<{ have: string; working: string[]; notes: NovaNote[] }> {
  const res = await client.post<unknown>("/bloody/sync/nova", { json: body, retry: true });
  const data = checked(z.object({ have: z.string().max(64), working: z.array(z.guid()).max(1000), notes: z.array(z.unknown()).max(200) }), res.data, "NOVA's answer");
  return { have: data.have, working: data.working, notes: each(NovaNote, data.notes) };
}

/** These were stored here and need not be sent again. */
export async function receivedNova(client: EngineClient, ids: number[]): Promise<void> {
  await client.post("/bloody/sync/nova/received", { json: { ids }, retry: true });
}

export async function pullHandoffs(client: EngineClient): Promise<{ waiting: KivuliHandoff[]; unreadable: number[]; open: Array<{ id: number; incident_id: string; incident_status: string }> }> {
  const data = checked(Handoffs, (await client.get<unknown>("/bloody/sync/handoffs")).data, "its hand-offs");
  const waiting: KivuliHandoff[] = [];
  const unreadable: number[] = [];
  for (const h of data.waiting) {
    const p = KivuliHandoff.safeParse(h);
    if (p.success) waiting.push(p.data);
    else unreadable.push(Number((h as { id?: unknown } | null)?.id) || 0);
  }
  return { waiting, unreadable, open: data.open };
}

export async function reportHandoff(client: EngineClient, id: number, report: KivuliReport): Promise<void> {
  await client.post(`/bloody/sync/handoffs/${id}`, { json: report, retry: true });
}

export async function kivuliContext(client: EngineClient, type: string, value: string): Promise<KivuliContext> {
  return checked(KivuliContext, (await client.get<unknown>("/bloody/sync/context", { query: { type, value } })).data, "its answer");
}

export function kivuliHealthCheck(client: EngineClient): Promise<HealthCheckResult> {
  return runHealthCheck(KIVULI_SOURCE, async () => {
    const { data } = await client.get<{ platform?: string }>("/bloody/sync/health");
    return data?.platform === "kivuli" ? { status: "healthy" } : { status: "unhealthy", error: { code: "invalid_response", message: "The address answered, but it is not Kivuli" } };
  });
}
