import { createHash } from "node:crypto";
import { RedactionVault, Redactor, classifyIp } from "@bloody/ai";
import { RESPONSE_ACTIONS, type NodeKind, type ResponseActionKey } from "@bloody/contracts";
import type { Queryable } from "../db/pool.js";
import type { Row } from "../repo/mappers.js";
import { ACTIVE_STATUSES } from "./incidents.js";

/**
 * An incident as NOVA sees it. What NOVA reads reaches an AI provider outside our control, so no
 * name of a person, account or device of the client's leaves with it: each is replaced by a
 * reference such as "Device 4c1f9a", made from its id. NOVA's answer uses the same references, and
 * the names are put back here before anyone reads it.
 */

/** What NOVA may suggest. Nothing that lets a device out again, changes one for good or wipes it. */
export const NOVA_ACTIONS = ["isolate_endpoint", "collect_evidence", "block_ip", "block_domain", "disable_identity", "revoke_sessions", "send_email"] as const satisfies readonly ResponseActionKey[];
export type NovaAction = (typeof NOVA_ACTIONS)[number];

export const MAX_CASES = 100;
const MAX_ALERTS = 15;
const MAX_ENTITIES = 25;

/** Accounts every computer has. Their name says what happened and nothing about anyone. */
const EVERYONES = new Set(["root", "admin", "administrator", "system", "local service", "network service", "guest", "nobody", "www-data", "daemon", "nt authority\\system", "krbtgt"]);

export const deviceRef = (id: string): string => `Device ${id.slice(0, 6).toLowerCase()}`;
export const personRef = (id: string): string => `Person ${id.slice(0, 6).toLowerCase()}`;

/** Addresses that only mean something inside the client's own network. */
const INTERNAL = new Set<string>(["private", "loopback", "link_local", "cgnat", "metadata"]);
/** What an alert can name that is neither a person nor a device of the client's. Any other kind of name is hidden. */
const NOT_NAMES = [
  "ip", "domain", "url", "hash", "file", "process", "indicator", "technique", "vulnerability", "threat_actor", "malware", "campaign", "incident", "investigation", "control", "policy", "internet",
] satisfies NodeKind[];
const PEOPLE = new Set<string>(["user", "identity", "group", "service_account", "credential", "session"] satisfies NodeKind[]);
const BASE64 = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])/g;
const READABLE = /^[\t\r\n\x20-\x7e\u00a0-\u024f]{8,}$/;
const REF = /\b(Device|Person) ([0-9a-f]{6})\b/gi;
const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const redactor = new Redactor({ secrets: true, pii: true, emails: true });

/** Swaps the names of one client's people and devices for references, and back. */
export class Names {
  private readonly refs = new Map<string, string>();
  private readonly labels = new Map<string, string>();
  private pattern: RegExp | null = null;

  add(ref: string, label: string, ...aliases: Array<string | null | undefined>): void {
    this.labels.set(ref.toLowerCase(), label);
    for (const a of [label, ...aliases]) {
      const name = a?.trim().toLowerCase();
      if (!name || name.length < 2 || EVERYONES.has(name) || this.refs.has(name)) continue;
      this.refs.set(name, ref);
      this.pattern = null;
    }
  }

  /** The reference that stands for this name, if there is one. */
  ref(name: string): string | undefined {
    return this.refs.get(name.trim().toLowerCase());
  }

  hide(text: string): string {
    // A script handed to PowerShell in Base64 is read first: a name inside it would go unnoticed, and NOVA can use the words.
    text = text.replace(BASE64, (raw) => {
      const words = ["utf16le" as const, "utf8" as const].map((as) => Buffer.from(raw, "base64").toString(as)).find((s) => READABLE.test(s));
      return words ? `[decoded: ${words}]` : raw;
    });
    if (this.refs.size > 0) {
      this.pattern ??= new RegExp(`(?<![\\p{L}\\p{N}_])(?:${[...this.refs.keys()].sort((a, b) => b.length - a.length).map(escape).join("|")})(?![\\p{L}\\p{N}_])`, "giu");
      text = text.replace(this.pattern, (m) => this.refs.get(m.toLowerCase()) ?? "[name]");
    }
    return redactor
      .redactText(text, new RedactionVault())
      .replace(/\[REDACTED:([a-z0-9_]+):[0-9a-f]{8}\]/g, (_, kind: string) => `[${kind.replaceAll("_", " ")} removed]`)
      .replace(/(\\Users\\|\/Users\/|\/home\/)(?!Person |(?:Public|Default|Shared)[\\/])[^\\/\s"']+/gi, "$1[user]")
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, (ip) => (INTERNAL.has(classifyIp(ip) ?? "") ? "[internal address]" : ip))
      .replace(/\bS-1-5-21(?:-\d+){3,4}\b/gi, "[account id]")
      .replace(/(?<![\p{L}\p{N}:])(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):[0-9a-f:]*:[0-9a-f:]*/giu, "[internal address]");
  }

  label(ref: string): string | undefined {
    return this.labels.get(ref.toLowerCase());
  }

  /** NOVA's words with the real names back in them, for our own staff. */
  show(text: string): string {
    return text.replace(REF, (ref) => this.labels.get(ref.toLowerCase()) ?? ref);
  }
}

/** Words that could be somebody's or something's name, in the forms the database stores them. */
export function candidates(texts: string[]): string[] {
  const out = new Set<string>();
  for (const text of texts) {
    const words = text.match(/[\p{L}\p{N}][\p{L}\p{N}._@\\$'-]*/gu) ?? [];
    words.forEach((raw, i) => {
      const word = raw.replace(/[.'-]+$/, "").toLowerCase();
      for (const w of [word, ...word.split("\\"), word.split("@")[0]!]) if (w.length >= 3 && w.length <= 300) out.add(w);
      const next = words[i + 1];
      if (next && /^\p{Lu}/u.test(raw) && /^\p{Lu}/u.test(next)) out.add(`${raw} ${next.replace(/[.'-]+$/, "")}`.toLowerCase());
    });
  }
  return [...out].slice(0, 20_000);
}

const bare = (principal: string) => principal.split("\\").pop()!.split("@")[0]!;

/** Somebody or something an alert names that Bloody has no record of, such as an account seen only in one event. */
interface Stranger {
  incident: string;
  kind: "Person" | "Device";
  label: string;
}

async function strangersIn(tx: Queryable, incidentIds: string[]): Promise<Stranger[]> {
  const { rows } = await tx.query<{ incident: string; kind: string; label: string }>(
    `SELECT DISTINCT ia.incident_id AS incident, e->>'kind' AS kind, coalesce(e->>'label', e->>'key') AS label
       FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id, jsonb_array_elements(a.entities) e
      WHERE ia.incident_id = ANY($1::uuid[]) AND e->>'kind' <> ALL($2::text[]) AND length(coalesce(e->>'label', e->>'key')) BETWEEN 2 AND 300 LIMIT 20000`,
    [incidentIds, NOT_NAMES],
  );
  return rows.map((r) => ({ incident: r.incident, kind: PEOPLE.has(r.kind) ? "Person" : "Device", label: r.label }));
}

/** Gives each stranger a reference, always the same one for the same name. Whoever Bloody does know keeps their own. */
function addStrangers(names: Names, organizationId: string, strangers: Stranger[]): Map<string, Set<string>> {
  const seen = new Map<string, Set<string>>();
  for (const s of strangers) {
    const short = (s.kind === "Person" ? bare(s.label) : s.label.split(".")[0]!).trim().toLowerCase();
    if (!short || EVERYONES.has(short)) continue;
    const known = names.ref(s.label) ?? names.ref(short);
    const ref = known ?? `${s.kind} ${createHash("sha256").update(`${organizationId}:${s.kind}:${short}`).digest("hex").slice(0, 6)}`;
    names.add(ref, names.label(ref) ?? s.label, s.label, short);
    if (!known || seen.get(s.incident)?.has(ref)) seen.set(s.incident, (seen.get(s.incident) ?? new Set()).add(ref));
  }
  return seen;
}

/** Everyone and everything of this client's that the texts mention, whether or not an incident lists them. */
export async function namesIn(tx: Queryable, organizationId: string, texts: string[], assetIds: string[], identityIds: string[]): Promise<Names> {
  const words = candidates(texts);
  const names = new Names();
  const assets = await tx.query<{ id: string; name: string; hostname: string | null; ip_addresses: string[] }>(
    `SELECT id, name, hostname, ip_addresses FROM assets
      WHERE organization_id = $1 AND (id = ANY($2::uuid[]) OR lower(name) = ANY($3::text[]) OR lower(hostname) = ANY($3::text[]) OR split_part(lower(hostname), '.', 1) = ANY($3::text[]) OR ip_addresses && $3::text[])
      ORDER BY created_at LIMIT 5000`,
    [organizationId, assetIds, words],
  );
  for (const a of assets.rows) names.add(deviceRef(a.id), a.hostname ?? a.name, a.name, (a.hostname ?? a.name).split(".")[0], ...a.ip_addresses);
  const people = await tx.query<{ id: string; principal: string; display_name: string | null }>(
    `SELECT id, principal, display_name FROM identities
      WHERE organization_id = $1 AND (id = ANY($2::uuid[]) OR lower(principal) = ANY($3::text[]) OR lower(display_name) = ANY($3::text[])
            OR split_part(regexp_replace(lower(principal), '^.*\\\\', ''), '@', 1) = ANY($3::text[]))
      ORDER BY created_at LIMIT 5000`,
    [organizationId, identityIds, words],
  );
  for (const p of people.rows) names.add(personRef(p.id), p.display_name ?? p.principal, p.principal, bare(p.principal));
  return names;
}

/** The names behind the references in NOVA's words. One that could be two different things stays a reference. */
export async function namesBehind(tx: Queryable, organizationId: string, incidentId: string, texts: string[]): Promise<Names> {
  const refs = [...new Set(texts.flatMap((t) => [...t.matchAll(REF)].map((m) => m[2]!.toLowerCase())))].slice(0, 500);
  const names = new Names();
  if (refs.length === 0) return names;
  const load = async (sql: string, ref: (id: string) => string) => {
    const { rows } = await tx.query<{ id: string; label: string }>(sql, [organizationId, refs]);
    const twice = rows.map((r) => ref(r.id)).filter((r, i, all) => all.indexOf(r) !== i);
    for (const r of rows) if (!twice.includes(ref(r.id))) names.add(ref(r.id), r.label);
  };
  await load("SELECT id, coalesce(hostname, name) AS label FROM assets WHERE organization_id = $1 AND left(id::text, 6) = ANY($2::text[])", deviceRef);
  await load("SELECT id, coalesce(display_name, principal) AS label FROM identities WHERE organization_id = $1 AND left(id::text, 6) = ANY($2::text[])", personRef);
  addStrangers(names, organizationId, await strangersIn(tx, [incidentId]));
  return names;
}

export interface NovaCase {
  incident_id: string;
  organisation_id: string;
  number: number;
  title: string;
  severity: string;
  status: string;
  detected_at: string;
  url: string;
  /** Everything else NOVA gets to read about it. */
  file: Record<string, unknown>;
}

const iso = (v: unknown) => (v ? new Date(v as string).toISOString().slice(0, 16) + "Z" : null);
const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);
const list = <T>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : []);

/** A cheap answer to "has anything NOVA may read changed?", so that a quiet minute costs nothing. */
export async function caseVersion(tx: Queryable): Promise<string> {
  const { rows } = await tx.query<{ v: string }>(
    `SELECT md5(coalesce(string_agg(v, ',' ORDER BY v), '')) AS v FROM (
       SELECT i.id || i.updated_at::text || coalesce((SELECT max(r.updated_at)::text FROM response_actions r WHERE r.incident_id = i.id), '') AS v
         FROM incidents i JOIN organizations o ON o.id = i.organization_id
        WHERE o.nova_allowed AND i.merged_into IS NULL AND i.status = ANY($1::text[])) x`,
    [ACTIVE_STATUSES],
  );
  return rows[0]!.v;
}

/** The open incidents of the clients NOVA may help with, the most serious first. ``only`` names one, whatever its state. */
export async function buildCases(tx: Queryable, home: string, canDo: (organizationId: string) => Promise<ReadonlySet<string>>, only: string | null = null): Promise<NovaCase[]> {
  const { rows: incidents } = await tx.query<Row>(
    `SELECT i.* FROM incidents i JOIN organizations o ON o.id = i.organization_id
      WHERE o.nova_allowed AND o.status IN ('active', 'onboarding') AND i.merged_into IS NULL AND CASE WHEN $2::uuid IS NULL THEN i.status = ANY($1::text[]) ELSE i.id = $2 END
      ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, i.detected_at DESC LIMIT ${MAX_CASES}`,
    [ACTIVE_STATUSES, only],
  );
  const out: NovaCase[] = [];
  for (const org of new Set(incidents.map((i) => String(i.organization_id)))) {
    const mine = incidents.filter((i) => i.organization_id === org);
    const ids = mine.map((i) => String(i.id));
    const alerts = (
      await tx.query<Row>(
        `SELECT * FROM (
           SELECT x.*, row_number() OVER (PARTITION BY of ORDER BY risk_score DESC, first_seen_at) AS n FROM (
             SELECT a.*, ia.incident_id AS of, row_number() OVER same AS copy, count(*) OVER (PARTITION BY ia.incident_id, a.title) AS times
               FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id WHERE ia.incident_id = ANY($1::uuid[])
             WINDOW same AS (PARTITION BY ia.incident_id, a.title ORDER BY a.risk_score DESC, a.first_seen_at)) x WHERE copy = 1) y
           LEFT JOIN LATERAL (SELECT doc FROM events WHERE id = y.event_ids[1] AND occurred_at BETWEEN y.first_seen_at - interval '1 day' AND y.last_seen_at + interval '1 day' LIMIT 1) e ON true
          WHERE n <= ${MAX_ALERTS} ORDER BY first_seen_at`,
        [ids],
      )
    ).rows;
    const assetIds = [...new Set(mine.flatMap((i) => list<string>(i.asset_ids)))];
    const identityIds = [...new Set(mine.flatMap((i) => list<string>(i.identity_ids)))];
    const assets = new Map((await tx.query<Row>("SELECT a.*, (SELECT g.status FROM agents g WHERE g.asset_id = a.id ORDER BY g.last_checkin_at DESC NULLS LAST LIMIT 1) AS agent, EXISTS (SELECT 1 FROM agents g WHERE g.asset_id = a.id AND g.engine = 'sciat' AND g.agent_token_hash IS NOT NULL) AS own_agent FROM assets a WHERE a.id = ANY($1::uuid[])", [assetIds])).rows.map((a) => [String(a.id), a]));
    const people = new Map((await tx.query<Row>("SELECT * FROM identities WHERE id = ANY($1::uuid[])", [identityIds])).rows.map((p) => [String(p.id), p]));
    const actions = (await tx.query<Row>("SELECT incident_id, action, target, status FROM response_actions WHERE incident_id = ANY($1::uuid[]) ORDER BY created_at DESC LIMIT 1000", [ids])).rows;
    const command = (a: Row) => {
      const p = (a.doc as { process?: { commandLine?: unknown; path?: unknown } } | null)?.process;
      return typeof p?.commandLine === "string" ? p.commandLine : typeof p?.path === "string" ? p.path : "";
    };
    // Names that are in the event itself, next to the command line that is sent.
    const inEvents = alerts.flatMap((a): Stranger[] => {
      const doc = (a.doc ?? {}) as { user?: { name?: string }; identity?: { principal?: string }; process?: { user?: string }; asset?: { hostname?: string; name?: string } };
      const found = (kind: Stranger["kind"], ...labels: unknown[]) => labels.flatMap((l) => (typeof l === "string" && l.length >= 2 ? [{ incident: String(a.of), kind, label: l.slice(0, 300) }] : []));
      return [...found("Person", doc.user?.name, doc.identity?.principal, doc.process?.user), ...found("Device", doc.asset?.hostname, doc.asset?.name)];
    });
    const strangers = [...(await strangersIn(tx, ids)), ...inEvents];
    const texts = [
      ...strangers.map((s) => s.label),
      ...mine.flatMap((i) => [String(i.title), String(i.summary ?? "")]),
      ...alerts.flatMap((a) => [String(a.title), ...list<string>(a.explanation), command(a)]),
      ...actions.map((r) => String((r.target as { label?: string } | null)?.label ?? "")),
    ];
    const names = await namesIn(tx, org, texts, assetIds, identityIds);
    const unlisted = addStrangers(names, org, strangers);
    const hide = (s: unknown, n: number) => cut(names.hide(String(s ?? "")), n);
    const possible = await canDo(org);

    for (const i of mine) {
      const own = alerts.filter((a) => a.of === i.id);
      const seen = new Map<string, Record<string, unknown>>();
      for (const hit of own.flatMap((a) => list<Record<string, unknown>>(a.indicators))) {
        const value = String(hit.value ?? "");
        // An address inside the client's network is not an indicator anyone outside can look up.
        if (!value || seen.has(value) || names.hide(value) !== value) continue;
        seen.set(value, { type: hit.type, value: cut(value, 300), ...(hit.malware ? { malware: hit.malware } : {}), ...(hit.threatActor ? { actor: hit.threatActor } : {}), confidence: hit.confidence });
      }
      out.push({
        incident_id: String(i.id),
        organisation_id: org,
        number: Number(i.number),
        title: hide(i.title, 300),
        severity: String(i.severity),
        status: String(i.status),
        detected_at: new Date(i.detected_at as string).toISOString(),
        url: `${home}/incidents/${String(i.id)}`,
        file: {
          summary: hide(i.summary, 1500),
          risk_score: Number(i.risk_score),
          first_seen: iso(i.first_seen_at),
          last_seen: iso(i.last_seen_at),
          techniques: list<{ id: string; name?: string }>(i.attack).slice(0, 15).map((t) => `${t.id}${t.name ? ` ${t.name}` : ""}`),
          devices: list<string>(i.asset_ids).slice(0, MAX_ENTITIES).flatMap((id) => {
            const a = assets.get(id);
            return a ? [{ ref: deviceRef(id), kind: a.kind, os: a.os, importance: a.criticality, internet_facing: a.internet_facing, protection: a.agent ?? "no agent" }] : [];
          }),
          people: list<string>(i.identity_ids).slice(0, MAX_ENTITIES).flatMap((id) => {
            const p = people.get(id);
            if (!p) return [];
            const account = bare(String(p.principal)).toLowerCase();
            return [{ ref: personRef(id), kind: p.kind, privileged: p.privileged, two_step_sign_in: p.mfa_enabled, enabled: p.enabled, ...(EVERYONES.has(account) ? { built_in_account: account } : {}) }];
          }),
          // Named in an alert, but Bloody has no record of them and so cannot act on them.
          not_in_inventory: [...(unlisted.get(String(i.id)) ?? [])].slice(0, MAX_ENTITIES),
          indicators: [...seen.values()].slice(0, MAX_ENTITIES),
          alert_count: Number(i.alert_count),
          alerts: own.map((a) => ({ at: iso(a.first_seen_at), severity: a.severity, title: hide(a.title, 200), ...(Number(a.times) > 1 ? { times: Number(a.times) } : {}), why: list<string>(a.explanation).filter((l) => !l.startsWith("Risk ")).slice(0, 3).map((l) => hide(l, 240)), ...(command(a) ? { command: hide(command(a), 600) } : {}) })),
          already_asked_for: actions.filter((r) => r.incident_id === i.id).slice(0, 15).map((r) => `${String(r.action)} ${hide((r.target as { label?: string } | null)?.label, 120)}: ${String(r.status)}`),
          // A device with our own agent cuts itself off; the catalog only knows about other tools.
          possible_actions: NOVA_ACTIONS.filter((a) => possible.has(a) || (a === "isolate_endpoint" && list<string>(i.asset_ids).some((id) => assets.get(id)?.own_agent))),
        },
      });
    }
  }
  return out;
}

export interface Suggestion {
  action: NovaAction;
  target: { kind: "asset" | "identity" | "indicator" | "incident"; id: string; label: string };
  why: string;
  subject?: string;
  body?: string;
}

/**
 * NOVA's suggestions, tied to real things. It may only point at what the incident itself holds:
 * NOVA reads text written by attackers, and must not be talked into naming anything else.
 */
export async function resolveSuggestions(tx: Queryable, incident: Row, raw: Array<{ action: string; target: string; why: string; subject?: string | undefined; body?: string | undefined }>, names: Names): Promise<Suggestion[]> {
  const out: Suggestion[] = [];
  const indicators = new Set(
    (await tx.query<{ value: string }>("SELECT DISTINCT lower(h->>'value') AS value FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id, jsonb_array_elements(a.indicators) h WHERE ia.incident_id = $1 LIMIT 2000", [incident.id])).rows.map((r) => r.value),
  );
  const only = (ids: string[], ref: (id: string) => string, wanted: string) => {
    const hits = ids.filter((id) => ref(id).toLowerCase() === wanted);
    return hits.length === 1 ? hits[0]! : null; // two that look alike: a person has to choose
  };
  for (const s of raw.slice(0, 8)) {
    const action = NOVA_ACTIONS.find((a) => a === s.action);
    if (!action) continue;
    const kind = RESPONSE_ACTIONS.find((a) => a.key === action)!.target;
    const wanted = s.target.trim().toLowerCase();
    const why = names.show(cut(s.why, 500));
    let target: Suggestion["target"] | null = null;
    if (kind === "asset" || kind === "identity") {
      const id = kind === "asset" ? only(list(incident.asset_ids), deviceRef, wanted) : only(list(incident.identity_ids), personRef, wanted);
      if (id) target = { kind, id, label: names.show(s.target.trim()) };
    } else if (kind === "indicator") {
      const isIp = classifyIp(wanted) !== null;
      if (indicators.has(wanted) && isIp === (action === "block_ip") && !/[\s/]/.test(wanted)) target = { kind, id: wanted, label: wanted };
    } else {
      target = { kind: "incident", id: String(incident.id), label: `#${String(incident.number)}` };
    }
    if (!target || out.some((o) => o.action === action && o.target.id === target.id)) continue;
    if (action !== "send_email") out.push({ action, target, why });
    else if (s.subject?.trim() && s.body?.trim()) out.push({ action, target, why, subject: names.show(cut(s.subject.trim().replace(/\s+/g, " "), 200)), body: names.show(cut(s.body.trim(), 8000)) });
  }
  return out;
}
