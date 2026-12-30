import {
  EngineError, kivuliContext, kivuliRef, openKivuli, pullHandoffs, pullKivuliIndicators, reportHandoff, sendOrganisations, sendStaff, KIVULI_SOURCE,
  type EngineClient, type IndicatorRecord, type KivuliClientView, type KivuliColleague, type KivuliContext, type KivuliHandoff, type KivuliNewClient, type KivuliOrganisation, type KivuliReport,
} from "@bloody/adapters";
import type { IndicatorType } from "@bloody/contracts";
import { normalizeIndicatorValue, type RiskEngine } from "@bloody/engines";
import { SYSTEM_ACTOR, writeAudit } from "../audit/audit.js";
import type { Database, Queryable } from "../db/pool.js";
import { HttpError } from "../http/errors.js";
import type { PipelineLogger } from "../pipeline/analytics.js";
import type { Row } from "../repo/mappers.js";
import type { QuotaService } from "./commercial.js";
import type { DomainEventBus } from "./domain-events.js";
import { createIncident } from "./incidents.js";
import type { IntegrationService } from "./integrations.js";
import type { IntelService, UpsertSummary } from "./intel.js";
import type { NovaService, NovaState } from "./nova.js";
import type { ResponseService } from "./response.js";

/**
 * The link with Kivuli, SCIAT's dark-web intelligence platform. Bloody does all the calling.
 *
 *  - Indicators, hourly: the full current list is compared with the stored one. New and changed
 *    entries are saved, entries Kivuli dropped are withdrawn, and new ones are matched against
 *    the last week of stored events. An indicator an analyst revoked here stays revoked.
 *  - Leaked accounts, every scheduler tick: each hand-off becomes one incident in the
 *    organization an analyst chose in Kivuli, plus a message to the client asking for the
 *    password reset that waits for approval. Progress is reported back until it is resolved.
 *  - Context, on request: what Kivuli knows about one observable.
 *  - Staff, every tick and at once when someone changes: this is the staff list for both
 *    platforms. Kivuli lets in the people an administrator there linked, with the same phone key
 *    or by "Open Kivuli" here, and closes their account when it is closed here.
 *  - Clients, every tick: Kivuli keeps the client list for both platforms. A client someone there
 *    asked to have here becomes an organization, and Kivuli's outside view of every shared client
 *    is kept for our own staff. Nothing is ever closed from there: devices stay protected.
 *  - NOVA, every tick and at once when someone asks: see nova.ts.
 */

const INDICATOR_INTERVAL_MS = 60 * 60_000;
const RETRY_AFTER_MS = 5 * 60_000;
const HUNT_DAYS = 7;
const BATCH = 500;
/** Marks entries withdrawn by Kivuli, to tell them from ones an analyst revoked by hand. */
const WITHDRAWN = "kivuli:withdrawn";

export interface KivuliServiceDeps {
  db: Database;
  integrations: IntegrationService;
  intel: IntelService;
  responses: ResponseService;
  risk: RiskEngine;
  quota: QuotaService;
  nova: NovaService;
  events: DomainEventBus;
  publicUrl: string;
  /** The domain passkeys belong to: Kivuli can use them only when it names the same one. */
  passkeyDomain: string;
  log: PipelineLogger;
  now: () => number;
}

interface StoredIndicator {
  id: string;
  external_ref: string;
  confidence: number;
  severity: string;
  malware: string | null;
  threat_actor: string | null;
  expires_at: string | Date | null;
  revoked: boolean;
  tags: string[];
}

export function unchanged(stored: StoredIndicator, r: IndicatorRecord): boolean {
  const expiry = (v: string | Date | null) => (v === null ? null : new Date(v).getTime());
  return (
    !stored.revoked &&
    Number(stored.confidence) === r.confidence &&
    stored.severity === r.severity &&
    stored.malware === r.malware &&
    stored.threat_actor === r.threatActor &&
    expiry(stored.expires_at) === expiry(r.expiresAt)
  );
}

/**
 * Storage tidies values further than the connector does (two links differing only in their
 * fragment, say, are one row). References follow the stored value, or two entries would take
 * turns overwriting that row on every run. Kivuli sends the most confident first; it is kept.
 */
export function oncePerStoredValue(records: IndicatorRecord[]): IndicatorRecord[] {
  const byRef = new Map<string, IndicatorRecord>();
  for (const r of records) {
    const externalRef = kivuliRef(r.type, normalizeIndicatorValue(r.type, r.value) ?? r.value);
    if (!byRef.has(externalRef)) byRef.set(externalRef, { ...r, externalRef });
  }
  return [...byRef.values()];
}

export function incidentSummary(h: KivuliHandoff, known: number): string {
  const kinds: Record<string, string> = { credential: "leaked password", stealer_log: "taken by malware on a device" };
  const line = (i: KivuliHandoff["items"][number]) => `- ${i.identity || "unnamed account"}${i.service ? ` on ${i.service}` : ""}: ${kinds[i.kind] ?? i.kind.replace(/_/g, " ")}, seen ${i.seen.slice(0, 10)} in ${i.source}`;
  const more = h.items.length > 50 ? [`- and ${h.items.length - 50} more, listed in Kivuli`] : [];
  return [
    `Kivuli found sign-in details for ${h.domain} outside the company. The passwords themselves were never stored.`,
    "",
    ...h.items.slice(0, 50).map(line),
    ...more,
    "",
    "What to do:",
    ...h.steps.map((s, n) => `${n + 1}. ${s}`),
    "",
    known > 0 ? `${known} of these accounts are known here and are linked to this incident.` : "None of these accounts are in Bloody's identity list yet.",
    ...(h.link ? [`Source: ${h.link}`] : []),
  ].join("\n");
}

export function resetRequest(h: KivuliHandoff): { subject: string; body: string } {
  const listed = h.accounts.slice(0, 50);
  return {
    subject: `Please reset ${h.total === 1 ? "a leaked password" : `${h.total} leaked passwords`} at ${h.domain}`,
    body: [
      `We found sign-in details for ${h.domain} in leaked data. We do not hold the passwords, but someone else may.`,
      "",
      "Accounts:",
      ...listed.map((a) => `- ${a}`),
      ...(h.accounts.length > listed.length ? [`- and ${h.accounts.length - listed.length} more, which we can send you`] : []),
      "",
      "Please:",
      ...h.steps.map((s, n) => `${n + 1}. ${s}`),
      "",
      "Tell us when this is done, or if any of these accounts is not yours.",
    ].join("\n"),
  };
}

/** Roles that make nobody a colleague, even when they cover every organization. */
const NOT_STAFF = ["customer_viewer", "api_service", "demo_viewer"];
/** Someone else ended these sessions, so Kivuli ends its own from before then too. */
const ENDED_BY_ADMIN = ["signed_out_by_admin", "sign_in_reset", "password_reset", "mfa_reset"];

export class KivuliService {
  private readonly turns = new Map<string, Promise<unknown>>();

  constructor(private readonly deps: KivuliServiceDeps) {}

  /** Called by the scheduler. Returns how many connections were contacted. */
  async syncDue(tenantId: string): Promise<number> {
    const rows = await this.connections(tenantId);
    let n = 0;
    for (const row of rows) {
      const state = (row.sync_state as { retryAfter?: number } | null) ?? {};
      if (state.retryAfter && state.retryAfter > this.deps.now()) continue;
      n++;
      const last = row.last_sync_at ? new Date(row.last_sync_at as string).getTime() : 0;
      let error: string | null = null;
      if (this.deps.now() - last >= INDICATOR_INTERVAL_MS) {
        const outcome = await this.deps.integrations.sync(tenantId, row, "system:scheduler");
        if (outcome.status === "failed") error = outcome.message;
      } else {
        try {
          await this.exchange(tenantId, row, await this.deps.integrations.kivuliClient(tenantId, row));
        } catch (err) {
          error = err instanceof Error ? err.message.slice(0, 500) : "Kivuli could not be reached";
        }
      }
      if (error) {
        // Kivuli being down must not slow every scheduler tick, so it is left alone for a few minutes.
        await this.deps.db.withTenant(tenantId, (tx) =>
          tx.query("UPDATE integrations SET status = 'failing', last_error = $2, sync_state = sync_state || jsonb_build_object('retryAfter', $3::bigint) WHERE id = $1", [row.id, error, this.deps.now() + RETRY_AFTER_MS]),
        );
      } else if (row.status === "failing" || state.retryAfter) {
        await this.deps.db.withTenant(tenantId, (tx) => tx.query("UPDATE integrations SET status = 'healthy', last_error = NULL, sync_state = sync_state - 'retryAfter' WHERE id = $1", [row.id]));
      }
    }
    return n;
  }

  /** Everything at once: the sync button, and the hourly run. */
  async sync(tenantId: string, row: Row): Promise<{ summary: UpsertSummary; message: string; state: Record<string, unknown>; report: Record<string, unknown> }> {
    const client = await this.deps.integrations.kivuliClient(tenantId, row);
    const leaks = await this.exchange(tenantId, row, client);
    const { summary, withdrawn, matches } = await this.indicators(tenantId, (row.organization_id as string | null) ?? null, client);
    const parts = [`${summary.created} new, ${summary.updated} updated and ${withdrawn} withdrawn indicator(s)`];
    if (matches > 0) parts.push(`${matches} match(es) in recent events`);
    if (leaks.created > 0) parts.push(`${leaks.created} incident(s) opened from leaked accounts`);
    if (leaks.added > 0) parts.push(`${leaks.added} organization(s) made for Kivuli's clients`);
    return { summary, message: parts.join(", "), state: { ...(leaks.linked ? { staff: leaks.linked } : {}), ...(leaks.clients ? { clients: leaks.clients } : {}), ...(leaks.nova ? { nova: leaks.nova } : {}) }, report: { received: summary.received, created: summary.created, updated: summary.updated, revoked: withdrawn, skipped: summary.skipped.length, matches, incidents: leaks.created } };
  }

  /** What Kivuli knows about one observable, or that it is not connected. */
  async context(tenantId: string, type: IndicatorType, value: string): Promise<{ connected: false } | ({ connected: true } & KivuliContext)> {
    const row = (await this.connections(tenantId))[0];
    if (!row) return { connected: false };
    try {
      return { connected: true, ...(await kivuliContext(await this.deps.integrations.kivuliClient(tenantId, row), type, value)) };
    } catch (err) {
      if (err instanceof HttpError) throw err;
      if ((err as { code?: unknown } | null)?.code === "unauthorized") {
        throw new HttpError(502, "kivuli_key_refused", "Kivuli no longer accepts this connection's key. Make a new one on its Bloody link page and save it under Integrations.");
      }
      throw new HttpError(502, "kivuli_unreachable", "Kivuli could not answer just now. Try again in a minute.");
    }
  }

  // ─── Clients ─────────────────────────────────────────────────────────────

  /** Kivuli's outside view of one organization, as of the last tick. Null when it is not a client there. */
  async client(tenantId: string, organizationId: string): Promise<{ connected: false } | { connected: true; client: KivuliClientView | null; email: boolean }> {
    const row = await this.ownConnection(tenantId);
    if (!row) return { connected: false };
    const all = ((row.sync_state as { clients?: KivuliClientView[] } | null) ?? {}).clients ?? [];
    return { connected: true, client: all.find((c) => c.organisation_id === organizationId) ?? null, email: (await this.emailChannels(tenantId, organizationId)).length > 0 };
  }

  /** Every organization Kivuli may hear about, with how it is doing. */
  private async organisations(tenantId: string, connection: string, scope: string | null): Promise<KivuliOrganisation[]> {
    const { rows } = await this.deps.db.withTenant(tenantId, (tx) =>
      tx.query<{ id: string; name: string; industry: string | null; client: string | null; devices: number; incidents: number; urgent: number }>(
        `SELECT o.id, o.name, o.industry, CASE WHEN o.external_source = $2 AND o.external_ref LIKE $3 || ':%' THEN split_part(o.external_ref, ':', 2) END AS client,
                coalesce(a.n, 0)::int AS devices, coalesce(i.n, 0)::int AS incidents, coalesce(i.urgent, 0)::int AS urgent
           FROM organizations o
           LEFT JOIN (SELECT organization_id, count(*) AS n FROM agents GROUP BY 1) a ON a.organization_id = o.id
           LEFT JOIN (SELECT organization_id, count(*) AS n, count(*) FILTER (WHERE severity IN ('critical', 'high')) AS urgent
                        FROM incidents WHERE status IN ('new', 'triage', 'investigating', 'contained') GROUP BY 1) i ON i.organization_id = o.id
          WHERE o.status IN ('active', 'onboarding') AND ($1::uuid IS NULL OR o.id = $1) ORDER BY o.name LIMIT 2000`,
        [scope, KIVULI_SOURCE, connection],
      ),
    );
    return rows.map((o) => ({
      id: o.id, name: o.name, url: `${this.home()}/organizations?id=${o.id}`, devices: o.devices, incidents: o.incidents, urgent: o.urgent,
      ...(o.client ? { client_id: Number(o.client) } : {}), ...(o.industry ? { industry: o.industry.slice(0, 100) } : {}),
    }));
  }

  /**
   * Make an organization for a client of Kivuli's, once. The reference names this connection too:
   * the same number in another Kivuli is another client, whose leaks must not land here.
   */
  private async makeOrganisation(tenantId: string, connection: string, c: KivuliNewClient): Promise<"made" | "there" | { refused: string }> {
    const ref = `${connection}:${c.client_id}`;
    try {
      return await this.deps.db.withTenant(tenantId, async (tx) => {
        await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`kivuli:${tenantId}:organisations`]);
        const { rows } = await tx.query<{ name: string; status: string }>("SELECT name, status FROM organizations WHERE external_source = $1 AND external_ref = $2", [KIVULI_SOURCE, ref]);
        if (rows[0]) return ["active", "onboarding"].includes(rows[0].status) ? "there" : { refused: `${rows[0].name} is ${rows[0].status} in Bloody. Open it again there first.` };
        await this.deps.quota.assertCapacity(tx, tenantId, "organizations", 1);
        const slug = await this.freeSlug(tx, c.name);
        const made = await tx.query<{ id: string }>(
          "INSERT INTO organizations (tenant_id, name, slug, industry, status, external_source, external_ref) VALUES ($1, $2, $3, $4, 'onboarding', $5, $6) RETURNING id",
          [tenantId, c.name, slug, c.industry || null, KIVULI_SOURCE, ref],
        );
        const id = made.rows[0]!.id;
        await writeAudit(tx, SYSTEM_ACTOR(tenantId, `integration:${connection}`), { action: "organization.created", organizationId: id, targetKind: "organization", targetId: id, details: { name: c.name, slug, kivuliClient: c.client_id } });
        return "made";
      });
    } catch (err) {
      if (err instanceof HttpError && err.statusCode < 500) return { refused: `${err.message} in Bloody.` };
      throw err;
    }
  }

  private async freeSlug(tx: Queryable, name: string): Promise<string> {
    const plain = name.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 55).replace(/-+$/, "");
    const base = plain.length >= 2 ? plain : `client-${plain}`.replace(/-+$/, "");
    const taken = new Set((await tx.query<{ slug: string }>("SELECT slug FROM organizations WHERE slug = $1 OR slug LIKE $1 || '-%'", [base])).rows.map((r) => r.slug));
    let slug = base;
    for (let n = 2; taken.has(slug); n++) slug = `${base}-${n}`;
    return slug;
  }

  /** Tell Kivuli who we look after, and take on the clients it was asked to pass on. */
  private async tellOrganisations(tenantId: string, row: Row, client: EngineClient, own: boolean): Promise<{ orgs: KivuliOrganisation[]; added: number; clients: KivuliClientView[] | null }> {
    const connection = String(row.id);
    const scope = (row.organization_id as string | null) ?? null;
    let orgs = await this.organisations(tenantId, connection, scope);
    let answer = await sendOrganisations(client, orgs);
    let added = 0;
    if (own && answer.create.length > 0) {
      const refused: Array<{ client_id: number; reason: string }> = [];
      for (const c of answer.create) {
        const done = await this.makeOrganisation(tenantId, connection, c);
        if (done === "made") added++;
        else if (done !== "there") refused.push({ client_id: c.client_id, reason: done.refused });
      }
      orgs = await this.organisations(tenantId, connection, scope);
      answer = await sendOrganisations(client, orgs, refused);
    }
    if (!own) return { orgs, added, clients: null };
    const ours = new Set(orgs.map((o) => o.id));
    const clients = answer.clients.filter((c) => ours.has(c.organisation_id));
    await this.deps.db.withTenant(tenantId, (tx) =>
      tx.query("UPDATE integrations SET sync_state = sync_state || jsonb_build_object('clients', $2::jsonb) WHERE id = $1 AND sync_state->'clients' IS DISTINCT FROM $2::jsonb", [row.id, JSON.stringify(clients)]),
    );
    return { orgs, added, clients };
  }

  private home(): string {
    return this.deps.publicUrl.replace(/\/$/, "");
  }

  // ─── Staff ───────────────────────────────────────────────────────────────

  /** A one-time address that signs this person in to Kivuli. The caller has just checked who they are. */
  async open(tenantId: string, userId: string): Promise<string> {
    const row = await this.ownConnection(tenantId);
    if (!row) throw new HttpError(409, "kivuli_not_connected", "Kivuli is not connected. An administrator connects it under Integrations.");
    try {
      return await openKivuli(await this.deps.integrations.kivuliClient(tenantId, row), userId);
    } catch (err) {
      if (err instanceof EngineError && err.details.status === 404) throw new HttpError(409, "kivuli_no_access", "You have no Kivuli account yet. An administrator gives you one in Kivuli, on its Bloody link page.");
      if (err instanceof HttpError) throw err;
      throw new HttpError(502, "kivuli_unreachable", "Kivuli could not answer just now. Try again in a minute.");
    }
  }

  /** Someone's account or keys changed: tell Kivuli now instead of at the next tick, which is also the retry. */
  staffChanged(tenantId: string): void {
    void this.tellStaffNow(tenantId).catch((err: unknown) => this.deps.log.warn({ err: err instanceof Error ? err.message : String(err) }, "telling Kivuli about a staff change failed; it is told again on the next run"));
  }

  /** Everything still being said has been said. */
  async idle(): Promise<void> {
    await Promise.allSettled(this.turns.values());
  }

  /** Someone asked NOVA something, or it may now read more or less: say so now instead of at the next tick. */
  novaChanged(tenantId: string): void {
    void this.tellNova(tenantId);
  }

  /** Whether there is a connection NOVA could use. */
  async connected(tenantId: string): Promise<boolean> {
    return (await this.ownConnection(tenantId)) !== undefined;
  }

  /** Trouble with NOVA must not hold up leaked accounts, so it is only noted; the next run tries again. */
  private tellNova(tenantId: string): Promise<NovaState | null> {
    return this.inTurn(`${tenantId}:nova`, async () => {
      let last: NovaState | null = null;
      try {
        const row = await this.ownConnection(tenantId);
        if (!row) return null;
        last = (row.sync_state as { nova?: NovaState } | null)?.nova ?? null;
        return await this.deps.nova.exchange(tenantId, row, await this.deps.integrations.kivuliClient(tenantId, row));
      } catch (err) {
        this.deps.log.warn({ err: err instanceof Error ? err.message : String(err) }, "talking to NOVA failed; it is tried again on the next run");
        return last;
      }
    });
  }

  private async tellStaffNow(tenantId: string): Promise<void> {
    await this.inTurn(tenantId, async () => {
      const row = await this.ownConnection(tenantId);
      if (row) await this.tellStaff(tenantId, row, await this.deps.integrations.kivuliClient(tenantId, row));
    });
  }

  /** One list at a time: an older one arriving last would reopen an account that was just closed. */
  private inTurn<T>(what: string, fn: () => Promise<T>): Promise<T> {
    const turn = (this.turns.get(what) ?? Promise.resolve()).then(fn, fn);
    this.turns.set(what, turn);
    const done = () => void (this.turns.get(what) === turn && this.turns.delete(what));
    turn.then(done, done);
    return turn;
  }

  private async tellStaff(tenantId: string, row: Row, client: EngineClient): Promise<string[] | null> {
    const people = await this.staff(tenantId);
    if (people.length === 0) return null;
    const linked = await sendStaff(client, { people, passkey_domain: this.deps.passkeyDomain, address: this.deps.publicUrl });
    await this.deps.db.withTenant(tenantId, (tx) =>
      tx.query("UPDATE integrations SET sync_state = sync_state || jsonb_build_object('staff', $2::jsonb) WHERE id = $1 AND sync_state->'staff' IS DISTINCT FROM $2::jsonb", [row.id, JSON.stringify(linked)]),
    );
    return linked;
  }

  /** Everyone with a role across all organizations, their own or through a team. Client users are never on this list. */
  private async staff(tenantId: string): Promise<KivuliColleague[]> {
    const { rows } = await this.deps.db.withTenant(tenantId, (tx) =>
      tx.query<{ id: string; email: string; display_name: string | null; active: boolean; keys: KivuliColleague["keys"]; signed_out_at: string | Date | null }>(
        `SELECT u.id, u.email, u.display_name, u.status <> 'disabled' AS active,
                coalesce((SELECT jsonb_agg(jsonb_build_object('id', k.credential_id, 'public_key', k.public_key, 'name', k.name, 'synced', k.synced) ORDER BY k.created_at)
                            FROM sign_in_keys k WHERE k.user_id = u.id AND k.kind = 'passkey'), '[]'::jsonb) AS keys,
                (SELECT max(s.revoked_at) FROM sessions s WHERE s.user_id = u.id AND s.revoked_reason = ANY($2::text[])) AS signed_out_at
           FROM users u
          WHERE EXISTS (
                  SELECT 1 FROM role_bindings b
                   WHERE b.organization_id IS NULL AND b.role <> ALL($1::text[])
                     AND (b.principal_kind = 'user' AND b.principal_id = u.id
                          OR b.principal_kind = 'team' AND EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = b.principal_id AND m.user_id = u.id)))
          ORDER BY u.created_at LIMIT 500`,
        [NOT_STAFF, ENDED_BY_ADMIN],
      ),
    );
    return rows.map((r) => ({ id: r.id, email: r.email, name: (r.display_name ?? "").slice(0, 120), active: r.active, keys: r.keys, signed_out_at: r.signed_out_at ? new Date(r.signed_out_at).toISOString() : null }));
  }

  /** The connection that covers the whole account. One made for a single client says nothing about our staff. */
  private async ownConnection(tenantId: string): Promise<Row | undefined> {
    return (await this.connections(tenantId)).find((c) => c.organization_id === null);
  }

  private connections(tenantId: string): Promise<Row[]> {
    return this.deps.db.withTenant(tenantId, async (tx) => (await tx.query<Row>("SELECT * FROM integrations WHERE kind = 'kivuli' AND enabled AND credential_ref IS NOT NULL ORDER BY (organization_id IS NOT NULL), created_at")).rows);
  }

  // ─── Indicators ──────────────────────────────────────────────────────────

  private async indicators(tenantId: string, organizationId: string | null, client: EngineClient): Promise<{ summary: UpsertSummary; withdrawn: number; matches: number }> {
    const pulled = await pullKivuliIndicators(client);
    pulled.records = oncePerStoredValue(pulled.records);
    const stored = await this.deps.db.withTenant(tenantId, async (tx) =>
      (
        await tx.query<StoredIndicator>(
          "SELECT id, external_ref, confidence, severity, malware, threat_actor, expires_at, revoked, tags FROM indicators WHERE source = $1 AND organization_id IS NOT DISTINCT FROM $2::uuid AND external_ref IS NOT NULL",
          [KIVULI_SOURCE, organizationId],
        )
      ).rows,
    );
    const known = new Map(stored.map((s) => [s.external_ref, s]));
    const byAnalyst = (s: StoredIndicator) => s.revoked && !s.tags.includes(WITHDRAWN);
    const changed = pulled.records.filter((r) => {
      const s = known.get(r.externalRef);
      return !s || (!byAnalyst(s) && !unchanged(s, r));
    });

    const summary: UpsertSummary = { received: pulled.records.length + pulled.skipped.length, created: 0, updated: 0, revoked: 0, skipped: [...pulled.skipped], indicatorIds: [] };
    for (let i = 0; i < changed.length; i += BATCH) {
      const part = await this.deps.db.withTenant(tenantId, (tx) => this.deps.intel.upsertRecords(tx, tenantId, organizationId, changed.slice(i, i + BATCH)));
      summary.created += part.created;
      summary.updated += part.updated;
      summary.skipped.push(...part.skipped);
      summary.indicatorIds.push(...part.indicatorIds);
    }

    // An empty list means something is wrong at the other end, not that every threat has gone.
    let withdrawn = 0;
    if (pulled.complete && pulled.records.length > 0) {
      const current = new Set(pulled.records.map((r) => r.externalRef));
      const saved = new Set(summary.indicatorIds);
      const gone = stored.filter((s) => !s.revoked && !current.has(s.external_ref) && !saved.has(s.id)).map((s) => s.id);
      if (gone.length > 0) {
        withdrawn = await this.deps.db.withTenant(tenantId, async (tx) =>
          (await tx.query("UPDATE indicators SET revoked = true, tags = array_append(tags, $2), expires_at = LEAST(coalesce(expires_at, now()), now()) WHERE id = ANY($1::uuid[])", [gone, WITHDRAWN])).rowCount ?? 0,
        );
      }
    }
    summary.revoked = withdrawn;

    // Live events are matched as they arrive; only entries new to Bloody need a look back.
    const before = new Set(stored.filter((s) => !s.revoked).map((s) => s.id));
    const fresh = summary.indicatorIds.filter((id) => !before.has(id));
    let matches = 0;
    for (let i = 0; i < fresh.length; i += BATCH) {
      matches += (await this.deps.intel.retroHunt(tenantId, organizationId ? [organizationId] : null, { indicatorIds: fresh.slice(i, i + BATCH), lookbackDays: HUNT_DAYS })).matches;
    }
    return { summary, withdrawn, matches };
  }

  // ─── Leaked accounts ─────────────────────────────────────────────────────

  private async exchange(tenantId: string, row: Row, client: EngineClient): Promise<{ created: number; added: number; linked: string[] | null; clients: KivuliClientView[] | null; nova: NovaState | null }> {
    const own = row.organization_id === null && (await this.ownConnection(tenantId))?.id === row.id;
    const { orgs, added, clients } = await this.tellOrganisations(tenantId, row, client, own);
    const { waiting, unreadable, open } = await pullHandoffs(client);
    const allowed = new Set(orgs.map((o) => o.id));
    let created = 0;
    const attempt = async (id: number, fn: () => Promise<void>) => {
      try {
        await fn();
      } catch (err) {
        this.deps.log.warn({ handoff: id, err: err instanceof Error ? err.message : String(err) }, "a Kivuli hand-off failed; it is tried again on the next run");
      }
    };
    for (const id of unreadable) await attempt(id, () => reportHandoff(client, id, { state: "refused", note: "Bloody could not read it. The two platforms may be on different versions." }));
    for (const h of waiting) {
      await attempt(h.id, async () => {
        if (!allowed.has(h.organisation_id)) return reportHandoff(client, h.id, { state: "refused", note: "That organisation is not active in Bloody." });
        const incident = await this.openIncident(tenantId, h, row);
        if (incident.created) created++;
        const note = await this.proposeReset(tenantId, h, incident.id);
        await reportHandoff(client, h.id, { ...this.progress(incident), note });
      });
    }
    for (const o of open) {
      await attempt(o.id, async () => {
        const incident = await this.incident(tenantId, o.incident_id);
        if (!incident) return reportHandoff(client, o.id, { state: "refused", note: "The incident was deleted in Bloody." });
        if (incident.status !== o.incident_status || incident.id !== o.incident_id) await reportHandoff(client, o.id, this.progress(incident));
      });
    }
    const nova = own ? await this.tellNova(tenantId) : null;
    return { created, added, clients, nova, linked: own ? await this.inTurn(tenantId, () => this.tellStaff(tenantId, row, client)) : null };
  }

  private progress(i: { id: string; number: number; status: string }): KivuliReport {
    return { state: "open", incident_id: i.id, incident_number: i.number, incident_status: i.status, incident_url: `${this.home()}/incidents/${i.id}` };
  }

  /** The incident, or the one it was merged into. */
  private async incident(tenantId: string, id: string): Promise<{ id: string; number: number; status: string } | null> {
    return this.deps.db.withTenant(tenantId, async (tx) => {
      let next: string | null = id;
      for (let hop = 0; next && hop < 5; hop++) {
        const { rows }: { rows: Row[] } = await tx.query<Row>("SELECT id, number, status, merged_into FROM incidents WHERE id = $1", [next]);
        if (!rows[0]) return null;
        if (!rows[0].merged_into) return { id: String(rows[0].id), number: Number(rows[0].number), status: String(rows[0].status) };
        next = String(rows[0].merged_into);
      }
      return null;
    });
  }

  private async openIncident(tenantId: string, h: KivuliHandoff, row: Row): Promise<{ id: string; number: number; status: string; created: boolean }> {
    const ref = `handoff:${h.id}`;
    const result = await this.deps.db.withTenant(tenantId, async (tx) => {
      // The button and the scheduler can run together; only one of them may open the incident.
      await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`kivuli:${tenantId}:${ref}`]);
      const { rows } = await tx.query<Row>("SELECT id, number, status FROM incidents WHERE external_source = $1 AND external_ref = $2 AND organization_id = $3", [KIVULI_SOURCE, ref, h.organisation_id]);
      if (rows[0]) return { id: String(rows[0].id), number: Number(rows[0].number), status: String(rows[0].status), view: null };
      const identities = await tx.query<{ id: string }>("SELECT id FROM identities WHERE organization_id = $1 AND kind = 'user' AND lower(principal) = ANY($2::text[]) LIMIT 200", [h.organisation_id, h.accounts.map((a) => a.toLowerCase())]);
      const view = await createIncident(
        tx,
        this.deps.risk,
        SYSTEM_ACTOR(tenantId, `integration:${String(row.id)}`),
        {
          tenantId,
          organizationId: h.organisation_id,
          title: h.title.length >= 3 ? h.title : `Leaked accounts at ${h.domain}`,
          summary: incidentSummary(h, identities.rows.length),
          severity: h.severity,
          alertIds: [],
          assetIds: [],
          identityIds: identities.rows.map((i) => i.id),
          attack: [{ id: "T1078", name: "Valid Accounts", tactic: "initial-access" }],
          createdBy: `integration:${KIVULI_SOURCE}`,
          external: { source: KIVULI_SOURCE, ref },
        },
        (err) => this.deps.log.warn({ err: err instanceof Error ? err.message : String(err) }, "linking a Kivuli incident into the graph failed"),
      );
      return { id: view.id, number: view.number, status: view.status, view };
    });
    if (result.view) {
      this.deps.events.publish({
        tenantId,
        organizationId: h.organisation_id,
        event: "incident.created",
        occurredAt: new Date(this.deps.now()).toISOString(),
        severity: result.view.severity,
        subject: { kind: "incident", id: result.id, label: result.view.title },
        data: { number: result.number, riskScore: result.view.riskScore, summary: result.view.summary, source: KIVULI_SOURCE },
      });
    }
    return { id: result.id, number: result.number, status: result.status, created: result.view !== null };
  }

  private emailChannels(tenantId: string, organizationId: string): Promise<Array<{ id: string }>> {
    return this.deps.db.withTenant(tenantId, async (tx) => (await tx.query<{ id: string }>("SELECT id FROM notification_channels WHERE enabled AND kind = 'email' AND organization_id = $1 ORDER BY created_at LIMIT 5", [organizationId])).rows);
  }

  /** Draft the message asking the client to reset the passwords. It is sent only once a person approves it. */
  private async proposeReset(tenantId: string, h: KivuliHandoff, incidentId: string): Promise<string> {
    const channels = await this.emailChannels(tenantId, h.organisation_id);
    if (channels.length === 0) return "The incident lists the reset steps. No email channel is set up for this client in Bloody, so contact them yourself.";
    const { subject, body } = resetRequest(h);
    await this.deps.responses.request(
      {
        tenantId,
        organizationId: h.organisation_id,
        action: "send_email",
        incidentId,
        target: { kind: "incident", id: incidentId },
        parameters: { channelIds: channels.map((c) => c.id), subject, body },
        reason: `Ask the client to reset ${h.total === 1 ? "the leaked password" : "the leaked passwords"} Kivuli found at ${h.domain}`,
        requestedBy: { kind: "service", id: KIVULI_SOURCE },
        via: "user",
        idempotencyKey: `kivuli:${h.id}:${incidentId}`,
        forceApproval: true,
      },
      SYSTEM_ACTOR(tenantId, KIVULI_SOURCE),
    );
    return "An email asking the client to reset these passwords is waiting for approval in Bloody.";
  }
}
