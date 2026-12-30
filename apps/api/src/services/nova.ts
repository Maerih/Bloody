import { EngineError, KIVULI_SOURCE, exchangeNova, receivedNova, type EngineClient, type NovaNote } from "@bloody/adapters";
import type { Principal } from "@bloody/contracts";
import { SYSTEM_ACTOR, writeAudit, type AuditActor } from "../audit/audit.js";
import type { Database, Queryable } from "../db/pool.js";
import { HttpError, badRequest, conflict, notFound } from "../http/errors.js";
import type { PipelineLogger } from "../pipeline/analytics.js";
import type { Row } from "../repo/mappers.js";
import { buildCases, caseVersion, namesBehind, resolveSuggestions, type NovaCase, type Suggestion } from "./nova-case.js";
import type { ResponseService, ResponseActionView } from "./response.js";

/**
 * NOVA helping with incidents. NOVA is the agent in Kivuli, and Bloody does all the calling:
 *
 *  - It sees only clients an administrator allowed, and never the name of a person or device.
 *  - It works on an incident when a person presses the button. Nothing starts it by itself.
 *  - What it suggests is text. A person asks for it, and then it is an ordinary response action
 *    that always waits for approval, whatever its risk.
 */

const RESEND_MS = 60 * 60_000;
/** After this a question is given up, so that the button works again. */
const GIVE_UP_MS = 60 * 60_000;
const QUESTIONS_PER_HOUR = 20;

export interface NovaState {
  organisations: string[];
  version: string;
  at: number;
}

export interface NovaNoteView {
  id: string;
  state: "asked" | "reading" | "answered" | "failed";
  /** False for a note someone had NOVA leave from Kivuli. */
  question: boolean;
  askedBy: string | null;
  body: string | null;
  suggestions: Array<Suggestion & { request: { id: string; status: string } | null }>;
  createdAt: string;
  answeredAt: string | null;
}

export interface NovaServiceDeps {
  db: Database;
  responses: ResponseService;
  publicUrl: string;
  log: PipelineLogger;
  now: () => number;
}

const useKey = (noteId: string, n: number) => `nova:${noteId}:${n}`;

export class NovaService {
  constructor(private readonly deps: NovaServiceDeps) {}

  // ─── Used by people ──────────────────────────────────────────────────────

  async allow(tx: Queryable, organizationId: string, allowed: boolean): Promise<boolean> {
    const { rowCount } = await tx.query("UPDATE organizations SET nova_allowed = $2 WHERE id = $1 AND nova_allowed IS DISTINCT FROM $2", [organizationId, allowed]);
    if (!allowed) await tx.query("UPDATE nova_notes SET state = 'failed', body = 'NOVA was switched off for this client before it answered.' WHERE organization_id = $1 AND state IN ('asked', 'reading')", [organizationId]);
    return (rowCount ?? 0) > 0;
  }

  async ask(tx: Queryable, actor: AuditActor, incident: Row, userId: string): Promise<void> {
    if (!(await this.allowed(tx, String(incident.organization_id)))) throw conflict("NOVA may not help with this client. An administrator allows it on the client's page.");
    if (incident.merged_into) throw conflict("This incident was merged into another one. Ask there.");
    const { rows } = await tx.query<{ n: number }>("SELECT count(*)::int AS n FROM nova_notes WHERE created_at > now() - interval '1 hour' AND coalesce(external_ref, '') NOT LIKE '%:note'");
    if (rows[0]!.n >= QUESTIONS_PER_HOUR) throw new HttpError(429, "nova_busy", `NOVA was asked ${QUESTIONS_PER_HOUR} times in the last hour, and each question costs money. Try again later.`);
    const made = await tx.query(
      "INSERT INTO nova_notes (tenant_id, organization_id, incident_id, state, asked_by) VALUES ($1, $2, $3, 'asked', $4) ON CONFLICT (tenant_id, incident_id) WHERE state IN ('asked', 'reading') DO NOTHING RETURNING id",
      [incident.tenant_id, incident.organization_id, incident.id, userId],
    );
    if ((made.rowCount ?? 0) === 0) throw conflict("NOVA is already looking at this incident.");
    await writeAudit(tx, actor, { action: "nova.asked", organizationId: String(incident.organization_id), targetKind: "incident", targetId: String(incident.id), details: { number: incident.number } });
  }

  async allowed(tx: Queryable, organizationId: string): Promise<boolean> {
    return (await tx.query<{ nova_allowed: boolean }>("SELECT nova_allowed FROM organizations WHERE id = $1", [organizationId])).rows[0]?.nova_allowed ?? false;
  }

  async notes(tx: Queryable, incidentId: string): Promise<NovaNoteView[]> {
    const { rows } = await tx.query<Row>(
      `SELECT n.*, coalesce(u.display_name, u.email) AS asker,
              coalesce((SELECT jsonb_object_agg(r.idempotency_key, jsonb_build_object('id', r.id, 'status', r.status)) FROM response_actions r
                         WHERE r.incident_id = n.incident_id AND r.idempotency_key LIKE 'nova:' || n.id || ':%'), '{}'::jsonb) AS requests
         FROM nova_notes n LEFT JOIN users u ON u.id = n.asked_by WHERE n.incident_id = $1 ORDER BY n.created_at DESC LIMIT 20`,
      [incidentId],
    );
    return rows.map((r) => ({
      id: String(r.id),
      state: r.state as NovaNoteView["state"],
      question: !(r.external_ref as string | null)?.endsWith(":note"),
      askedBy: (r.asker as string | null) ?? null,
      body: (r.body as string | null) ?? null,
      suggestions: (r.suggestions as Suggestion[]).map((s, n) => ({ ...s, request: (r.requests as Record<string, { id: string; status: string }>)[useKey(String(r.id), n)] ?? null })),
      createdAt: new Date(r.created_at as string).toISOString(),
      answeredAt: r.answered_at ? new Date(r.answered_at as string).toISOString() : null,
    }));
  }

  /** Ask for something NOVA suggested. From here on it is this person's request, and someone has to approve it. */
  async use(principal: Principal, actor: AuditActor, incident: Row, noteId: string, n: number, edited: { subject?: string | undefined; body?: string | undefined }): Promise<ResponseActionView> {
    const { suggestion, channels } = await this.deps.db.withTenant(principal.tenantId, async (tx) => {
      const { rows } = await tx.query<{ suggestions: Suggestion[] }>("SELECT suggestions FROM nova_notes WHERE id = $1 AND incident_id = $2", [noteId, incident.id]);
      const emails = await tx.query<{ id: string }>("SELECT id FROM notification_channels WHERE enabled AND kind = 'email' AND organization_id = $1 ORDER BY created_at LIMIT 5", [incident.organization_id]);
      return { suggestion: rows[0]?.suggestions[n], channels: emails.rows.map((c) => c.id) };
    });
    if (!suggestion) throw notFound("Suggestion");
    let parameters: Record<string, unknown> = {};
    if (suggestion.action === "send_email") {
      if (channels.length === 0) throw badRequest("No email address is set up for this client. Add one under SOAR, Notification Channels.");
      parameters = { channelIds: channels, subject: edited.subject ?? suggestion.subject, body: edited.body ?? suggestion.body };
    }
    return this.deps.responses.request(
      {
        tenantId: principal.tenantId,
        organizationId: String(incident.organization_id),
        action: suggestion.action,
        incidentId: String(incident.id),
        target: { kind: suggestion.target.kind, id: suggestion.target.id, label: suggestion.target.label },
        parameters,
        reason: `NOVA (AI) suggested this: ${suggestion.why || "no reason given"}`,
        requestedBy: { kind: "user", id: principal.id },
        via: "user",
        idempotencyKey: useKey(noteId, n),
        forceApproval: true,
      },
      actor,
    );
  }

  // ─── Talking to Kivuli, once a minute and when someone asks ──────────────

  async exchange(tenantId: string, row: Row, client: EngineClient): Promise<NovaState> {
    const connection = String(row.id);
    const last = ((row.sync_state as { nova?: NovaState } | null) ?? {}).nova ?? { organisations: [], version: "", at: 0 };
    const now = this.deps.now();
    const canDo = new Map<string, Promise<ReadonlySet<string>>>();
    const { organisations, version, cases, questions } = await this.deps.db.withTenant(tenantId, async (tx) => {
      await tx.query("UPDATE nova_notes SET state = 'failed', body = 'NOVA did not answer in time. Ask again.' WHERE state IN ('asked', 'reading') AND created_at < $1", [new Date(now - GIVE_UP_MS).toISOString()]);
      const orgs = (await tx.query<{ id: string }>("SELECT id FROM organizations WHERE nova_allowed AND status IN ('active', 'onboarding') ORDER BY id")).rows.map((o) => o.id);
      const current = orgs.length > 0 ? await caseVersion(tx) : "";
      const possible = (org: string) => {
        if (!canDo.has(org)) canDo.set(org, this.deps.responses.catalog(tx, org).then((all) => new Set<string>(all.filter((a) => a.executable).map((a) => a.key))));
        return canDo.get(org)!;
      };
      const home = this.deps.publicUrl.replace(/\/$/, "");
      const stale = current !== last.version || now - last.at >= RESEND_MS || now < last.at;
      const open = (await tx.query<{ id: string; incident_id: string; asked_by: string | null }>("SELECT id, incident_id, asked_by FROM nova_notes WHERE state = 'asked' ORDER BY created_at LIMIT 20")).rows;
      const asked: Array<{ id: string; person_id: string; case: NovaCase }> = [];
      for (const q of open) {
        const file = (await buildCases(tx, home, possible, q.incident_id))[0];
        if (file) asked.push({ id: q.id, person_id: q.asked_by ?? "", case: file });
      }
      return { organisations: orgs, version: current, cases: orgs.length > 0 && stale ? await buildCases(tx, home, possible) : null, questions: asked };
    });
    // Nobody allowed it, and Kivuli holds nothing: there is nothing to say.
    if (organisations.length === 0 && last.organisations.length === 0) return last;

    let answer;
    try {
      answer = await exchangeNova(client, { organisations, version, ...(cases ? { cases } : {}), ...(questions.length > 0 ? { questions } : {}) });
    } catch (err) {
      if (!(err instanceof EngineError && err.details.status === 404)) throw err;
      await this.deps.db.withTenant(tenantId, (tx) => tx.query("UPDATE nova_notes SET state = 'failed', body = 'Kivuli has to be updated before NOVA can help here.' WHERE state IN ('asked', 'reading')"));
      return last;
    }
    const sent = questions.map((q) => q.id);
    const { stored } = await this.deps.db.withTenant(tenantId, async (tx) => {
      if (sent.length > 0) await tx.query("UPDATE nova_notes SET state = 'reading' WHERE id = ANY($1::uuid[]) AND state = 'asked'", [sent]);
      const ids: number[] = [];
      for (const n of answer.notes) {
        await this.take(tx, tenantId, connection, n);
        ids.push(n.id);
      }
      // Kivuli no longer knows about it (restored from a backup, say): let the person ask again.
      const lost = answer.notes.flatMap((n) => (n.question_id ? [n.question_id] : []));
      await tx.query("UPDATE nova_notes SET state = 'failed', body = 'Kivuli lost this question. Ask again.' WHERE state = 'reading' AND NOT id = ANY($1::uuid[])", [[...answer.working, ...lost]]);
      return { stored: ids };
    });
    if (stored.length > 0) await receivedNova(client, stored);
    const state: NovaState = { organisations, version: answer.have, at: cases ? now : last.at };
    if (JSON.stringify(state) !== JSON.stringify(last)) {
      await this.deps.db.withTenant(tenantId, (tx) => tx.query("UPDATE integrations SET sync_state = sync_state || jsonb_build_object('nova', $2::jsonb) WHERE id = $1", [connection, JSON.stringify(state)]));
    }
    return state;
  }

  /** Keep what NOVA wrote, once, with the names put back and every suggestion checked against the incident itself. */
  private async take(tx: Queryable, tenantId: string, connection: string, n: NovaNote): Promise<void> {
    const { rows } = await tx.query<Row>("SELECT i.* FROM incidents i JOIN organizations o ON o.id = i.organization_id WHERE i.id = $1 AND o.nova_allowed", [n.incident_id]);
    const incident = rows[0];
    if (!incident) return; // deleted, or NOVA was switched off for this client meanwhile
    const org = String(incident.organization_id);
    const names = await namesBehind(tx, org, n.incident_id, [n.text, ...n.suggestions.flatMap((s) => [s.target, s.why, s.subject ?? "", s.body ?? ""])]);
    const body = names.show(n.text).slice(0, 20_000) || (n.state === "failed" ? "NOVA could not answer this time. Ask again." : "");
    const suggestions = n.state === "answered" ? await resolveSuggestions(tx, incident, n.suggestions, names) : [];
    const ref = `${connection}:${n.id}`;
    let done;
    if (n.question_id) {
      done = await tx.query("UPDATE nova_notes SET state = $2, body = $3, suggestions = $4::jsonb, external_ref = $5, answered_at = now() WHERE id = $1 AND incident_id = $6 AND state IN ('asked', 'reading') RETURNING id", [n.question_id, n.state, body, JSON.stringify(suggestions), ref, n.incident_id]);
    } else if (n.state === "answered" && body) {
      done = await tx.query(
        `INSERT INTO nova_notes (tenant_id, organization_id, incident_id, state, asked_by, body, suggestions, external_ref, answered_at)
         VALUES ($1, $2, $3, 'answered', (SELECT id FROM users WHERE id = $4::uuid), $5, $6::jsonb, $7, now()) ON CONFLICT (tenant_id, external_ref) WHERE external_ref IS NOT NULL DO NOTHING RETURNING id`,
        [tenantId, org, n.incident_id, n.person_id, body, JSON.stringify(suggestions), `${ref}:note`],
      );
    }
    if ((done?.rowCount ?? 0) > 0) {
      await writeAudit(tx, SYSTEM_ACTOR(tenantId, `integration:${connection}`), { action: `nova.${n.state}`, organizationId: org, targetKind: "incident", targetId: n.incident_id, details: { number: incident.number, suggestions: suggestions.map((s) => `${s.action}: ${s.target.label}`), source: KIVULI_SOURCE } });
    }
  }
}
