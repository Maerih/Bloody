import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { Uuid } from "@bloody/contracts";
import { actorFromRequest, recordAudit } from "../audit/audit.js";
import { assertRecordAccess, orgScopeFor, requireAuth, requirePermission } from "../auth/rbac.js";
import { confirmAction } from "../auth/step-up.js";
import type { AppServices } from "../context.js";
import { forbidden } from "../http/errors.js";
import { IdParam } from "../http/params.js";
import { loadOne, parse } from "./util.js";

const Allow = z.object({ allowed: z.boolean() }).strict();
const NoteParam = z.object({ id: Uuid, noteId: Uuid, n: z.coerce.number().int().min(0).max(20) });
const Use = z.object({ subject: z.string().trim().min(1).max(200).optional(), body: z.string().trim().min(1).max(10_000).optional() }).strict();

/**
 * NOVA, the agent in Kivuli, helping with incidents. Its answers draw on what Kivuli knows, which
 * can name other victims, so like all of Kivuli they are for SCIAT's own staff and never for a
 * client's login.
 */
export async function novaRoutes(app: FastifyInstance, s: AppServices): Promise<void> {
  const cti = { module: "cti" as const };
  const staffOnly = (request: FastifyRequest) => {
    const auth = requireAuth(request);
    if (orgScopeFor(auth, "intel:read") !== "all") throw forbidden("NOVA's answers are for SCIAT analysts");
    return auth;
  };

  app.get("/incidents/:id/nova", { config: cti }, async (request) => {
    const auth = staffOnly(request);
    const { id } = parse(IdParam, request.params);
    const connected = await s.kivuli.connected(auth.tenantId);
    return s.db.withTenant(auth.tenantId, async (tx) => {
      const incident = await loadOne(tx, "incidents", id, "Incident");
      assertRecordAccess(request, "incident:read", String(incident.organization_id), "Incident");
      return { connected, allowed: await s.nova.allowed(tx, String(incident.organization_id)), notes: await s.nova.notes(tx, id) };
    });
  });

  app.post("/incidents/:id/nova", { config: { ...cti, audit: false } }, async (request, reply) => {
    const auth = staffOnly(request);
    const { id } = parse(IdParam, request.params);
    if (auth.principal.kind !== "user") throw forbidden("Only a signed-in person can ask NOVA");
    if (!(await s.kivuli.connected(auth.tenantId))) throw forbidden("Kivuli is not connected", "kivuli_not_connected");
    const notes = await s.db.withTenant(auth.tenantId, async (tx) => {
      const incident = await loadOne(tx, "incidents", id, "Incident");
      assertRecordAccess(request, "incident:read", String(incident.organization_id), "Incident");
      requirePermission(request, "ai:use", String(incident.organization_id));
      await s.nova.ask(tx, actorFromRequest(request), incident, auth.principal.id);
      request.auditState.recorded = true;
      return s.nova.notes(tx, id);
    });
    s.kivuli.novaChanged(auth.tenantId);
    return reply.status(202).send({ connected: true, allowed: true, notes });
  });

  /** Ask for one of NOVA's suggestions. It always waits for approval; the text of an e-mail can be changed first. */
  app.post("/incidents/:id/nova/:noteId/suggestions/:n", { config: { ...cti, audit: false } }, async (request, reply) => {
    const auth = staffOnly(request);
    const { id, noteId, n } = parse(NoteParam, request.params);
    const body = parse(Use, request.body ?? {});
    if (auth.principal.kind !== "user") throw forbidden("Only a signed-in person can use a suggestion");
    const incident = await s.db.withTenant(auth.tenantId, (tx) => loadOne(tx, "incidents", id, "Incident"));
    assertRecordAccess(request, "incident:read", String(incident.organization_id), "Incident");
    requirePermission(request, "response:request", String(incident.organization_id));
    const view = await s.nova.use(auth.principal, actorFromRequest(request), incident, noteId, n, body);
    request.auditState.recorded = true;
    return reply.status(202).send(view);
  });

  /** Whether NOVA may read this client's incidents. Their content goes to the AI provider behind NOVA, so an administrator decides. */
  app.put("/organizations/:id/nova", { config: { ...cti, audit: false } }, async (request) => {
    const auth = requireAuth(request);
    const { id } = parse(IdParam, request.params);
    const { allowed } = parse(Allow, request.body);
    requirePermission(request, "org:write", null);
    if (allowed) await confirmAction(request, s, "let NOVA read this client's incidents");
    const changed = await s.db.withTenant(auth.tenantId, async (tx) => {
      await loadOne(tx, "organizations", id, "Organization");
      const did = await s.nova.allow(tx, id, allowed);
      if (did) await recordAudit(tx, request, { action: allowed ? "nova.allowed" : "nova.stopped", organizationId: id, targetKind: "organization", targetId: id });
      return did;
    });
    request.auditState.recorded = true;
    if (changed) s.kivuli.novaChanged(auth.tenantId);
    return { allowed };
  });
}
