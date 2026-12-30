import { KafkaEventBus } from "./pipeline/kafka-bus.js";
import type { SpanExporter } from "@opentelemetry/sdk-trace-base";
import { registerTracing } from "./http/tracing.js";
import { Redis } from "ioredis";
import { registerRequestDecompression } from "./http/content-encoding.js";
import { randomUUID } from "node:crypto";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { createDefaultRegistry, type AdapterRegistry } from "@bloody/adapters";
import { API_VERSION } from "@bloody/contracts";
import { AttackPathEngine, RiskEngine } from "@bloody/engines";
import Fastify, { type FastifyInstance, type FastifyRequest, type FastifyServerOptions } from "fastify";
import { actorFromRequest, writeAudit, type AuditOutcome } from "./audit/audit.js";
import { OidcProvider, type ExternalAuthProvider } from "./auth/oidc.js";
import { KeyService } from "./auth/keys.js";
import { AuthService } from "./auth/service.js";
import { CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, type AuditState } from "./auth/types.js";
import type { AppConfig } from "./config.js";
import type { AppServices } from "./context.js";
import type { Database } from "./db/pool.js";
import { HttpError, forbidden, registerErrorHandling, unauthorized } from "./http/errors.js";
import { Metrics } from "./metrics.js";
import { AnalyticsPipeline, type AutomationSink } from "./pipeline/analytics.js";
import { InMemoryEventBus, type EventBus } from "./pipeline/event-bus.js";
import { IngestService } from "./pipeline/ingest.js";
import { registerRoutes } from "./routes/index.js";
import { SecretBox } from "./security/crypto.js";
import { ApprovalGate, PlaybookEngine, type HttpTransport, type SyslogTransport } from "@bloody/automation";
import type { FetchLike as AiFetch, HostResolver as AiHostResolver } from "@bloody/ai";
import type { FetchLike as EngineFetch, HostResolver as EngineHostResolver } from "@bloody/adapters";
import type { ModuleKey } from "@bloody/contracts";
import { AiService } from "./services/ai.js";
import { PgApprovalStore, activeTenants } from "./services/approvals.js";
import { AttackPathService } from "./services/attack-paths.js";
import { EntitlementService, QuotaService } from "./services/commercial.js";
import { DetectionService } from "./services/detections.js";
import { DomainEventBus } from "./services/domain-events.js";
import { EnrichmentService } from "./services/enrichment.js";
import { EventSearchService } from "./services/event-search.js";
import { configuredProviders, type PaymentProvider } from "./billing/providers.js";
import { BillingService } from "./billing/service.js";
import { OpenSearchEventIndex } from "./services/opensearch-events.js";
import { SearchIndexer } from "./pipeline/search-indexer.js";
import { GraphQueries } from "./services/graph-queries.js";
import { IntegrationService } from "./services/integrations.js";
import { IntelService } from "./services/intel.js";
import { InventoryService } from "./services/inventory.js";
import { AgentEnrollmentService } from "./services/agent-enrollment.js";
import { AppControlService } from "./services/app-control.js";
import { HostInventoryService } from "./services/host-inventory.js";
import { M365Service, systemDnsResolver } from "./services/m365.js";
import { AndroidService } from "./services/android.js";
import { KivuliService } from "./services/kivuli.js";
import { NovaService } from "./services/nova.js";
import { AppleMdmService } from "./services/apple-mdm.js";
import { RmmGuardService } from "./services/rmm-guard.js";
import { FootholdsService } from "./services/footholds.js";
import { PatchingService } from "./services/patching.js";
import { PostureSnapshotService } from "./services/posture-snapshots.js";
import { AttackReductionService } from "./services/attack-reduction.js";
import { AwarenessMailer, AwarenessService } from "./services/awareness.js";
import { MailServerService } from "./services/mail-server.js";
import { PhishingService } from "./services/phishing.js";
import { ExposureService, tcpProbe, type PortProbe } from "./services/external-exposure.js";
import { NotificationService, type EmailTransport } from "./services/notifications.js";
import { playbookTriggerHandler } from "./services/playbook-triggers.js";
import { ReportService } from "./services/reports.js";
import { ResponseService } from "./services/response.js";
import { Scheduler } from "./services/scheduler.js";
import { SecretStore } from "./services/secret-store.js";
import { PgExecutionStore, PgPlaybookRepository, PlaybookStore } from "./services/soar.js";
import { PgSocDataPort } from "./services/soc-port.js";

export interface AppDeps {
  config: AppConfig;
  db: Database;
  bus?: EventBus;
  metrics?: Metrics;
  adapters?: AdapterRegistry;
  oidc?: ExternalAuthProvider | null;
  automation?: AutomationSink;
  now?: () => number;
  /** Fastify logger option (default: config.logLevel, silent in tests). */
  logger?: FastifyServerOptions["logger"];
  /** Payment providers (tests inject fakes; default: built from config.billing). */
  paymentProviders?: Map<import("@bloody/contracts").PaymentProviderKey, PaymentProvider>;
  /** Search engine index (default: built from config.search when BLOODY_EVENT_SEARCH=opensearch). */
  searchIndex?: OpenSearchEventIndex | null;
  /** Start the in-process analytics consumer (default: config.ingest.pipelineEnabled). */
  startPipeline?: boolean;
  /** Start the background scheduler (default: config.scheduler.enabled). */
  startScheduler?: boolean;
  /** Outbound HTTP for engine connectors, AI providers and enrichment feeds (default: global fetch). */
  fetch?: typeof fetch;
  /** Public DNS for mail-authentication checks (tests inject a fake). */
  dns?: import("@bloody/adapters").DnsResolver;
  /** DNS validation for outbound endpoints (false disables — tests with fake hosts only). */
  hostResolver?: ((hostname: string) => Promise<string[]>) | false;
  /** TCP reachability check for External Exposure scans (tests inject a fake). */
  portProbe?: PortProbe;
  /** Apple MDM push transport (tests inject a fake; default: HTTP/2 + mTLS to APNs). */
  appleApnsTransport?: (cert: string, key: string) => import("@bloody/adapters").ApnsTransport;
  /** OpenTelemetry span exporter override (tests inject an in-memory exporter). */
  spanExporter?: SpanExporter;
  /** Notification transports (tests inject capturing transports). */
  emailTransport?: EmailTransport;
  httpTransport?: HttpTransport;
  syslogTransport?: SyslogTransport;
}

export interface BuiltApp {
  app: FastifyInstance;
  services: AppServices;
}

/**
 * Same-origin check for CSRF: the browser's Origin names the host the user is on, and the web
 * server's /api proxy (or a reverse proxy) passes that host through. Comparing the two keeps the
 * protection without pinning the install to one address — a server whose IP changes, or that is
 * reached by IP, mDNS name and domain alike, keeps working. A cross-site page carries its own
 * Origin, which never matches.
 */
export function isSameOrigin(origin: string, request: FastifyRequest, trustProxy: boolean): boolean {
  let host: string;
  try {
    host = new URL(origin).host.toLowerCase();
  } catch {
    return false;
  }
  const forwarded = trustProxy ? request.headers["x-forwarded-host"] : undefined;
  const candidates = [typeof forwarded === "string" ? forwarded.split(",")[0]!.trim() : undefined, request.headers.host];
  return candidates.some((h) => typeof h === "string" && h.toLowerCase() === host);
}

const REQUEST_ID_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Composition root. Everything with I/O is injected so tests build isolated apps against the
 * test database (and a fresh in-process event bus) without touching globals.
 */
export async function buildApp(deps: AppDeps): Promise<BuiltApp> {
  const { config, db } = deps;
  const now = deps.now ?? (() => Date.now());
  const metrics = deps.metrics ?? new Metrics({ defaultMetrics: config.env !== "test" });
  const bus =
    deps.bus ??
    (config.bus.kind === "kafka"
      ? new KafkaEventBus({ brokers: config.bus.brokers, groupId: config.bus.consumerGroup, clientId: "bloody-api", log: { warn: (o, m) => console.warn(`[bloody-api] ${m}`, o) } })
      : new InMemoryEventBus());
  const secrets = new SecretBox(config.encryption.keys, config.encryption.activeVersion);
  const risk = new RiskEngine({ clock: { now } });
  const attackPathEngine = new AttackPathEngine({ riskEngine: risk, clock: { now } });
  const inventory = new InventoryService(risk, now);
  const auth = new AuthService(db, config, secrets, now);
  const keys = new KeyService(db, auth, config);
  const oidc = deps.oidc !== undefined ? deps.oidc : config.oidc ? new OidcProvider(config.oidc, auth.tokenSettings) : null;

  const app = Fastify({
    logger: deps.logger ?? (config.env === "test" ? false : { level: config.logLevel, redact: ["req.headers.authorization", "req.headers.cookie", 'res.headers["set-cookie"]'] }),
    // Believe X-Forwarded-For only as far as our own proxies wrote it: a visitor can send any
    // first entry they like, and rate limits and the audit trail go by this address.
    trustProxy: config.http.trustProxy ? ["loopback", "linklocal", "uniquelocal"] : false,
    bodyLimit: config.http.bodyLimitBytes,
    genReqId: (req) => {
      const incoming = req.headers["x-request-id"];
      return typeof incoming === "string" && REQUEST_ID_RE.test(incoming) ? incoming : randomUUID();
    },
    routerOptions: { ignoreTrailingSlash: true },
  });

  const log = app.log;
  const fetchImpl = deps.fetch ?? globalThis.fetch;
  const engineFetch = fetchImpl as unknown as EngineFetch;
  const aiFetch = fetchImpl as unknown as AiFetch;
  const adapters = deps.adapters ?? createDefaultRegistry();
  const domainEvents = new DomainEventBus({ log, metrics, forward: deps.automation });
  const attackPaths = new AttackPathService(db, attackPathEngine, 60_000, now);
  const secretStore = new SecretStore(secrets, db);
  const entitlements = new EntitlementService(db, now);
  const quota = new QuotaService(db, domainEvents, now);
  const pipeline = new AnalyticsPipeline({
    db,
    bus,
    metrics,
    inventory,
    risk,
    log,
    automation: domainEvents,
    now,
    onBatchProcessed: (result) => {
      // The graph changed: cached attack paths of the tenant are stale.
      attackPaths.invalidate(result.tenantId);
      for (const id of result.alertsCreated) {
        domainEvents.publish({ tenantId: result.tenantId, organizationId: result.organizationId, event: "alert.created", occurredAt: new Date(now()).toISOString(), subject: { kind: "alert", id }, data: {} });
      }
    },
  });
  const intel = new IntelService(db, inventory, domainEvents, now);
  const mailServer = new MailServerService({ db, secretStore, platform: config.smtp, override: deps.emailTransport ?? null, allowPrivateNetworks: config.integrations.allowPrivateNetworks });
  const notifications = new NotificationService({
    db,
    secretStore,
    events: domainEvents,
    log,
    mailServer,
    publicUrl: config.http.publicUrl,
    now,
    httpTransport: deps.httpTransport,
    syslogTransport: deps.syslogTransport,
  });
  const resolveHost = deps.hostResolver === undefined ? undefined : (deps.hostResolver as EngineHostResolver | false);
  const integrations = new IntegrationService({
    db,
    secretStore,
    inventory,
    intel,
    events: domainEvents,
    adapters,
    fetch: engineFetch,
    resolveHost,
    allowPrivateNetworks: config.integrations.allowPrivateNetworks,
    log,
    now,
    onSynced: (tenantId) => {
      attackPaths.invalidate(tenantId);
      entitlements.invalidate(tenantId);
    },
  });
  const tenantIds = async () => (await activeTenants(db)).map((t) => t.id);
  const approvals = new ApprovalGate({ store: new PgApprovalStore(db, tenantIds), clock: { now: () => new Date(now()) }, audit: notifications.audit });
  const responses = new ResponseService({ db, gate: approvals, integrations, notifications, events: domainEvents, risk, log, now });
  const playbookEngine = new PlaybookEngine({
    playbooks: new PgPlaybookRepository(db),
    executions: new PgExecutionStore(db),
    executor: responses.executor,
    approvals,
    clock: { now: () => new Date(now()) },
    audit: notifications.audit,
    stepTimeoutMs: 120_000,
  });
  responses.attachPlaybookEngine(playbookEngine);
  const graph = new GraphQueries(db, attackPaths);
  const detections = new DetectionService(db, now);
  const searchIndex =
    deps.searchIndex !== undefined
      ? deps.searchIndex
      : config.search.engine === "opensearch" && config.search.opensearch
        ? new OpenSearchEventIndex(config.search.opensearch)
        : null;
  const eventSearch = new EventSearchService(db, now, searchIndex, {
    onServed: (engine) => metrics.searchQueries.inc({ engine }),
    onFallback: (reason, err) => {
      metrics.searchQueries.inc({ engine: "postgres" });
      metrics.searchFallbacks.inc({ reason });
      if (reason === "error") log.warn({ err: err instanceof Error ? err.message : String(err) }, "search engine unavailable — answered from Postgres");
    },
  });
  const paymentProviders =
    deps.paymentProviders ?? configuredProviders({ publicUrl: config.http.publicUrl, ...config.billing }, deps.fetch ?? fetch);
  const billing = new BillingService({ db, priceBook: config.billing.priceBook, providers: paymentProviders, publicUrl: config.http.publicUrl, invoiceDueDays: config.billing.invoiceDueDays, now });
  const searchIndexer = searchIndex ? new SearchIndexer({ bus, index: searchIndex, metrics, log }) : null;
  const reports = new ReportService({ db, risk, attackPaths, notifications, events: domainEvents, log, publicUrl: config.http.publicUrl, maxStoredBytes: config.reports.maxStoredBytes, now });
  const port = new PgSocDataPort({ db, graph, attackPaths, eventSearch, detections, responses, notifications, reports, now });
  const ai = new AiService({
    db,
    secretStore,
    quota,
    gate: approvals,
    responses,
    port,
    events: domainEvents,
    fetch: aiFetch,
    hostResolver: deps.hostResolver === undefined ? undefined : (deps.hostResolver as AiHostResolver | false),
    allowPrivateEndpoints: config.ai.allowPrivateEndpoints,
    log,
    now,
  });
  const nova = new NovaService({ db, responses, publicUrl: config.http.publicUrl, log, now });
  const kivuli = new KivuliService({ db, integrations, intel, responses, risk, quota, nova, events: domainEvents, publicUrl: config.http.publicUrl, passkeyDomain: keys.domain, log, now });
  integrations.attachKivuli(kivuli);
  const appControl = new AppControlService(now);
  const m365 = new M365Service({ db, secrets: secretStore, fetch: fetchImpl, dns: deps.dns ?? systemDnsResolver(), now });
  const android = new AndroidService({ db, secrets: secretStore, fetch: fetchImpl, publicUrl: config.http.publicUrl, now });
  const appleMdm = new AppleMdmService({ db, secrets: secretStore, publicUrl: config.http.publicUrl, now, apnsTransport: deps.appleApnsTransport });
  // lock_device / wipe_device reach whichever platform enrolled the device.
  responses.attachMobile({
    deviceForAsset: async (tx, assetId) => (await android.deviceForAsset(tx, assetId)) ?? (await appleMdm.deviceForAsset(tx, assetId)),
    lock: async (tenantId, assetId) => {
      const apple = await db.withTenant(tenantId, (tx) => appleMdm.deviceForAsset(tx, assetId));
      return apple ? { summary: await appleMdm.lock(tenantId, assetId), executor: "mdm:apple" } : { summary: await android.lock(tenantId, assetId), executor: "mdm:android" };
    },
    wipe: async (tenantId, assetId, reason) => {
      const apple = await db.withTenant(tenantId, (tx) => appleMdm.deviceForAsset(tx, assetId));
      return apple ? { summary: await appleMdm.wipe(tenantId, assetId, reason), executor: "mdm:apple" } : { summary: await android.wipe(tenantId, assetId, reason), executor: "mdm:android" };
    },
  });
  const awareness = new AwarenessService({ db, mailer: new AwarenessMailer(mailServer), publicUrl: config.http.publicUrl, now });
  const exposure = new ExposureService({ db, events: domainEvents, probe: deps.portProbe ?? tcpProbe, now });
  const postureSnapshots = new PostureSnapshotService({ db, dataSource: reports.dataSource, now });
  const scheduler = new Scheduler({ db, events: domainEvents, gate: approvals, playbooks: playbookEngine, reports, conversations: ai.store, entitlements, billing, responses, m365, android, appleMdm, kivuli, exposure, awareness, postureSnapshots, log, intervalSeconds: config.scheduler.intervalSeconds, now });

  const services: AppServices = {
    config,
    db,
    bus,
    metrics,
    auth,
    keys,
    secrets,
    secretStore,
    risk,
    attackPathEngine,
    attackPaths,
    inventory,
    ingest: new IngestService(db, bus, metrics, config.ingest, now),
    pipeline,
    adapters,
    oidc,
    now,
    domainEvents,
    entitlements,
    quota,
    graph,
    detections,
    eventSearch,
    billing,
    agentEnrollment: new AgentEnrollmentService({ db, box: secrets, inventory, quota, now }),
    appControl,
    rmmGuard: new RmmGuardService(appControl),
    footholds: new FootholdsService(now),
    patching: new PatchingService(now),
    exposure,
    attackReduction: new AttackReductionService(),
    awareness,
    phishing: new PhishingService({ db, awareness }),
    hostInventory: new HostInventoryService(now),
    m365,
    android,
    appleMdm,
    kivuli,
    nova,
    paymentProviders,
    intel,
    enrichment: new EnrichmentService({ db, inventory, events: domainEvents, enabled: config.features.vulnEnrichment, config: config.enrichment, fetch: engineFetch, resolveHost, now }),
    notifications,
    mailServer,
    integrations,
    approvals,
    responses,
    playbooks: new PlaybookStore(),
    playbookEngine,
    ai,
    reports,
    scheduler,
  };

  // Domain event subscribers: automation rules + in-app notices, then playbook triggers.
  domainEvents.subscribe("notifications", (e) => notifications.onDomainEvent(e));
  domainEvents.subscribe("playbooks", playbookTriggerHandler({ db, engine: playbookEngine, entitlements, log, now }));

  app.decorateRequest("auth", null);
  app.decorateRequest("auditState", null as unknown as AuditState);

  registerErrorHandling(app);

  await app.register(cookie);
  await app.register(helmet, {
    // JSON API: nothing may be framed or executed from responses.
    contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"] } },
    crossOriginResourcePolicy: { policy: "same-site" },
    hsts: config.env === "production" ? { maxAge: 31_536_000, includeSubDomains: true } : false,
  });
  const allowed = new Set(config.http.corsOrigins);
  await app.register(cors, {
    origin: (origin, cb) => cb(null, origin === undefined || allowed.has(origin)),
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["authorization", "content-type", CSRF_HEADER, "x-request-id", "x-api-key"],
    exposedHeaders: ["x-request-id", "content-disposition", "retry-after"],
    maxAge: 600,
  });
  // Shared rate-limit counters across API replicas when Valkey is configured; fail-open on outages
  // (skipOnError) so a cache incident degrades to per-request limits instead of an API outage.
  const valkey = config.http.valkeyUrl ? new Redis(config.http.valkeyUrl, { connectTimeout: 1000, maxRetriesPerRequest: 1, enableOfflineQueue: false, lazyConnect: false }) : null;
  if (valkey) {
    valkey.on("error", (err) => app.log.warn({ err: err.message }, "valkey unavailable — rate limits fall back to fail-open"));
    app.addHook("onClose", async () => {
      valkey.disconnect();
    });
  }
  await app.register(rateLimit, {
    global: true,
    ...(valkey ? { redis: valkey, nameSpace: "bloody:rl:", skipOnError: true } : {}),
    max: config.http.rateLimitPerMinute,
    timeWindow: "1 minute",
    keyGenerator: (req) => req.ip,
    errorResponseBuilder: (_req, ctx) => new HttpError(429, "rate_limited", `Too many requests — retry in ${Math.ceil(ctx.ttl / 1000)} s`, undefined, { "retry-after": String(Math.ceil(ctx.ttl / 1000)) }),
  });

  // OpenTelemetry request tracing (OTLP/HTTP to the collector) when configured.
  registerTracing(app, {
    endpoint: config.telemetry.otlpEndpoint,
    serviceName: config.telemetry.serviceName,
    resourceAttributes: config.telemetry.resourceAttributes,
    serviceVersion: process.env.BLOODY_VERSION ?? "0.1.0",
    ...(deps.spanExporter ? { exporter: deps.spanExporter } : {}),
  });

  // Compressed collector traffic (Content-Encoding: gzip/deflate/br) is decoded before parsing.
  registerRequestDecompression(app);

  // Raw engine payloads (adapter ingest) arrive as NDJSON / plain text as well as JSON.
  app.addContentTypeParser(["application/x-ndjson", "text/plain"], { parseAs: "string" }, (_req, body, done) => done(null, body));

  app.addHook("onRequest", async (request, reply) => {
    request.auditState = { recorded: false };
    void reply.header("x-request-id", request.id);
    void reply.header("cache-control", "no-store");
  });

  // Authentication (before body parsing) + CSRF for cookie sessions.
  app.addHook("onRequest", async (request, reply) => {
    const routeConfig = request.routeOptions.config as { public?: boolean } | undefined;
    const isPublic = request.routeOptions.url === undefined || routeConfig?.public === true;
    try {
      request.auth = await authenticate(services, request);
    } catch (err) {
      if (isPublic) request.auth = null;
      else throw err;
    }
    if (!request.auth) {
      if (isPublic) return;
      throw unauthorized();
    }
    if (request.auth.csrfProtected && UNSAFE_METHODS.has(request.method)) {
      const origin = request.headers.origin;
      const originOk = typeof origin !== "string" || allowed.has(origin) || isSameOrigin(origin, request, config.http.trustProxy);
      const header = request.headers[CSRF_HEADER];
      const tokenOk = originOk && auth.verifyCsrf(request.auth.sessionId!, request.cookies[CSRF_COOKIE], typeof header === "string" ? header : undefined);
      if (!tokenOk) {
        // Public endpoints (login, refresh, logout) simply ignore a cookie session that is not
        // backed by a valid CSRF token; everything else rejects the forged request.
        if (isPublic) {
          request.auth = null;
          return;
        }
        request.auditState.details = { reason: originOk ? "csrf" : "csrf_origin" };
        if (!originOk) throw forbidden("Cross-origin request rejected", "csrf_origin");
        throw forbidden("Missing or invalid CSRF token", "csrf");
      }
    }
    if (request.auth.mfaSetupRequired && !isPublic && !MFA_SETUP_ROUTES.has(request.routeOptions.url ?? "")) {
      throw new HttpError(403, "mfa_enrollment_required", "Set up your key to continue.");
    }
    void reply;
  });

  // Entitlement guard: module routes (`config.module`) answer 402 ENTITLEMENT_REQUIRED unless the
  // module is active or in an unexpired trial for the caller's tenant.
  app.addHook("preHandler", async (request) => {
    const module = (request.routeOptions.config as { module?: ModuleKey } | undefined)?.module;
    if (!module || !request.auth) return;
    await services.entitlements.require(request.auth.tenantId, module);
  });

  // Generic audit for every mutation not already audited by a committed handler transaction.
  // Routes marked `audit: false` write their own (richer) record on success; any attempt that
  // fails before or inside the handler — RBAC/CSRF denials, validation, rolled-back work — is
  // still recorded here with its outcome.
  app.addHook("onSend", async (request, reply, payload) => {
    if (!UNSAFE_METHODS.has(request.method) || request.auditState?.recorded) return payload;
    const routeConfig = request.routeOptions.config as { audit?: string | false } | undefined;
    const status = reply.statusCode;
    if (routeConfig?.audit === false && status < 400) return payload;
    const tenantId = request.auth?.tenantId ?? request.auditState?.tenantId;
    if (!tenantId) return payload;
    const outcome: AuditOutcome = status < 400 ? "success" : status === 401 || status === 403 ? "denied" : "failure";
    const action = request.auditState?.action ? request.auditState.action : typeof routeConfig?.audit === "string" ? routeConfig.audit : `${request.method.toLowerCase()} ${request.routeOptions.url ?? request.url.split("?")[0]}`;
    try {
      await db.withTenant(tenantId, (tx) =>
        writeAudit(tx, actorFromRequest(request, tenantId), {
          action,
          organizationId: request.auditState.organizationId ?? null,
          targetKind: request.auditState.targetKind ?? null,
          targetId: request.auditState.targetId ?? ((request.params as Record<string, string> | undefined)?.id ?? null),
          outcome,
          details: { status, ...(request.auditState.details ?? {}), ...(request.auditState.confirmedWith ? { confirmedWith: request.auditState.confirmedWith } : {}) },
        }),
      );
      request.auditState.recorded = true;
    } catch (err) {
      request.log.error({ err }, "failed to write audit record");
    }
    return payload;
  });

  app.addHook("onResponse", async (request, reply) => {
    const changed = request.auth && UNSAFE_METHODS.has(request.method) && reply.statusCode < 300;
    if (changed && STAFF_ROUTES.test(request.routeOptions.url ?? "")) kivuli.staffChanged(request.auth!.tenantId);
    metrics.httpDuration.observe({ method: request.method, route: request.routeOptions.url ?? "unmatched", status_code: String(reply.statusCode) }, reply.elapsedTime / 1000);
  });

  await app.register(async (api) => registerRoutes(api, services), { prefix: `/api/${API_VERSION}` });

  const shouldStart = deps.startPipeline ?? config.ingest.pipelineEnabled;
  if (shouldStart) {
    pipeline.start();
    searchIndexer?.start();
  }
  if (deps.startScheduler ?? config.scheduler.enabled) scheduler.start();
  app.addHook("onClose", async () => {
    pipeline.stop();
    await bus.drain();
    searchIndexer?.stop();
    await domainEvents.drain();
    await kivuli.idle();
    domainEvents.close();
    await scheduler.stop();
  });

  return { app, services };
}

/** What someone who must still set up a key or an app may call: their profile, the setup itself and sign-out. */
const MFA_SETUP_ROUTES = new Set(["/auth/me", "/auth/keys", "/auth/keys/new", "/auth/mfa/totp/enroll", "/auth/mfa/totp/confirm"].map((path) => `/api/${API_VERSION}${path}`));

/** Changes to someone's account, roles, team or keys: Kivuli follows this staff list. */
const STAFF_ROUTES = new RegExp(`^/api/${API_VERSION}/(users|teams|auth/keys)(/:.*)?$`);

async function authenticate(services: AppServices, request: FastifyRequest) {
  const header = request.headers.authorization;
  const apiKeyHeader = request.headers["x-api-key"];
  if (typeof apiKeyHeader === "string" && apiKeyHeader.length > 0) return services.auth.authenticateApiKey(apiKeyHeader.trim(), request.ip);
  if (typeof header === "string" && header.length > 0) {
    const m = /^Bearer\s+(\S+)$/i.exec(header.trim());
    if (!m) throw unauthorized("Unsupported authorization scheme", "invalid_authorization");
    const token = m[1]!;
    if (AuthService.looksLikeApiKey(token)) return services.auth.authenticateApiKey(token, request.ip);
    return services.auth.authenticateBearer(token);
  }
  const sessionCookie = request.cookies[SESSION_COOKIE];
  if (sessionCookie) return services.auth.authenticateSessionCookie(sessionCookie);
  return null;
}
