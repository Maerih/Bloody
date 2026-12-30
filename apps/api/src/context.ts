import type { AdapterRegistry } from "@bloody/adapters";
import type { PaymentProviderKey } from "@bloody/contracts";
import type { BillingService } from "./billing/service.js";
import type { AgentEnrollmentService } from "./services/agent-enrollment.js";
import type { AppControlService } from "./services/app-control.js";
import type { HostInventoryService } from "./services/host-inventory.js";
import type { M365Service } from "./services/m365.js";
import type { AndroidService } from "./services/android.js";
import type { KivuliService } from "./services/kivuli.js";
import type { NovaService } from "./services/nova.js";
import type { AppleMdmService } from "./services/apple-mdm.js";
import type { RmmGuardService } from "./services/rmm-guard.js";
import type { FootholdsService } from "./services/footholds.js";
import type { PatchingService } from "./services/patching.js";
import type { ExposureService } from "./services/external-exposure.js";
import type { AttackReductionService } from "./services/attack-reduction.js";
import type { AwarenessService } from "./services/awareness.js";
import type { PhishingService } from "./services/phishing.js";
import type { PaymentProvider } from "./billing/providers.js";
import type { AttackPathEngine, RiskEngine } from "@bloody/engines";
import type { ExternalAuthProvider } from "./auth/oidc.js";
import type { KeyService } from "./auth/keys.js";
import type { AuthService } from "./auth/service.js";
import type { AppConfig } from "./config.js";
import type { Database } from "./db/pool.js";
import type { Metrics } from "./metrics.js";
import type { AnalyticsPipeline } from "./pipeline/analytics.js";
import type { EventBus } from "./pipeline/event-bus.js";
import type { IngestService } from "./pipeline/ingest.js";
import type { SecretBox } from "./security/crypto.js";
import type { AttackPathService } from "./services/attack-paths.js";
import type { InventoryService } from "./services/inventory.js";
import type { SecretStore } from "./services/secret-store.js";
import type { EntitlementService, QuotaService } from "./services/commercial.js";
import type { DetectionService } from "./services/detections.js";
import type { DomainEventBus } from "./services/domain-events.js";
import type { EnrichmentService } from "./services/enrichment.js";
import type { EventSearchService } from "./services/event-search.js";
import type { GraphQueries } from "./services/graph-queries.js";
import type { IntelService } from "./services/intel.js";
import type { NotificationService } from "./services/notifications.js";
import type { MailServerService } from "./services/mail-server.js";
import type { ApprovalGate, PlaybookEngine } from "@bloody/automation";
import type { AiService } from "./services/ai.js";
import type { IntegrationService } from "./services/integrations.js";
import type { ReportService } from "./services/reports.js";
import type { ResponseService } from "./services/response.js";
import type { Scheduler } from "./services/scheduler.js";
import type { PlaybookStore } from "./services/soar.js";

/** Composition root output shared by every route module. */
export interface AppServices {
  config: AppConfig;
  db: Database;
  bus: EventBus;
  metrics: Metrics;
  auth: AuthService;
  /** Sign-in keys, one-time challenges and confirmations of dangerous actions. */
  keys: KeyService;
  secrets: SecretBox;
  /** Tenant credential store (credentialRef → plaintext), for AI providers, integrations, channels. */
  secretStore: SecretStore;
  risk: RiskEngine;
  attackPathEngine: AttackPathEngine;
  attackPaths: AttackPathService;
  inventory: InventoryService;
  ingest: IngestService;
  pipeline: AnalyticsPipeline;
  adapters: AdapterRegistry;
  oidc: ExternalAuthProvider | null;
  now: () => number;

  // ─── Part B: SOC operations ────────────────────────────────────────────────
  /** In-process domain events (automation rules, playbook triggers, in-app notifications). */
  domainEvents: DomainEventBus;
  entitlements: EntitlementService;
  quota: QuotaService;
  graph: GraphQueries;
  detections: DetectionService;
  eventSearch: EventSearchService;
  billing: BillingService;
  agentEnrollment: AgentEnrollmentService;
  appControl: AppControlService;
  hostInventory: HostInventoryService;
  m365: M365Service;
  android: AndroidService;
  appleMdm: AppleMdmService;
  kivuli: KivuliService;
  nova: NovaService;
  rmmGuard: RmmGuardService;
  footholds: FootholdsService;
  patching: PatchingService;
  exposure: ExposureService;
  attackReduction: AttackReductionService;
  awareness: AwarenessService;
  phishing: PhishingService;
  /** Payment gateways the operator configured (bank transfer when bank details are set). */
  paymentProviders: Map<PaymentProviderKey, PaymentProvider>;
  intel: IntelService;
  enrichment: EnrichmentService;
  notifications: NotificationService;
  /** The account's outgoing mail server (Settings → Email server) or the platform default. */
  mailServer: MailServerService;
  integrations: IntegrationService;
  /** ApprovalGate for every dangerous action (response actions, playbook steps, AI tools). */
  approvals: ApprovalGate;
  responses: ResponseService;
  playbooks: PlaybookStore;
  playbookEngine: PlaybookEngine;
  ai: AiService;
  reports: ReportService;
  scheduler: Scheduler;
}
