# Bloody — Architecture

> A unified Security Operating Platform and Command Center for enterprises, internal SOCs,
> MSSPs and MDR providers — combining endpoint, identity, network, SIEM, exposure, cloud,
> threat intelligence, vulnerability, DFIR, SOAR and AI-driven security operations through
> **one Security Graph** and **one Risk Engine**.

Bloody is proprietary. Open-source security engines are an **extensible, replaceable engine
layer**; the Security Graph, Detection Engine, Risk Engine, Command Center, AI SOC, SaaS
control plane and operational workflows are the defensible core.

## 1. Three audiences, one platform

| Audience | Surface | Key capabilities |
|---|---|---|
| **Business / MSSP operator** | MSSP Command Center (`/mssp`) | Portfolio of customer orgs, aggregate posture, SLA, analyst load, plans/entitlements, usage & billing, customer provisioning, global playbooks, portfolio reports |
| **SOC (analysts, hunters, responders, engineers)** | Command Center + module workspaces | Triage feed, incidents, investigations workspace, graph pivoting, detections, SOAR approvals, AI analyst |
| **Customer** (org admins, CISO, viewers) | Same app scoped by role `customer_viewer`/`org_admin`/`ciso` | Their org's dashboard, escalations they must act on, reports, trial/module manager |

Role-aware dashboards: `DashboardRole` in `@bloody/contracts` selects widget presets.

## 2. Tenancy

```
Platform
  └─ Account (tenant, kind = mssp | enterprise)       ← hard isolation boundary (tenant_id)
       └─ Organization (customer / business unit)      ← delegated admin boundary (organization_id)
            ├─ users/teams (role bindings per org or tenant-wide)
            ├─ assets, agents, identities, events, alerts, incidents, investigations
            ├─ policies, playbook overrides, integrations, AI configuration
```

* Every customer-data table has `tenant_id uuid not null` and (except tenant-wide config)
  `organization_id uuid`. Postgres **row-level security** policies compare
  `tenant_id = current_setting('app.tenant_id')::uuid`; the API sets the GUC per transaction
  via `withTenant(tenantId, fn)`.
* Principal → role bindings (`RoleBinding{role, organizationId|null}`) → permissions
  (`ROLE_PERMISSIONS`). Handlers call `requirePermission(perm, orgId)`; list endpoints filter
  by `principalOrgScope()`.
* Caches/keys/object-storage paths are prefixed `t/{tenantId}/o/{orgId}/…`; AI context is
  built only from the requesting tenant's data.

## 3. Core data flow

```
Security sources → Collection (agents, OTel, Vector) → Data fabric (Kafka topics per tenant-partition)
 → Adapters/Normalization (→ Bloody Canonical Event, BCE) → Enrichment (CTI, asset, identity, geo)
 → Security Graph upsert → Detection Engine (Sigma/threshold/sequence) → Correlation (alerts → incidents)
 → Risk Engine (explainable) → Incident / Investigation → AI SOC → SOAR (+ human approval)
 → Response (via engine adapters) → Feedback (FP tracking, tuning)
```

In the single-process deployment the fabric is an in-process bus with the same interface
(`EventBus`) so the code is testable outside Docker; Kafka is a drop-in transport.

## 4. Packages

| Package | Responsibility | Key exports |
|---|---|---|
| `@bloody/contracts` | Shared zod schemas/types | `CanonicalEvent`, entities, RBAC, `MODULES`, `PLANS`, `ENGINES`, AI, SOAR, reporting, dashboard DTOs |
| `@bloody/engines` | Proprietary analytics core | `SecurityGraph` (+ `InMemoryGraphStore`, store interface), `RiskEngine`, `AttackPathEngine`, `DetectionEngine` (Sigma subset compiler, threshold, sequence), `Correlator` |
| `@bloody/ai` | AI provider abstraction + AI SOC | `createProvider(config, fetch)`, `AiOrchestrator`, `ToolGateway`, tool tiers READ→INVESTIGATE→RECOMMEND→REQUIRE_APPROVAL→EXECUTE |
| `@bloody/adapters` | Engine adapters | `Adapter` interface (`normalize(raw) → IngestEvent[]`, `healthCheck()`, `actions`), Wazuh, Zeek, Suricata, Falco, osquery, Velociraptor, OpenCanary, MISP, OpenCTI, Kivuli, Greenbone, Nuclei, Trivy, CoPilot sync |
| `@bloody/automation` | SOAR + notifications | `PlaybookEngine`, `ApprovalGate`, `AutomationRuleEngine`, channel senders (SMTP email, webhook, Slack, Teams, syslog) |
| `@bloody/reporting` | Reports | builders per `ReportType`, renderers HTML/PDF/CSV/JSON, scheduling helpers |
| `@bloody/api` | Control plane | Fastify app, migrations, repositories, routes, auth, audit, metrics |
| `@bloody/web` | Command Center UI | React SPA |

Packages never import from `apps/*`. Engines/ai/automation/reporting take I/O via injected
interfaces so they unit-test without Postgres.

## 5. API (`/api/v1`, JSON, zod-validated, cursor pagination, uniform `ApiError`)

Auth: `POST /auth/login` (email+password → httpOnly session cookie + bearer JWT),
`POST /auth/logout`, `GET /auth/me` → `{ principal, account, organizations, entitlements, plan }`.
API keys (`Authorization: Bearer bk_…`) for service accounts / ingestion. OIDC (Keycloak/Entra/Okta)
pluggable via `AuthProvider`.

| Area | Endpoints |
|---|---|
| Orgs/users | `GET/POST /organizations`, `GET/PATCH /organizations/:id`, `GET /users`, `POST /users`, `GET /teams` |
| Command Center | `GET /command-center/summary?organizationId&windowDays` → `CommandCenterSummary` |
| MSSP | `GET /mssp/overview` → `MsspOverview` |
| Assets & agents | `GET/POST /assets`, `GET /assets/:id`, `GET /agents`, `GET /identities` |
| Detection | `GET /alerts`, `GET/POST /detections`, `POST /detections/:id/test`, `POST /ingest/events`, `GET /events/search` |
| Incidents | `GET/POST /incidents`, `GET/PATCH /incidents/:id`, `GET /incidents/:id/graph` |
| Investigations | `GET/POST /investigations`, `GET /investigations/:id` (timeline, evidence, tasks, notes), `POST /investigations/:id/notes`, `POST /investigations/:id/evidence` |
| Escalations | `GET /escalations`, `POST /escalations/:id/acknowledge`, `POST /escalations/:id/resolve` |
| Graph & risk | `GET /graph/node/:id/neighbors`, `GET /graph/search?q`, `GET /attack-paths`, `GET /risk/assets/:id` |
| Exposure | `GET /vulnerabilities`, `GET /exposure/summary` |
| Intel | `GET/POST /intel/indicators`, `GET /intel/matches` |
| Response | `GET/POST /response/actions`, `POST /response/actions/:id/approve`, `POST /response/actions/:id/reject`, `GET/POST /playbooks` |
| AI SOC | `GET/POST /ai/providers`, `PATCH/DELETE /ai/providers/:id`, `POST /ai/providers/:id/test`, `POST /ai/chat`, `GET /ai/conversations`, `GET /ai/conversations/:id`, `POST /ai/actions/:id/approve` |
| Integrations | `GET /integrations/catalog` (ENGINES), `GET/POST /integrations`, `POST /integrations/:id/sync` |
| Automation | `GET/POST /notifications/channels`, `POST /notifications/channels/:id/test`, `GET/POST /automations` |
| Reporting | `GET /reports/types`, `POST /reports/generate` (→ file), `GET/POST /reports/schedules` |
| Commercial | `GET /entitlements`, `POST /entitlements/:module/trial`, `GET /billing/usage` |
| Platform | `GET /search?q` (global, tenant + permission aware), `GET /audit`, `GET /healthz`, `GET /readyz`, `GET /metrics` |

Every mutating call writes an `audit_log` row (actor, tenant, org, action, target, ip, request id).

## 6. Storage

* **PostgreSQL** — control plane + transactional data + Security Graph tables (`graph_nodes`,
  `graph_edges`) + events (partitioned by day, in the single-node deployment).
* **OpenSearch** — event search at scale (adapter `EventStore`); **ClickHouse** optional analytics.
* **Object storage (S3 API)** — raw events, evidence, report files.
* **Valkey** — cache / rate limits / short-lived state. **Kafka** — streaming backbone.

## 7. Security of the platform

Sign-in with keys (below), Argon2id passwords as the older way in, short-lived JWT + rotating
session that can be ended at once, TOTP, SSO via OIDC,
API keys hashed (sha256) with prefix lookup, secrets referenced by `credentialRef` and stored
encrypted (AES-256-GCM, key from KMS/env) — never returned by the API, rate limiting, helmet
security headers, CORS allow-list, CSRF protection for cookie sessions (double-submit token),
SSRF guard for user-supplied URLs (AI endpoints, webhooks: block link-local/metadata ranges
unless explicitly allowed for local models), input validation, audit log, RLS, least privilege.

**Keys** (`security/keys.ts`, `auth/keys.ts`, `routes/keys.ts`; tables `sign_in_keys`,
`sign_in_links`). A key names its owner by itself, so nobody types an email address or a
password, and only its public half is stored. Three kinds:

* `passkey`: kept by a phone or computer that checks a fingerprint, face or PIN (WebAuthn).
  It counts as both steps.
* `browser`: kept by this browser, usable by its scripts but not readable. Needs a code from an
  authenticator app as well.
* `written`: a spare on paper. Needs a code as well.

People get in for the first time with a one-time link from an administrator; the secret is
after the `#` and only its hash is stored. A phone can open a computer: the phone shows which
computer asks, and its owner types the two-digit number on the computer's screen. Risky actions
ask for the key again, and the key signs that one request only (`auth/step-up.ts`). The
verifiers are our own, on Node's `crypto`, with no added dependency.

**One staff list with Kivuli** (`services/kivuli.ts`). Bloody holds it: everyone with a
tenant-wide role, never a client's own login. The complete list goes to Kivuli every scheduler
tick and at once after a change, with the public halves of their passkeys. Closing someone here
closes them there. Nothing about sign-in comes back except who has access. *Open Kivuli* asks
for a fresh confirmation, then for a one-time address that is good for a minute.

**One client list with Kivuli.** Kivuli holds it. Every tick Bloody sends its organizations with
their device and open-incident counts, and the answer names clients to take on. Each becomes an
organization with status `onboarding`, once: `external_ref` is `<connection id>:<client number>`,
because the same number in another Kivuli is another client. A full plan or an organization closed
here is refused with the reason. Only the tenant-wide connection may add organizations, and Kivuli
can never close one. Its outside view of each shared client is kept in the connection's
`sync_state.clients` and served by `GET /intel/kivuli/organizations/:id` to tenant-wide
`intel:read` only.

**NOVA on incidents** (`services/nova.ts`, `services/nova-case.ts`). NOVA is the AI agent in Kivuli.
`organizations.nova_allowed` is off until an administrator turns it on, because what NOVA reads goes
to the AI provider behind it. For allowed organizations each tick sends the open incidents as a case
file, but only when something in them changed, and at least once an hour. The file is built in one
place, `buildCases`: devices and people become references made from their id ("Device 4c1f9a"),
every other string passes through `Names.hide`, which also removes email addresses, internal
addresses, user folders and secrets, and notes people wrote are never read. What comes back passes
through `Names.show`, so staff see the real names.

A question lives in `nova_notes` (asked → reading → answered or failed), one open question per
incident and 20 an hour. `resolveSuggestions` keeps a suggestion only if its action is on a short list
and its target belongs to that incident. A suggestion is text until a person presses it; then
`ResponseService.request` runs with that person as requester, always waits for approval, and a second
press returns the first request. NOVA itself has no login, key or route here.

## 8. UI

Inspired by the supplied Command Center screenshots: dark slate top bar (account/org selector,
primary nav, Contact/Help/notifications/settings/menu), slim left icon rail with tiny module
labels (Home, EDR, ITDR, NDR, SIEM, XDR, ASM, ESPM, ISPM, CSPM, CIEM, SSPM, CTI, DFIR, SOAR, VM,
Cloud, K8s, Email, Deception, AI SOC, Trials, Hub) with hover flyouts, light-grey canvas with
white cards; severity bars red/orange/purple; teal donuts; right-hand Triage Feed. Dark and
light themes, global search (⌘K / Ctrl+K), keyboard shortcuts, saved views, drill-down panels.
Pivots: Alert→Incident→Investigation→Graph→Risk→Response; Asset→Vulnerability→Identity→Attack
Path→Exposure→Remediation; IOC→CTI→Environment matches→Incidents→Response.

## 9. Deployment

Docker/Kubernetes are packaging only. `infra/docker-compose.yml` runs Postgres + API + web;
`infra/docker-compose.engines.yml` adds the open-source engine layer. Kubernetes manifests in
`infra/k8s`. Proprietary code is independently testable without Docker.

## 10. Roadmap

1. Foundation — control plane, auth, orgs, RBAC, assets, incidents, investigations, audit, API, Command Center UI, BCE, data fabric. **(this repository)**
2. Telemetry — Wazuh, Zeek, Suricata, Velociraptor adapters, SIEM search, detection engine.
3. Graph & risk — Security Graph, correlation, entity resolution, risk engine, attack paths, exposure.
4. CTI & vulnerability — MISP, OpenCTI, Nuclei, Greenbone, Trivy, KEV/EPSS prioritization.
5. Response & DFIR — SOAR, playbooks, approvals, evidence, live response, containment.
6. AI SOC — model abstraction, local/cloud models, tool calling, AI investigation/hunting/reporting.
7. Commercialization — subscriptions, metering, billing, SSO/SCIM, MSSP mode, customer portal, SLA.
8. Proprietary replacement — own agent, detection, graph store, workflow layer where justified.

## 11. Addendum — deployment, operations and licensing (2026-10)

Appended section; §1–§10 above are unchanged. Details live in the linked documents.

**Decisions.** Ten ADRs record the hard-to-reverse choices: monorepo and modular monolith,
Postgres RLS tenancy, canonical event schema, engines via adapters and licence policy, graph in
Postgres, explainable risk, AI provider abstraction and tool tiers, SOAR approval gates, MSSP
tenancy and customer portal, reporting and notifications. See [docs/adr](adr/README.md).

**Storage clarification (§6).** The implemented `events` table is partitioned **by month**
(`ensure_events_partition`, migration `0004_events.sql`). Retention drops whole partitions
beyond the plan maximum; per-organization retention applies inside them.

**Database roles (§2, §7).**

- `bloody_owner` owns the schema and is used only by the migration runner (`dist/db/migrate.js`,
  run as a Kubernetes PreSync Job or the compose `migrate` service).
- `bloody_app` is the API's runtime role (`DATABASE_APP_URL`): NOBYPASSRLS, owns nothing, so RLS
  is always enforced. Deployments give the API no schema-owner credentials.

**Data fabric (§3).** Collectors (Vector by default, or the OTel Collector) forward raw vendor
records either to the raw-payload route `POST /api/v1/ingest/<adapter>` (API key; NDJSON, or
text lines for syslog), or to Kafka topics `bloody.raw.<adapter>`. Canonical events from custom
producers go to `POST /api/v1/ingest/events`. Canonical batches flow on
`bloody.events.ingested.v1` (the API `EventBus` topic), and failures land on `bloody.dlq`.
Normalization happens server-side in `@bloody/adapters`; collectors never interpret vendor
semantics.

**Deployment (§9).**

- `infra/docker-compose.yml`: Postgres 16, Valkey, migrate, API, web (nginx, `/api` proxied),
  Mailpit, and Keycloak behind `--profile sso`. It uses three networks:
  - `edge`: published UI;
  - `core`: control plane;
  - `engines`: internal, no egress.
- `infra/docker-compose.engines.yml`: the open-source engine layer by profile (`endpoint`,
  `network`, `search`, `streaming`, `collection`, `intel`, `case`, `soar`, `vuln`, `asm`,
  `cloud`, `deception`, `forensics`, `copilot`, `all`), each engine unmodified at a pinned
  version.
- `infra/k8s`: a Kustomize base and dev/prod overlays. API and web Deployments are non-root,
  read-only rootfs, no capabilities, with HPA and PDB. Alongside them: a singleton scheduler, a
  PreSync migrate Job, an Ingress with TLS, default-deny NetworkPolicies, a ConfigMap and an
  ExternalSecret.
- The runtime contract (env vars and probe endpoints), SLOs, backups/PITR/DR, the hardening
  checklist and the upgrade strategy are in [OPERATIONS](OPERATIONS.md).

**Licensing.** Linked npm code must be permissive (CI gate `scripts/license-check.mjs`).
Copyleft engines run as separate, unmodified services. SSPL, BSL and ELv2 components are not
used. The inventory and rejected alternatives are in [LICENSES](LICENSES.md); the rationale is
in [ADR-0004](adr/0004-open-source-engines-and-licence-policy.md).

**Audiences.** MSSP, SOC and customer workflows, including onboarding, the escalation and
approval contract, the customer portal, metering and offboarding, are in [MSSP](MSSP.md).
