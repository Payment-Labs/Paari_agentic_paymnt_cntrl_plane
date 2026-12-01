# Paari v4.1 — Product Strategy, Architecture and Commercialization Plan

**Release identity:** `4.1.0-commercial-foundation`  
**Product positioning:** The Agentic Financial Governance Control Plane  
**Core rule:** *Agents initiate. Paari governs. Financial providers execute.*

This document turns the product and market discussions into an implementation-oriented product definition. It deliberately separates code that exists in this repository from work that is planned, provider-dependent or requires external validation.

## 1. Product definition

Paari is a provider-neutral governance layer between AI agents and financial infrastructure. It validates agent identity, delegated authority, user/organization mandates, transaction context, organizational policies, treasury boundaries, receiver controls and risk disposition before a supported payment instruction is released to an execution provider.

Paari is **not** an AI agent builder, bank, Account Aggregator, payment network, custodian or replacement for a payment provider. The organization that owns the financial relationship retains authority and financial responsibility. The provider or rail remains responsible for executing and reporting its own transaction.

The product model is:

- **SaaS control plane:** hosted organization workspace for identity, authority, policy, treasury, approvals, monitoring and audit.
- **PaaS developer layer:** authenticated APIs, SDKs, protocol contracts, webhooks and sandbox for AI-agent platforms and fintech developers.
- **Dedicated/private deployment:** separately operated deployment option for institutions with specific security, data-residency or operational requirements.

The current source package supplies a local development/sandbox implementation and production-oriented deployment reference. It is not an already-hosted production service.

## 2. Four ecosystem participants and their responsibilities

| Participant | Responsibility | Paari interface | What Paari contributes |
|---|---|---|---|
| AI agent developers | Build agents and agent platforms | SDK, API, protocol schemas, sandbox | Agent identity, signed intent, bounded authorization, decision and status interfaces |
| Fintechs and payment platforms | Embed payment workflows and orchestrate supported provider calls | Tenant API, provider adapter contracts, webhooks | Pre-execution governance, consistent policy outcome, traceable decision evidence |
| Enterprises | Own or sponsor agents and delegate financial authority | Organization Portal, tenant-scoped control APIs | Agent fleet, mandates, budgets, beneficiary controls, maker-checker, approvals and audit |
| Financial infrastructure providers | Supply financial data or execute transactions | Open Finance connectors, payment adapters, receiver APIs | Structured and policy-governed instructions; Paari does not replace provider authentication or execution |

### Responsibility boundary

1. The developer builds the agent; the developer does not grant it enterprise financial authority merely by deploying it.
2. The enterprise or authorized principal establishes the delegation and policy.
3. Paari verifies that the proposed action is inside the applicable authority and risk boundaries.
4. The fintech/provider performs its own required authentication, account/mandate checks and execution.
5. Provider-confirmed status is reconciled into Paari. A Paari approval or receiver acknowledgement alone is not settlement evidence.

## 3. End-to-end architecture

```mermaid
flowchart TB
    DEV[AI Agent Developer / Agent Platform] -->|SDK, API, signed intent| AGENT[AI Agent]
    ENT[Enterprise / Organization] -->|Signed authority, policies, budgets| ORG[Organization Portal & Tenant API]
    AGENT -->|Payment intent + proof| EDGE[Paari Gateway / Tenant Boundary]
    ORG --> REG[Agent Registry & Delegation]
    EDGE --> REG
    REG --> ID[Identity, Certificate, Session & Revocation]
    ID --> MANDATE[Mandate and Capability Verification]
    MANDATE --> CONTEXT[Payment Context & Consent Evidence]
    CONTEXT --> SAFR[SAFR Disposition Engine]
    SAFR --> POLICY[Organization / Risk / Beneficiary Policies]
    POLICY --> TREASURY[Atomic Treasury Reservation]
    TREASURY --> RECEIVER[Optional Signed Receiver Precheck]
    RECEIVER --> AUTH[Bounded Single-use Authorization]
    AUTH --> ADAPTER[Provider Adapter Boundary]
    ADAPTER --> BANK[Bank / Fintech / Payment Rail / Wallet Provider]
    BANK --> RECON[Provider Callback & Reconciliation Worker]
    RECON --> AUDIT[Audit, Evidence, Monitoring]
    SAFR --> AUDIT
    TREASURY --> AUDIT
    ID --> AUDIT
    DEV --> DOCS[Developer Portal / SDK / Docs]
    ENT --> AUDIT
```

### Decision sequence

1. An authenticated agent submits a signed, idempotent payment intention.
2. Paari checks the tenant boundary, agent identity, certificate/session, proof-of-possession and replay status.
3. Paari verifies parent authority, delegation, mandate, capability, amount, currency, purpose and expiry.
4. Where applicable, Paari evaluates consent-bound financial context and its provenance/freshness. Open Finance consent is data access permission, not a payment mandate.
5. SAFR returns `DENY`, `ESCALATE`, `AUTO_EXECUTE` or `OBSERVE` using the configured policy and evidence.
6. Treasury reserves tenant exposure atomically for an authorization where a budget policy is enabled/required.
7. Where required, the receiver signs an intent-bound acceptance. A rejection blocks execution; acceptance does not prove settlement.
8. A supported provider adapter receives a bounded authorization and stable idempotency reference.
9. Provider callbacks and readback feed durable reconciliation. `PAID` requires provider-side corroboration of the exact transaction bounds.
10. Paari persists policy, authorization, receiver, provider and reconciliation evidence for review.

## 4. Provider-neutrality and interoperability

Provider-neutrality is a product principle, not a claim that every rail is already connected. Paari should keep a common governance model while using separate provider adapters for provider-specific authentication, request formats, idempotency, webhooks, readback and settlement rules.

### Intended interoperability contract

A common payment context should carry only the minimum necessary fields:

- Paari tenant and authenticated agent identity;
- signed parent/delegation and mandate references;
- action, purpose and capability being requested;
- amount, currency and idempotency reference;
- beneficiary/receiver reference and destination type;
- policy decision, decision identifier and relevant reason codes;
- provider execution reference and provider-reported lifecycle state.

The receiving provider must independently enforce its own rules. Paari must not treat an adapter's existence, a successful HTTP response, or a sandbox callback as proof that the financial rail has settled money.

### Integration status in this source package

| System / rail | What is present | What is not established by this package |
|---|---|---|
| Setu Account Aggregator | Consent lifecycle, signed-mandate binding, financial-information session handling, normalization, encrypted snapshots and governance context | Payment initiation or settlement; an Account Aggregator consent is not payment authority |
| Mastercard Open Finance / Finicity | Configurable data aggregation sandbox client and API routes | Verified successful customer credential execution in this release; payment execution or settlement |
| Razorpay | Standard order/payment adapter and provider reconciliation interfaces | Provider-enabled server-to-server autonomous debit unless the exact provider agentic contract and credentials have been provisioned and tested |
| PayPal | Standard checkout/payment adapter and request-idempotency support | General autonomous agent mandate/debit authority for every account or product |
| Open-banking payment initiation | Provider abstraction and target architecture only | A live account-to-account payment-initiation provider integration is not proven here |
| Stablecoin | Route preview, resource types and explicit requirements in code | Wallet custody/signing, RPC broadcast, sanctions/screening, confirmations or chain finality |
| Receiver institution | Signed intent-bound acceptance/rejection and credit-attestation evidence | Independent legal KYB and proof that funds were credited or settled |

### Integration rules

- Never conflate account-information access with payment-initiation authority.
- Never assume a provider's ordinary checkout API is an autonomous payment API.
- Do not guess provider endpoints or represent a provider feature as enabled without contract-level confirmation.
- Keep credentials and private keys outside source control and tenant-isolated.
- Require provider-specific conformance tests for idempotency, timeout-after-submit, late webhook, readback and exact amount/currency corroboration.

## 5. First commercial use case: enterprise procurement / accounts payable

The first target use case should be **enterprise procurement and accounts-payable agents**, not a broad horizontal launch across every financial activity.

Example: an enterprise deploys 100 agents to review invoices, validate supplier details and propose payments. The organization defines an aggregate treasury ceiling, per-agent limits, approved supplier list, currencies, time windows and human approval thresholds. Paari evaluates each proposal before it reaches the configured payment platform. Concurrent reservations prevent multiple agents from independently consuming the same remaining budget. Duplicate/replay attempts are rejected, risky requests are escalated, and provider outcomes are reconciled.

### Why this is a useful first wedge

- A clear economic buyer exists: finance, treasury, procurement or risk leadership.
- Repeated payment proposals create measurable governance workload and usage.
- Limits, beneficiaries, approval chains and reconciliation are already central to the workflow.
- Success can be measured without claiming Paari itself is the bank or payment rail.

The initial paid pilot should be narrow: one enterprise, one business workflow, one or two supported execution integrations, a defined set of agents, synthetic or explicitly authorized test data, and agreed acceptance metrics.

## 6. Six long-term survival pillars

### 6.1 Provider-neutral governance

Maintain a common policy, mandate and decision model across independent providers. Do not become dependent on one card network, bank, wallet or data aggregator. Preserve the ability to add and replace adapters without rewriting enterprise policies.

**Repository status:** provider interfaces, tenant-specific routing seams, Open Finance context, receiver and federation modules exist. Cross-provider live conformance is not established.

### 6.2 Deep integrations

Integrate deeply enough to handle provider authentication, consent/mandate lifecycle, idempotency, webhook verification, timeouts, status readback and reconciliation. A simple API connection is not a moat.

**Repository status:** Setu and Mastercard data connectors plus Razorpay/PayPal payment adapters exist. A fully provisioned autonomous payment provider contract and live open-banking payment initiation remain outstanding.

### 6.3 Measurable risk reduction

Measure unauthorized attempts blocked, replay/duplicate requests rejected, time to revoke, false denial/escalation rate, manual review time, reconciliation success and unresolved provider outcomes. Establish a customer baseline before claiming fraud or loss reduction.

**Repository status:** policy evidence, reason codes, treasury reservations, signed receiver prechecks and reconciliation are implemented locally. Independent customer outcome measurements do not exist yet.

### 6.4 Enterprise trust

Complete managed KMS/HSM integration, trusted identity/KYB provider integration, staff MFA and role separation, tenant-specific key isolation, independent penetration testing, incident response, backup/restore and disaster recovery. The governance system itself must be governed: privileged policy changes require strong authorization and audit.

**Repository status:** cryptographic identity, mTLS references, certificate binding, tenant-scoped APIs, signed mandates and audit evidence exist. Managed key operations, independently verified KYB and external assurance remain gates.

### 6.5 Interoperability

Use versioned schemas and adapter contracts so organizations can keep their governance policies when they change a bank, fintech or agent platform. Portability must not automatically transfer authority: the destination must verify identity, issuer trust, authorization and obtain fresh consent where required.

**Repository status:** protocol schemas, SDK, federation agreements and portability staging exist. Independent institution-to-institution acceptance and live authority transfer are not proven.

### 6.6 Recurring revenue

Monetize durable customer value through annual enterprise SaaS, developer/API usage tiers, agent-fleet tiers, premium risk/audit features, dedicated deployment, integration and support. Avoid pricing solely on transaction value until legal, provider and customer economics are understood.

**Repository status:** v4.1 adds a privacy-minimized usage-event foundation for governance evaluations and an organization-scoped aggregate usage endpoint. Subscription billing, invoice generation, plan enforcement, payment collection and customer contracts are not included.

## 7. v4.1 usage metering foundation

Every newly persisted payment-intent governance evaluation records one tenant-scoped usage event:

- Metric: `governance.intent_evaluated`
- Unit: `intent`
- Idempotency: unique per tenant and persisted intent identifier
- Tenant boundary: usage API resolves organization from the authenticated organization control key and `X-Paari-Org`
- Privacy: metering stores counts and identifiers only; it does not copy payment amount, purpose, beneficiary, bank payload or provider response
- Transaction semantics: the event is written in the same database transaction as the persisted governance decision

Read aggregate usage for a UTC calendar month:

```http
GET /control/v1/commercial/usage?period=2026-11
X-Paari-Control-Key: <organization-control-key>
X-Paari-Org: <organization-id>
```

Example response:

```json
{
  "tenant_id": "org-example",
  "period": "2026-11",
  "metrics": {
    "governance.intent_evaluated": {
      "quantity": 1250,
      "event_records": 1250
    }
  },
  "total_metered_units": 1250,
  "metering_mode": "preview_only",
  "billing_enabled": false,
  "charges_generated": false
}
```

This endpoint is a metering preview, not an invoice, billable statement or subscription system. Do not charge customers from it until pricing, event taxonomy, corrections, retention, tax and billing controls are designed and independently tested.

## 8. SaaS/PaaS revenue model (commercial proposal)

| Revenue stream | What customers pay for | Preconditions |
|---|---|---|
| Enterprise SaaS subscription | Organization Portal, agent fleet, policy/mandate governance, treasury, approval and audit workflows | Hosted multi-tenant service, tenant isolation assurance, support and service levels |
| Developer/API tiers | API calls and governance evaluation volume, SDK support, sandbox and webhooks | Mature usage metering, fair-use limits, developer onboarding and billing |
| Agent fleet tiers | Number of active/managed agents and advanced organization-wide controls | Defined agent lifecycle, quotas, entitlement enforcement and reporting |
| Premium risk and audit | Advanced monitoring, portfolio exposure, policy analytics, immutable evidence export | Validated metrics, audit integrity and customer-specific controls |
| Dedicated/private deployment | Private cloud deployment, data-residency options and customer-controlled operations | Deployment automation, upgrade support and security operations |
| Integration and support | Provider onboarding, custom adapters, migration and premium support | Repeatable integration contracts, support process and delivery economics |

No price is market-validated in this release. Pricing should be tested with design partners and tied to measurable customer value, implementation effort and support cost. Illustrative pricing in business discussions must be labeled as hypothetical, not a committed price list.

## 9. Commercial and production-readiness gates

### P0 — Prove core reliability and customer value

1. Run PostgreSQL concurrency, isolation and recovery tests on the exact supported PostgreSQL version and topology. Prove shared budget ceilings under concurrent authorizations.
2. Complete one provider-backed payment lifecycle in a provider-authorized sandbox or production-approved environment: authorization, submission, ambiguous timeout, webhook, readback and reconciliation. Report provider-specific limitations honestly.
3. Produce a strict end-to-end evidence report covering tenant A/B isolation, 100-agent fleet controls, emergency revocation, duplicate payment requests, provider failure and recovery.
4. Select procurement/accounts payable as the first vertical and recruit 2–3 design partners. Secure at least one paid pilot before broad expansion.
5. Validate the usage-metering event taxonomy and retention policy before connecting it to invoices or pricing.

### P1 — Operationalize enterprise trust and SaaS

1. Managed KMS/HSM, key rotation and tenant-level cryptographic isolation.
2. Workforce SSO/SAML, MFA, SCIM, privileged access reviews and support access auditing.
3. External penetration test, privacy/legal assessment, backup/restore, disaster recovery, monitoring, alerting and incident response.
4. Subscription plans, entitlements, quotas, usage corrections, invoice/tax integration and billing-provider connection.
5. Hosted tenant provisioning, migrations, upgrade strategy, service-level objectives, customer support and status communication.

### P2 — Expand only against validated demand

1. Add additional open-banking payment-initiation providers where contracts and local rules permit.
2. Add stablecoin execution only after custody/signing, chain/network allowlists, sanctions screening, fee/gas policy, confirmations, finality and legal requirements are addressed.
3. Add cross-institution federation and consent-based portability after destination trust and liability boundaries are proven.
4. Expand beyond procurement/AP into treasury, supplier settlement and other agentic financial workflows only when customers request them.

## 10. Evidence-based business metrics

Track these in pilots and production:

- governance evaluations and authorized actions, by tenant and workflow;
- unauthorized or out-of-policy proposals denied;
- duplicate/replay proposals rejected;
- revocation propagation latency;
- approval and manual-review time;
- false denial and unnecessary escalation rate;
- percentage of provider transactions reconciled within the target window;
- unresolved `PROVIDER_UNKNOWN` and dead-letter queue age;
- tenant isolation/security test results;
- customer deployment time, renewal, expansion and recurring revenue.

Do not claim a fraud reduction percentage, regulatory approval, payment settlement or uptime SLA without measured evidence.

## 11. Readiness boundary

**Locally implemented:** identity and delegation foundations, SAFR dispositions, tenant-scoped APIs, treasury reservations, signed receiver prechecks, provider adapter contracts, reconciliation worker, Setu consent/context handling, Mastercard Open Finance data connector, federation/portability modules, portal/console reference, and v4.1 usage-metering foundation.

**Sandbox / simulated / adapter-dependent:** KYB review, some provider workflows, route previews, stablecoin paths, and external provider behavior. A connector being present does not mean credentials are configured or upstream calls have succeeded.

**Not established as production-ready:** hosted SaaS operation, live open-banking payment initiation, live autonomous agentic settlement, stablecoin broadcast/finality, independent cross-institution receiver verification, managed KMS/HSM operations, independent security certification, applicable regulatory approvals, subscription billing, paying customers or commercial profitability.

A production claim requires evidence from the actual provider, infrastructure and operating environment. A passing local test suite proves only the behavior covered by that suite.
