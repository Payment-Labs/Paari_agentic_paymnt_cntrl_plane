# Paari v4.1.0 — Agentic Financial Governance Control Plane

**Positioning:** Paari is a provider-neutral governance layer between AI agents and financial infrastructure. **Agents initiate. Paari governs. Financial providers execute.** Organizations define authority and risk policy; Paari evaluates each request; supported providers remain responsible for payment execution and authoritative settlement status.

Paari is designed as a **SaaS control plane with a PaaS developer/API layer**, with dedicated/private deployment as an enterprise option. This repository is a locally runnable development/sandbox release and production-oriented reference—not a hosted production service, financial licence, independent security certification or proof of live autonomous settlement.

## Start here

- [v4.1 product strategy, architecture, four ecosystem teams, integrations, commercial model and roadmap](docs/V41_PRODUCT_STRATEGY_AND_ARCHITECTURE.md)
- [v4.1 release notes and validation boundaries](docs/V41_RELEASE_NOTES.md)
- [v4.0 architecture baseline](docs/V40_ARCHITECTURE.md) and [v4.0 release notes](docs/V40_RELEASE_NOTES.md)
- [Production deployment reference](deploy/production/ENVIRONMENT.md)
- [Security packaging notice](docs/SECURITY_PACKAGING_NOTICE.md)

## The four participant groups

| Participant | Role in Paari |
|---|---|
| AI Agent Developers | Build agents and integrate through SDK/API |
| Fintechs & Payment Platforms | Embed governance into payment workflows and orchestrate supported execution |
| Enterprises | Own agents, delegate authority, define budgets and approve activity |
| Financial Infrastructure Providers | Supply consented financial data or execute payments through their own rails |

## v4.1 additions

- Added privacy-minimized, tenant-scoped usage events for persisted governance evaluations.
- Added tenant-scoped aggregate usage API: `GET /control/v1/commercial/usage?period=YYYY-MM`.
- Usage records are idempotent per tenant and payment intent, and are committed with the governance decision.
- Usage API exposes counts only and explicitly reports `billing_enabled=false`; it does not invoice or charge customers.
- Added a detailed commercial strategy, provider-status matrix, first-use-case recommendation and P0/P1/P2 delivery gates.

## Existing v4.0 platform foundation

- Agent identity, signed delegation/mandates, bounded authorization and SAFR dispositions.
- Tenant-scoped control APIs, Organization Portal and internal Paari Console reference.
- Shared treasury budgets and atomic payment authorization reservations.
- Signed receiver acceptance/rejection and separate credit-attestation evidence.
- Provider adapters, idempotency and durable reconciliation worker.
- Setu AA consent-bound financial-context governance and Mastercard Open Finance data connector.
- Federation and agent portability foundations.

## Integration and production boundary

Setu AA and Mastercard Open Finance are financial-data/context connectors, not proof of payment initiation. Standard Razorpay/PayPal payment adapters do not automatically confer autonomous agent payment mandates. The included stablecoin workflow is a route preview, not wallet signing, blockchain broadcast or finality. See the [v4.1 integration status matrix](docs/V41_PRODUCT_STRATEGY_AND_ARCHITECTURE.md#provider-neutrality-and-interoperability).

The project still requires PostgreSQL concurrency validation, provider-authorized end-to-end execution and reconciliation, managed KMS/HSM, trusted KYB/identity, workforce SSO/MFA, external security testing, disaster recovery, hosted SaaS operations, billing and commercial customer validation.

## Local setup

Python 3.11 recommended. Copy `.env.example` to `.env` and configure independent random sandbox secrets. Do not use real consumer financial information in this sandbox.

```bash
python -m venv .venv
# Activate the environment (Windows: .venv\Scripts\Activate.ps1)
pip install -r requirements-dev.txt
# Set PAARI_ENV=sandbox and PAARI_DATABASE_URL / ALEMBIC_URL to a sandbox DB
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` for API documentation. Apply migrations before starting the API. Keep all secrets out of source control.

## Focused v4.1 validation

```bash
python -m pytest -q tests/test_usage_metering.py tests/test_v40_treasury.py tests/test_v40_receiver_precheck.py tests/test_reconcile_worker.py
```

The `v37_treasury_100_agents_demo.py` script demonstrates local agent registration/fleet setup only; it does not execute payments. Use a fresh disposable database and synthetic records.

## Usage-metering endpoint

Use an organization control key with `control:read` scope:

```http
GET /control/v1/commercial/usage?period=2026-11
X-Paari-Control-Key: <organization-control-key>
X-Paari-Org: <organization-id>
```

The endpoint is a usage preview. It is not a bill, invoice or final commercial usage statement. Billing and plan entitlements are not implemented.

---

## Paari v3.7.1 stability fixes

- Copy `.env.example` to `.env` and replace all placeholders with independently generated values. Use a URL-safe value for `PAARI_POSTGRES_PASSWORD` because it is used in the database URL. Never commit `.env` or `paari_signing_key.pem`.
- The Compose deployment enables control-plane, receiver, federation, signed-mandate, and SAFR-envelope enforcement by default. Configure a trusted identity-provider adapter and provider sandbox credentials separately; a healthy `/health` endpoint does not imply `/health/ready` is ready.
- If `docker-compose.local.yml` is used with an existing volume created with a different database password, changing the Compose environment alone does not rotate the existing PostgreSQL role. Rotate the role password through a trusted local database session before reconnecting with the new value.
- Do not use `docker compose down -v` unless you intend to delete persistent database data.
- The test suite uses a disposable database and simulated provider by default. Provider-test success is not production certification.

### Compose quickstart (local sandbox only)

```powershell
Copy-Item .env.example .env
# Edit .env: replace each placeholder with an independently generated secret.
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-WebRequest http://127.0.0.1:8000/health/ready
```

The local PEM key is generated in the named `signing_keys` volume if absent; never
copy a real signing key into this archive. `/health/ready` may correctly return HTTP
503 until provider sandbox credentials and all required configuration are present.
The Compose healthcheck uses `/health` as a liveness probe. The host API port is bound
to loopback only. Do not run `docker compose down -v` unless intentionally deleting
all named Compose volumes and their data.


## Paari v3.7.1 local test run

The strict control-plane checkout-flow harness is available against an isolated
SQLite database and a local Razorpay-compatible stub. It uses synthetic identity,
receiver and federation fixtures; these fixtures are test evidence only, not KYC/KYB.

```bash
python scripts/llm_agent_e2e.py --with-server --rehearse --strict-control-plane --execute-stub
```

This command verifies one signed, bounded order submission, single-use replay
rejection, institutional control-plane and SAFR evidence, and an over-limit denial.
It does **not** verify provider-native autonomous settlement, a real Razorpay payment,
or production identity verification. The harness uses standard checkout mode for
the local order test because the repository does not include a provider-native
agentic-mandate adapter; autonomous mode correctly fails closed without one.

The three `test_pqc_*.py` modules require the optional `liboqs-python` package.
They now skip cleanly when that optional dependency is absent; PQC functionality has
not been validated in environments without liboqs.


## Enterprise risk modules retained in the backend

The Organization Portal exposes **Treasury & Risk** as its enterprise risk workspace. Data permissions/portability and payment-rail route-preview modules remain in the backend for future integration but their separate portal pages and navigation have been removed to keep the customer workspace focused. The Platform Console Approvals & Applications page now reviews parent applications only; provider/institution application cards have been removed from that page. The parent review flow for SAFR escalations is documented in [the portal refinement summary](docs/PORTAL_REFINEMENT_2026-11-03.md) and [the parent-review implementation guide](docs/ORGANIZATION_PORTAL_PARENT_REVIEW.md).


## Stage 1 validation snapshot (2026-11-16)

The earlier Stage 1 validation session recorded 137 selected tests passing. In the current packaging pass, 52 selected Stage 1/onboarding/control-plane/portal regression tests were rerun successfully, along with compilation and 17/17 local demo checks. An additional broader batch did not complete within its 180-second limit, and the complete repository suite is not claimed as passing. See [STAGE1_VALIDATION_REPORT.md](docs/STAGE1_VALIDATION_REPORT.md) for exact scope and limitations. The optional Docker/Nginx ingress profile still requires validation in a Docker-enabled environment.


## Security packaging note

The updated archive excludes the local unencrypted signing key found in the input bundle. Treat that input key as exposed and follow [the rotation and packaging notice](docs/SECURITY_PACKAGING_NOTICE.md) before relying on signatures from any environment that used it.


## Parent-facing SAFR escalation review

A payment held for SAFR escalation or parent step-up appears in the authenticated parent's Organization Portal Overview and Payment Tracker review queue. Parent decisions require password re-authentication and a reviewer note. Approval re-runs Paari release checks and may issue a bounded single-use authorization for the owning agent; rejection uses the signed reject path and denies the intent. The parent dashboard never receives the authorization token. See [Parent Portal Refinement Test Report](docs/PARENT_PORTAL_REFINEMENT_TEST_REPORT.md) for the tested boundary. This implementation is sandbox-only and is not a production parent-key custody or reviewer identity design.


## Separate Paari websites

- External Organization Portal: `http://127.0.0.1:8000/organization` (also available at legacy `/portal`).
- Internal Paari Console: `http://127.0.0.1:8000/console`.
- Full guide: `docs/SEPARATE_WEBSITES_GUIDE.md`.

The two UI documents are independently maintained under `web/organization/` and `web/internal/`; both connect to the shared Paari API.

## Stage 1 security and regulator-briefing increment

For the local onboarding walkthrough, set `PAARI_KYB_SIMULATION=1` in the sandbox `.env`. This only enables the synthetic KYB journeys; the API and both portals label them as non-verification. Keep it `0` outside the local demo. The simulation selector remains hidden unless the API confirms that this flag is enabled.

Stage 1 adds a locally runnable zero-trust agent ingress reference, sandbox KYB
journeys and evidence-first SAFR decisions. See:

- `docs/STAGE1_ZERO_TRUST_GATEWAY.md` — mTLS topology, certificate enrollment,
  Agent Card binding, revocation, trusted-proxy rules and local setup.
- `docs/STAGE1_REGULATORY_PITCH_BOUNDARIES.md` — accurate capability wording,
  responsibility model and outstanding legal/technical assurance gates.
- `docs/STAGE1_VALIDATION_REPORT.md` — exact local checks, selected test results,
  and validation items that could not be completed in this environment.
- `docs/STAGE1_LOCAL_RUN_GUIDE.md` — Windows/Docker Desktop sandbox setup,
  local CA generation, Agent Card certificate enrollment and revocation walkthrough.
- `deploy/nginx/paari-mtls-agent-ingress.conf` and
  `docker-compose.mtls.yml` — optional dedicated mTLS payment-ingress profile.
- `scripts/mtls_pki.py` — local-only CA, gateway and agent-certificate generation.

The sandbox KYB simulator is opt-in (`PAARI_KYB_SIMULATION=1`) and supports
`auto_approve`, `review_required`, `reject` and `provider_unavailable`. Its
records explicitly state `sandbox_only=true` and `legal_identity_verified=false`.
It does not call ACRA, MCA or any live KYC/KYB service. The simulation must never
be treated as legal identity evidence or used in a production environment.

The mTLS gateway profile is enabled with:

```bash
python scripts/mtls_pki.py init --out ./local_pki
python -m pip install -r requirements.txt -r requirements-postgres.txt -r requirements-dev.txt
# Complete .env with independent sandbox secrets before starting Compose.
docker compose -f docker-compose.yml -f docker-compose.mtls.yml up -d --build
```

For an existing active Agent Card, issue and register its certificate:

```bash
python scripts/mtls_pki.py issue-client --out ./local_pki --agent-id <AGENT_ID> --org-id <ORG_ID> \
  --agent-card-private-key ./agent-private.pem --agent-card-public-key ./agent-public.pem
```

Post the generated `local_pki/clients/<AGENT_ID>.register.json` payload (certificate plus Agent Card proof-of-possession signature) to `POST /control/v1/agents/<AGENT_ID>/mtls-certificates` using the Paari administrator API key. The Agent Card private key signs the exact certificate/organization binding payload locally and is never submitted to Paari. Use the issued client certificate and key when calling
the dedicated `https://agent-gateway.local:8443/v1/payments/intent` listener.
See the gateway guide for DNS/hosts-file and certificate details.

`/health/ready` and production startup gates require explicit production mTLS
configuration. Direct application access is not a substitute for the trusted
proxy: production networks must prevent all bypass paths and pin a narrow proxy
CIDR. The optional compose profile is a developer sandbox, not a production
PKI service.

Every newly recorded payment intent now exposes versioned `reason_codes`,
`reason_evidence` and `reason_catalog_version`; strict institutional control-plane
decisions persist the corresponding fields as well. Evidence includes server-side
policy evaluations, observed transaction values, and configured thresholds. For
example, a velocity review records the observed request count and the configured
limit/window. Null or unavailable values are not filled from client assertions.

**Release status:** this is a local security/governance increment, not a
production-ready or regulator-approved release. Live launch remains blocked
until the independently verifiable gates in
`docs/STAGE1_REGULATORY_PITCH_BOUNDARIES.md` are complete.


## v3.9 Open Finance governance increment

The Setu AA lifecycle now supports active consent binding to a same-user signed payment mandate, completed data-session normalization, AES-GCM encrypted source snapshots, organization-scoped financial-context retrieval and revocation propagation. The payment-intent flow records Open Finance context provenance and freshness as an additional governance signal. Fresh context is optional/OBSERVE-only by default; explicitly enabling `PAARI_REQUIRE_FRESH_FINANCIAL_CONTEXT=1` makes it mandatory at payment admission and execution.

The Setu integration supplies account information only. It does not initiate or execute payments, confer payment authority, or prove funds will settle through a payment rail. Read [docs/V39_OPEN_FINANCE_GOVERNANCE.md](docs/V39_OPEN_FINANCE_GOVERNANCE.md) for API payloads, configuration, lifecycle and limitations.

**v3.9 release status:** targeted local tests pass for the new binding, snapshot, encryption, retrieval, revocation and freshness-gate paths. The broader Setu test group could not be collected in the packaging environment because the `respx` development dependency was unavailable; no complete repository-suite pass is claimed. PostgreSQL concurrency, external Setu UAT and real provider settlement remain outstanding. This remains a local engineering and sandbox integration release, not a production-ready financial service.
