# Paari v4.1.0 — Commercial Foundation and Usage Metering

## Release purpose

v4.1 carries forward the v4.0 Federated Agentic Financial Control Plane and aligns the release package with the agreed product strategy: provider-neutral governance, four ecosystem participant groups, procurement/accounts-payable as the first commercial wedge, measurable risk controls, interoperability, enterprise trust and a recurring-revenue SaaS/PaaS model.

This is a local development/sandbox increment. It does not turn the repository into a hosted SaaS service or enable live autonomous financial settlement.

## Code changes in v4.1

### Privacy-minimized tenant usage metering

- Added `tenant_usage_events` with organization scope, metric, idempotency key, quantity, unit, source reference and UTC month key.
- Each newly persisted payment-intent governance evaluation records one `governance.intent_evaluated` unit, including ALLOW, DENY and REVIEW decisions. Exact idempotent replays do not create a second unit.
- Usage recording is in the same database transaction as the persisted governance decision.
- Tenant/event uniqueness prevents a single intent from being counted twice.
- The meter records counts and identifiers only; it does not duplicate amounts, beneficiary information, purpose text, account data or provider payloads.
- Added `GET /control/v1/commercial/usage?period=YYYY-MM`, protected by tenant-bound `X-Paari-Control-Key` and `X-Paari-Org` with `control:read` scope.
- The response explicitly identifies `preview_only`, `billing_enabled=false` and `charges_generated=false`.

### API/version consistency

- FastAPI metadata now identifies Paari v4.1.0.
- Product portal health metadata now reports v4.1.0.
- Added a product strategy, architecture, integration-status, commercial-model and staged acceptance document.

## Database migration

New Alembic revision: `d1e2f3a4b5c6_v41_tenant_usage_metering.py`.

Apply with:

```bash
python -m alembic upgrade head
python -m alembic check
```

The new table is additive. The previous v4.0 schema and business tables are preserved.

## Validation performed in this packaging environment

- `python -m compileall -q app tests` — passed.
- Fresh SQLite migration from baseline through Alembic head — passed.
- `alembic check` against the fresh SQLite schema — no new upgrade operations detected.
- Selected regression batches, run independently and each exiting successfully — **51 passed**: usage metering/v4.0 treasury/receiver/reconciliation (14), multi-tenancy (8), provider interface/contracts (14), control-plane engine (9), and control-plane API (6).
- The usage-metering tests verify idempotent intent metering, tenant-scoped aggregation, privacy-minimized event fields and tenant control-key authorization.
- PostgreSQL concurrency test — **skipped** because `PAARI_TEST_POSTGRES_URL` was not configured.
- Full repository test suite not run as part of this update; Mastercard HTTP-client tests requiring `respx` were not re-run.

## Explicit non-deliverables

- No subscription billing, invoice generation, tax calculation, payment collection, commercial plan enforcement or automated dunning.
- No customer/tenant has been charged by this metering component.
- No live Open Banking payment initiation or live stablecoin transaction execution.
- No independent security certification, regulator approval or production hosting.

## Next acceptance gates

1. PostgreSQL concurrency and failure-recovery validation.
2. One full provider-authorized payment lifecycle with provider-side evidence and reconciliation.
3. Strict multi-tenant security E2E and 100-agent shared treasury contention.
4. 2–3 enterprise/fintech design partners and at least one paid pilot.
5. Only then connect validated usage metrics to commercial entitlements and billing.

**Release status:** local development/sandbox release with a new commercial usage-metering foundation; not a production-certified or revenue-generating service.
