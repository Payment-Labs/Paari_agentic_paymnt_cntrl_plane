# Paari v4.1.0 — Phase 0 → 6 Carry-Out: Detailed Raw-Values Report

Date: 2026-11-30 (all phase work) · Environment: local sandbox only, `127.0.0.1:8130` · No production credentials, no real money.
Sanitized: no secrets, passwords, tokens, cert URLs, or transmission signatures. Provider event/connection/consent/capture IDs are provider-side identifiers, not credentials.

Companion to (and input values for) the authoritative `05_paari_e2e/final_acceptance_report.md` (supersedes banner, 2026-11-30).

---

## Phase 0 — Prep

| Item | Result | Raw value |
|---|---|---|
| Backend restart on 8130 | YES | `uvicorn app.main:app` on 127.0.0.1:8130 |
| `GET /health` | 200 | `status=ok`, `env=sandbox`, `database=up` |
| `GET /integrations/saltedge/callback` route | JSON 200 | proves new Salt Edge code live |
| Tunnel | fresh Cloudflare quick tunnel | `municipality-eva-titles-partner.trycloudflare.com` (PayPal + Salt Edge callback URL) |

## Phase 1 — PayPal G1 (fresh governed $1 capture)

**Order B — primary G1 evidence** (`02_paypal/capture_result_fresh.json`, `02_paypal/buyer_approval_fresh.md`):
- Governance: `TXN-PP-3bfc47`, auth `da7f1b96-42ae-42d7-ba26-d58f43fc05a3`, org `paypal-test`, decision `allow` ("all checks passed"), consume → `PROVIDER_SUBMITTED`
- PayPal: order `4U844877C3048445G` status `COMPLETED`; `application_context` = `NO_SHIPPING` + `PAY_NOW`; payee = US Business seller via `PAYPAL_PAYEE_EMAIL`
- Capture: `0R782703MA4058747` status `COMPLETED`, 1.00 USD
- Webhook: id `3GD13989Y59775903` (live tunnel URL, 19 events subscribed after dashboard fix); event `WH-0BJ40058YG312415C-9EB69478LR6398839` (genuine provider-signed `CHECKOUT.ORDER.APPROVED`), verified via `/v1/notifications/verify-webhook-signature`
- Paari: final state **PAID** (reconciled 2026-11-30T06:42:09Z); payment method: Checking ••••1030 (US buyer, Incognito)
- Buyer-page note: transient "Things don't appear to be working" = sandbox UI glitch; server-side COMPLETED is authoritative

**Order D — recovered_by_webhook by-design proof** (`02_paypal/capture_result_orderD.json`):
- Governance: `TXN-PP-ede7ed`, auth `650a8440-f909-4727-b3d1-b6c8a41a0a0b`, mandate `UM-PP-ede7ed` (ACTIVE, 2026-11-30 → 2026-12-30), agent `65089840-6335-42b5-8f05-e8101945055f`, parent `02b5f078-6580-4e38-9bd2-d647f5ea2dac`
- PayPal: order `8XG71283EW3253305` → capture `868149997X086844N` COMPLETED, 1.00 USD; webhook event `WH-6EG62541CW922923K-5N366521BR8667029`
- Audit chain (timestamps UTC 2026-11-30): `payment_proposed` 07:01:40 → `intent_decided allow` → `authorization_minted` → `authorization_consumed` → `order_submitted` 07:01:43 → **parked dead-lettered (A1 test: pending ladder active)** → `recovered_by_webhook` 07:03:55 → `paypal_order_approved` (PROVIDER_SUBMITTED→PROVIDER_AUTHORIZED) → `paypal_capture_submitted` 07:03:58 → `reconciled` + `settlement_confirmed` 07:03:59 → **PAID**
- Significance: first capture driven through the NEW Phase-3 recovery path. Recovery by design, not luck.
- Treasury note (honest): no seeded treasury bucket in `paypal-test` for this tenant at the time — **closed in Phase 5** (order `1LX33172XC9354254` produced reservation `f15e3ea2…`).

Before/after only (NOT Phase-1 evidence): order A `39652240R0160484V` (approval event lost — webhook had 0 subscribed events at the time; kept as Phase 3 A1 data), order `4WR69509D9686981Y` (prior-day PAID, capture `5JU16726915493421`, `02_paypal/capture_result.json`).

## Phase 2 — Salt Edge G2 (fake-bank consent + data + revoke)

Authoritative runs on customer `1948210885361146099` (runs 1–2) and fresh customer `1950215965501299431` (run 3, `04_saltedge/customer_002.json`).

Run 2 (`04_saltedge/connection_run2.json` + `accounts.json` + `transactions.json` + `revocation.md`, 2026-11-28):
- Connection `1948999498038516040` (`fakebank_simple_xf`, inactive → active), consent `1948999498441169229` active at fetch
- 5 accounts + 17 transactions via Paari admin routes; revoke `PUT /consents/{id}/revoke` **HTTP 200** → provider connection `inactive`, consent unreadable (400)
- Run 1 (connection `1948976176751974571`) fetched ~90s before fake-bank auto-fetch finished (0 rows), consent auto-revoked by provider — run 2 is the authoritative revocation evidence

Run 3 (`04_saltedge/connection_run3.json`, `accounts_run3.json`, `transactions_run3.json`, `revocation_run3.md`, 2026-11-30):
- Fresh customer `1950215965501299431` created via Paari route (HTTP 200) — required because the fake bank 409'd customer 001 with "You have already used these credentials to connect with this provider" (credential-reuse guard, documented negative case)
- Connection `1950216491869673777` inactive → active in ~10s (run 2026-11-30T07:17:34Z); consent `1950216492314270010` active (scopes `accounts,transactions`)
- Accounts: HTTP 200, **5 accounts** — provider_account_ids `1950216557451811579` (EUR card), `1950216557594417916` (USD), `1950216557770578685` (USD credit), `1950216557879630590` (GBP), `1950216558080957184` (USD credit_card); all normalized with currency/type/holder, masked numbers, no IBAN leakage
- Transactions: HTTP 200, **17 transactions** (e.g. `1950216557486126080` …), posted, EUR, descriptions intact
- Revoke: `PUT /integrations/saltedge/consents/1950216492314270010/revoke?customer_id=1950215965501299431` → **HTTP 200**, provider confirms `status=revoked`. Post-revoke cached read = provider semantics (stops updates, not instant reads) — documented, not a failed revoke
- `from_date` floor moved 2024-11-08 → 2024-11-10 on 2026-11-30; client + router defaults updated; `tests/test_saltedge.py` **9/9**

Yapily (separate, not mixed): institution `modelo-sandbox` discovery PASS; consent `POST /account-auth-requests` → upstream **403 "You don't have the right scope"** — provider-side Direct-API scope blocker, `03_yapily/institution.md`.

## Phase 3 — Dead-letter fix (pending buyer must not die; webhook recovers)

Code (`app/reconcile_worker.py`, `app/routers/payments.py`, `app/main.py`, `app/worker.py`):
- `_PENDING_STATES = {PROVIDER_SUBMITTED, PROVIDER_AUTHORIZED}`; backoff ladder **30s → 2min → 10min** (`_PENDING_BACKOFF_LADDER = (30, 120, 600)`); wall-clock timeout `PAARI_RECONCILE_PENDING_TIMEOUT_MINUTES` (default 30) — pending rows park for manual review ONLY after timeout; `FAILED`/`PROVIDER_UNKNOWN`/stuck-`CAPTURED` keep attempt-cap dead-letter
- `_note_webhook_recovery`: clears `dead_lettered_at`, writes **`recovered_by_webhook`** audit event (trace id resolved from the `BoundedAuthorization`), re-arms worker. Wired into both Razorpay and PayPal webhook handlers after dedup

Tests (`tests/test_reconcile_worker.py`) — all 6 pass, incl. 3 new:
- `test_pending_buyer_never_dead_letters_on_attempt_count`
- `test_pending_buyer_dead_letters_only_after_wallclock_timeout`
- `test_webhook_reverses_a_dead_letter`

Live results (PayPal, same worker logic):
- **A1: PENDING** — order B was dead-lettered at 06:27:06 while buyer unpaid (audit `reconcile_dead_letter`, attempts 5); the pending ladder kept a fresh pending order (`1LX33172XC9354254`) retrying, not dying
- **A2: recovered to PAID** — order D `8XG71283EW3253305`: audit chain `reconcile_dead_letter → recovered_by_webhook → paypal_order_approved → paypal_capture_submitted → settlement_confirmed`; capture `868149997X086844N` → **PAID**
- **A3: correct dead-letter, NOT PAID** — failed/unknown outcomes still die on attempt cap; `CAPTURED→PAID` only via corroborated reconciler read (value mismatch quarantined)

Regression sweep: **75 tests passed, 0 failed** around the worker + webhook changes.

## Phase 4 — Postgres migration drift (Schema = Code, 0 drift)

- Before: `alembic check` on Postgres reported 4 `remove_constraint` ops — `e8f901234567` (position 30 of the 39-revision chain) normalized receiver/federation unique constraints but ran **before** the Setu/financial-context tables existed (revisions 35/36); 4 columns still duplicated a UNIQUE constraint + a unique index
- Fix: new migration **`f7a8b9c0d1e2_normalize_setu_financial_context_unique_constraints.py`** (child of head `d1e2f3a4b5c6`): drops each redundant UNIQUE constraint only when an independent unique index remains — targets `financial_context_snapshots.snapshot_id`, `setu_consent_mandate_bindings.binding_id`, `setu_consents.setu_consent_id`, `setu_data_sessions.data_session_id`; FK-safe; SQLite no-op
- After: **`alembic check` = 0 drift on both Postgres and a fresh SQLite**
- Postgres-gated suite on disposable `paari_demo_test` (Postgres 16.15): **16/16 passed**, incl. `test_v40_postgres_concurrency.py` (single test function: 20-thread conditional-update race vs a 1000-unit cap → exactly 10/20 succeed, no overspend). The older "6/6" figure was a stale count — the 20-thread race is the authoritative concurrency test.

## Phase 5 — Strict security re-run (all 4 gates ON)

Gates ON: `PAARI_REQUIRE_REQUEST_PROOF`, `PAARI_REQUIRE_SAFR_ENVELOPE`, `PAARI_CONTROL_PLANE_ENFORCEMENT`, `PAARI_REQUIRE_TREASURY_BUDGET` (managed KMS noted unavailable — honest 503, not forced green).

New module `tests/test_strict_security_phase5.py` — **6/6 passed**:
1. `test_allow_reserves_treasury_under_all_strict_gates` — ALLOW + real `TreasuryReservation` row `RESERVED` + `treasury_exposure_reserved` audit event
2. `test_denied_before_provider_when_over_mandate_limit` — DENY at intent admission, no auth/txn/reservation
3. `test_treasury_ceiling_blocks_mint_when_budget_exhausted` — 409 at mint
4. `test_expired_mandate_and_revoked_agent_fail_closed`
5. `test_cross_tenant_control_key_is_denied` — other-org valid key → 200 empty list (isolation); wrong-org key pairing → 401; default-org intent not visible cross-tenant
6. `test_health_ready_remains_503_without_managed_kms` — `/health/ready` **503**, reason: no managed KMS/HSM in sandbox

Plus **41-test regression sweep passed** (control-plane + mandate + treasury modules).

Live treasury-gap close: seeded `TreasuryBudgetPolicy` **`p5-budget-9e86bd340dcb`** for `paypal-test`/USD (DAILY, $1,000); fresh governed order `1LX33172XC9354254` (`TXN-PP-60eef7`) → real `treasury_reservations` row **`f15e3ea2…`** (USD, 100¢, `RESERVED`) → order reconciled **PAID**. The Phase-1 "no treasury reservation for the tenant" limitation is closed live.

## Phase 6 — Docs consolidation (one authoritative truth)

- `05_paari_e2e/final_acceptance_report.md`: **supersedes banner added at top** ("This file supersedes all earlier sections. Latest status is here. Updated 2026-11-30."), new "Close-out 2026-11-30 — Phase 4/5/6 consolidation (AUTHORITATIVE)" section; §19, §20, Verdict, G5 and tracker item 28 updated with new results
- `05_paari_e2e/denied_escalation_treasury.md`: post-fix note added — Postgres concurrency skipped in that 2026-11-27 run, later proven **16/16 on 2026-11-30 (Phase 4)**
- `01_razorpay/reconciliation.md` **created** (was missing from spec structure): reconciles `pay_U5GAfJyDIveEyk` evidence + all four mandated explanations —
  1. **Dead-letter:** `reconcile_dead_letter` happened while the buyer was still paying; the Phase-3 fix means pending orders now retry (30s→2min→10min) instead of dying; the webhook later recovered it (`recovered_by_webhook`, live proof = order D)
  2. **Duplicate webhook:** second `webhook_applied` for order B was a duplicate event ID — deduped by `webhook_event_id`, `duplicate_ignored`, no double settlement; capture ran exactly once
  3. **Revoke cached-read (Salt Edge):** post-revoke re-fetch returns the last cached snapshot (HTTP 200) — revocation stops updates, not instant reads; provider semantics, documented
  4. **Treasury gap:** `paypal-test` had no `TreasuryBudgetPolicy` so reservations were legacy no-ops; closed live in Phase 5 (`p5-budget-9e86bd340dcb`, reservation `f15e3ea2…`)
- `programme_summary.md`: SUPERSEDED banner pointing to the 2026-11-30 authoritative close-out

## Phase status + final gate map

| Phase | Goal | Status | Raw proof |
|---|---|---|---|
| 0 | Prep | PASS | health 200, callback route JSON, new tunnel |
| 1 | PayPal G1 | PASS | orders `4U844877C3048445G` + `8XG71283EW3253305` → captures `0R782703MA4058747`, `868149997X086844N` → PAID |
| 2 | Salt Edge G2 | PASS | run-2 conn `1948999498038516040` + run-3 conn `1950216491869673777`/consent `1950216492314270010`: 5 accts + 17 txns + revoke HTTP 200 |
| 3 | Dead-letter fix | PASS | A1 PENDING, A2 recovered→PAID (order D), A3 correct dead-letter; 6/6 worker tests + 75-test sweep |
| 4 | Postgres drift | PASS | `f7a8b9c0d1e2`; `alembic check` 0 drift both dialects; 16/16 on `paari_demo_test` |
| 5 | Strict re-run | PASS | 6/6 strict tests + 41-test sweep; live reservation `f15e3ea2…`; `/health/ready` 503 (no KMS, honest) |
| 6 | Docs | PASS | supersedes banner + close-out section + 4 explanations + missing `01_razorpay/reconciliation.md` created |

**Gates:** G1 PASS (Razorpay `pay_U5GAfJyDIveEyk` + PayPal B/D) · G2 **PARTIAL** (Salt Edge PASS; **Yapily BLOCKED** — provider Direct-API scope 403, dashboard action, no code path around it) · G3 PASS · G4 PASS · G5 PASS (SQLite + Postgres) · G6 PASS.

**V4.2 verdict: complete except G2, blocked solely on the Yapily provider-side scope toggle.**

### Test totals across the programme
- Full baseline suite: 554 passed, 23 skipped, 0 failed, 0 errors (2026-11-27 green run; skips = liboqs absent + Postgres-gated + Windows permission semantics)
- Phase 3: `tests/test_reconcile_worker.py` 6/6 (+3 new) and 75-test sweep green
- Phase 4: Postgres-gated suite 16/16 on `paari_demo_test` (Postgres 16.15)
- Phase 5: `tests/test_strict_security_phase5.py` 6/6 + 41-test sweep green
- Phase 2: `tests/test_saltedge.py` 9/9
- `python -m compileall` clean across `app sdk scripts tests alembic`

### Evidence file index (all sanitized, no secrets)
- `00_environment/environment_report.md`
- `01_razorpay/` — `order_creation.json`, `capture_result.json`, `webhook_verification.md`, `reconciliation.md`
- `02_paypal/` — `order_creation.json`, `capture_result.json`, `capture_result_fresh.json` (order B), `capture_result_orderD.json` (order D), `buyer_approval.md`, `buyer_approval_fresh.md`, `webhook_verification.md`
- `03_yapily/institution.md` (BLOCKED, provider-side)
- `04_saltedge/` — `customer.json`, `customer_002.json`, `connection.json`, `connection_run2.json`, `connection_run3.json`, `accounts.json`, `accounts_run3.json`, `transactions.json`, `transactions_run3.json`, `revocation.md`, `revocation_run3.md`
- `05_paari_e2e/` — `allowed_transaction.md`, `denied_escalation_treasury.md`, `treasury_concurrency.md`, `final_acceptance_report.md` (authoritative), this report
- `programme_summary.md` (2026-11-28 summary, now carries a SUPERSEDED banner)
