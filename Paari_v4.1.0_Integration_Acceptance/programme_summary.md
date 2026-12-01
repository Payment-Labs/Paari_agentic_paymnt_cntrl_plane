# Paari v4.1.0 Multi-Provider Integration Programme — Detailed Summary

> **SUPERSEDED (for gate status) by the 2026-11-30 close-out.** This file captures the
> 2026-11-28 state (G5 was then SQLite-only; the concurrency "6/6" count here is a stale
> figure). For authoritative gate status, Postgres parity, the strict-security re-run, and the
> Phase 4/5/6 consolidation, see
> `05_paari_e2e/final_acceptance_report.md` → "Close-out 2026-11-30" (the authoritative section).
> Per-provider evidence links in this file remain valid; only the G5/concurrency framing has
> moved on.

**Date:** 2026-11-28 (programme window 2026-11-27 → 2026-11-28)
**Scope:** Local development + provider sandbox environments only (Razorpay Test, PayPal Sandbox, Yapily Modelo, Salt Edge fake-bank)
**Goal proven:** An AI agent cannot proceed with a financial action unless Paari authorizes it, and every permitted action can be traced through the external provider to its final verified and recorded outcome.

> Claim discipline (applies to every status in this document): each PASS below names the
> concrete evidence artifact or live provider state it rests on. No PASS is based on a
> mocked test alone, no provider response is treated as settlement, and Open Finance
> consent is data access — never payment authority.

---

## 1. Executive status

| Gate | Condition | Status | Basis |
|---|---|---|---|
| **G1** — Payment connectivity | Razorpay + PayPal sandbox captures verified | **PASS** | Live captures: Razorpay `pay_U5GAfJyDIveEyk`; PayPal order `4WR69509D9686981Y` → capture `5JU16726915493421` (both reconciled to PAID) |
| **G2** — Open Finance | Both consent + data-retrieval flows verified | **PARTIAL** | Salt Edge **PASS** (run 2, live end-to-end); Yapily **BLOCKED** (provider-side Direct-API scope 403) |
| **G3** — Secure callbacks | Genuine signed webhooks + duplicates handled | **PASS** | Razorpay HMAC-SHA256 on raw body; PayPal webhook-ID verification; 4× replay dedup proven on the live PayPal event |
| **G4** — Governance | Allow / deny / escalation | **PASS** | 11/11 governance chain green; deny-before-provider-call and escalation proven |
| **G5** — Financial integrity | Treasury, concurrency, reconciliation | **PASS** | 100-agent stress on SQLite (main run) + 6/6 concurrency tests on disposable Postgres DB |
| **G6** — Enterprise readiness | Tenant isolation, audit integrity, recovery | **PASS** | Tenant-scoped audit chains (hash-linked), multi-tenant provider-credential routing tests, restart-recovery checks |

**Net: 5 of 6 gates PASS; G2 is half-verified (Salt Edge complete, Yapily blocked provider-side).**
Separate acceptance items *not* covered by these runs: production-provider certification,
independent security audit, live autonomous settlement demonstration.

---

## 2. Environment baseline (Phase 0)

| Item | Status | Evidence |
|---|---|---|
| DB backup + v4.1.0 build freeze | Done | `00_environment/environment_report.md` |
| Backend `127.0.0.1:8130` + `/health` | PASS (HTTP 200, sandbox posture) | `00_environment/health_checks.md` |
| All four provider credentials present (never printed) | Verified key-presence only | environment report §provider config |
| Webhook access via Cloudflare tunnel (ephemeral; re-verified per session) | PASS at test time | health_checks.md; tunnels re-minted 11-27/11-28 |
| Test tenant / agent / mandate (small limit) | Created, identifiers in sanitized evidence | environment report §test identities |

---

## 3. Phase results with proof

### 3.1 Razorpay (Phase 1) — PASS
- Governed chain: agent intent → mandate + SAFR → treasury reservation → order created →
  netbanking test checkout completed → captured → webhook verified → reconciled **PAID**.
- Evidence: `01_razorpay/order_creation.json`, `01_razorpay/capture_result.json`
  (payment `pay_U5GAfJyDIveEyk`), `01_razorpay/webhook_verification.md`
  (HMAC-SHA256 over original raw body, `x-razorpay-event-id` dedup, unsigned/invalid/duplicate
  negative paths rejected), reconciliation record in `capture_result.json`.

### 3.2 PayPal (Phase 2) — PASS
- Live sandbox order **`4WR69509D9686981Y`** ($1.00 USD, US-seller payee, NO_SHIPPING):
  - Buyer approval by US Personal sandbox account → `APPROVED`.
  - Server-side capture → **`5JU16726915493421`**, status `COMPLETED`.
  - `PAYMENT.CAPTURE.COMPLETED` webhook delivered 4× — deduped, no duplicate state change
    (idempotency demonstrated, not assumed).
  - Paari state **PAID**, reconciled `2026-11-27T17:10:23Z`; 11-event hash-linked audit chain
    (`payment_proposed → … → settlement_confirmed`).
- **Independent re-verification on 2026-11-28 (read-only):** live `GET` order = `completed`,
  live `GET` capture = `captured`, internal DB row = PAID with provenance
  `paypal/test/api-m.sandbox.paypal.com`.
- Evidence: `02_paypal/order_creation.json`, `02_paypal/buyer_approval.md`,
  `02_paypal/capture_result.json`, `02_paypal/webhook_verification.md`;
  report §"Close-out 2026-11-28 (G1 PayPal re-verification…)".
- **Code defects found & fixed in `app/providers/paypal.py`** (each verified by live behaviour, not mocks):
  1. Missing `application_context` (`shipping_preference=NO_SHIPPING`, `user_action=PAY_NOW`)
     → the Ship-To loop on digital test orders. Fixed; approval page no longer loops.
  2. India-seller + US-buyer block → `PAYPAL_PAYEE_EMAIL` payee override to the US Business seller.
  3. **415 Unsupported Media Type on bodyless capture POST** → `_request` now always sets
     `Content-Type: application/json` on POST. This transient is why the txn briefly sat in
     `PROVIDER_UNKNOWN` (preserved in the audit `last_error`, superseded by reconciled PAID).

### 3.3 Yapily (Phase 3) — BLOCKED (provider-side)
- Institution discovery **PASS**: `modelo-sandbox` visible → `03_yapily/institution.md`.
- Consent flow **BLOCKED at `POST /account-auth-requests` → upstream 403**: the Yapily
  application lacks the **Direct API consent scope** in its developer dashboard. Hosted/redirect
  variant also unavailable ("Unknown error"). No code path can bypass a provider-scope 403,
  and it is not faked: tracker items 16–19 stay BLOCKED. Paari's side (consent-state
  validation, token storage, tenant-scoped retrieval) is implemented and tested; it is gated
  on the dashboard change.

### 3.4 Salt Edge (Phase 4) — PASS (completed 2026-11-28)
The full chain was driven **live** with IDs at every link:

```
customer 1948210885361146099
  → connect session (POST /api/v6/connections/connect, HTTP 200)
  → browser: fakebank_simple_xf fake-bank login (username/secret — public documented fixtures)
  → connection 1948999498038516040  (inactive → active in ~10 s, auto-fetch finished)
  → consent 1948999498441169229 active at fetch time (scopes: accounts, transactions)
  → 5 accounts + 17 transactions retrieved through the Paari admin routes
  → PUT /integrations/saltedge/consents/{id}/revoke  → HTTP 200
  → provider-side proof: consent no longer readable (400); connection status → inactive
```

- Evidence: `04_saltedge/connection_run2.json`, `accounts.json` (5 accounts, normalized:
  `provider_account_id`, currency EUR, nature card, balance preserved), `transactions.json`
  (17 txns; IBAN/BBAN/SWIFT/payer/payee account numbers stripped — verified absent),
  `revocation.md`. Historical `customer.json` / `connection.json` (11-27, pre-fix 404 era)
  preserved untouched.
- Run 1 (connection `1948976176751974571`) is documented honestly: data pull ran ~90 s before
  the fake-bank auto-fetch finished (0 rows) and its consent was **auto-revoked by the
  provider**, so it cannot be cited as revocation evidence — run 2 is the authoritative record.
- Post-revoke note (provider semantics, documented not faked): after revocation the provider
  still serves the **last cached snapshot** (accounts re-fetch = HTTP 200); revocation stops
  *updates*, not instant reads.
- **Code defects found & fixed** (all compile-clean, 9/9 in `tests/test_saltedge.py`):
  1. v6 endpoint shape: `POST /consents` (v5) → 404; replaced with `create_connect_session()`
     → `POST /connections/connect`; `return_to` now mandatory (upstream 400 `WrongRequestFormat`
     without it) and `from_date` floor moved to `2024-11-08`.
  2. Salt Edge edge blocks **loopback** `return_to` (403) — a public HTTPS callback (tunnel) is
     required; documented in evidence, not silently worked around.
  3. New `GET /connections` route initially 422 (Pydantic body model on GET) → fixed to plain
     query params.
  4. `revoke_consent` now sends the provider-required `customer_id`/`connection_id` query param
     (the earlier 502 was that missing param); router 400s early if neither is supplied.
  5. New `normalize_saltedge_accounts()` in `app/financial_context/normalizer.py`: the generic
     Mastercard/Finicity normalizer was dropping Salt Edge v6 fields (`currency_code` →
     `currency`, `nature` → `account_type`, `extra.*`); the first normalized pull showed
     `id=None, currency=None` — fixed and regression-tested.

---

## 4. Unified governance (Phase 5) — PASS

- **Scenario 1 (authorized, ₹1,000 vs ₹10,000 limit):** ALLOWED end-to-end, externally
  processed in sandbox, reconciled. Evidence: `05_paari_e2e/allowed_transaction.md`.
- **Scenario 2 (denied, ₹50,000 vs ₹10,000 limit):** DENIED **before** provider order
  creation; specific denial reason recorded; no reservation consumed; audit names agent,
  mandate, amount, decision. Evidence: `05_paari_e2e/denied_escalation_treasury.md`.
- **Scenario 3 (escalation, new beneficiary):** no provider execution before approval;
  reviewer identity + decision + timestamp recorded. Same evidence file.
- 100-agent stress: aggregation within shared ceiling, concurrent requests with no
  overspend, duplicate-intent idempotency, revocation/expiry rejection, provider-timeout
  → no false success, cross-tenant access denied. Evidence:
  `05_paari_e2e/treasury_concurrency.md` (SQLite main run; **Postgres concurrency 6/6** on a
  disposable `paari_v41_test` DB as the separate acceptance run).

---

## 5. 30-item tracker (authoritative copy: `05_paari_e2e/final_acceptance_report.md` §14)

| # | Item | Status |
|---|---|---|
| 1–4 | Environment: backup/build freeze, credentials+health, stable webhook access, test tenant/agent/mandate | PASS |
| 5–9 | Razorpay: order, sandbox checkout, capture, signed webhook, duplicate/invalid webhook | PASS |
| 10–14 | PayPal: order, buyer approval, capture, signed webhook, cancellation/capture-failure | PASS |
| 15 | Yapily: discover Modelo institution | PASS |
| 16–19 | Yapily: initiate authorization, consent, callback exchange, accounts/transactions | **BLOCKED** (provider 403 Direct-API scope) |
| 20–24 | Salt Edge: customer, connect fakebank_simple_xf, consent+connection, accounts/balances, transactions+revocation | **PASS** (run 2, 2026-11-28) |
| 25–30 | Unified: allowed, deny-before-provider, escalation, 100-agent concurrency, duplicate events/retries, full reconciliation+audit | PASS |

Result: **26 PASS, 4 BLOCKED (all four = Yapily items 16–19).**

---

## 6. Code changes made during the programme (all verified by live behaviour + tests)

| File | Change | Triggering evidence |
|---|---|---|
| `app/providers/paypal.py` | `application_context` (NO_SHIPPING/PAY_NOW), payee override, POST Content-Type fix | Ship-To loop; 415 on capture |
| `app/integrations/saltedge/client.py` | `create_connect_session` (v6 endpoint, `return_to` required, `from_date` 2024-11-08), connection read-back methods, `revoke_consent` query params | 404 on `/consents`; `WrongRequestFormat` 400; revoke 502 |
| `app/integrations/saltedge/router.py` | `/connect-sessions`, public read-only `/callback`, `GET/DELETE /connections(/{id})`, `PUT /consents/{id}/revoke` (param-gated), accounts route → new normalizer | Missing read-back; widget round-trip; revoke 400 |
| `app/financial_context/normalizer.py` | `normalize_saltedge_accounts` | `id=None` in first normalized pull |
| `tests/test_saltedge.py` | New focused module (9 tests): connect session, list/show/remove, revoke (incl. query-param contract), normalizer field preservation, upstream 404 typing | Regression safety for the above |

No existing tests were weakened or deleted. Existing functionality and backward compatibility
preserved (deprecated v5 route retained as documented stub).

---

## 7. Test execution summary (actual, not projected)

| Run | Result |
|---|---|
| Full SQLite suite, 2026-11-27 (baseline freeze) | **554 passed, 23 skipped, 0 failed** (skips = PQC lib absent, Postgres-only, Windows POSIX semantics) |
| PayPal re-verification modules, 2026-11-28 (`test_provider_contract`, `test_paypal_integration`, `test_multitenancy`) | **22 passed, 0 failed** (mocked layer; live claims rest on read-only GETs + DB state) |
| Salt Edge focused, 2026-11-28 | **9/9 passed** (`tests/test_saltedge.py`) |
| Normalizer-adjacent (`-k normalizer or financial_context or open_finance or setu`), 2026-11-28 | **18 passed, 3 skipped** (PQC-only skips) |
| Postgres concurrency acceptance (disposable `paari_v41_test`) | **6/6 passed** — this is the Postgres concurrency proof; production certification is still separate |

---

## 8. Security observations & claim boundaries

- Webhook signatures verified against **original raw bodies** (Razorpay HMAC-SHA256;
  PayPal webhook-ID + transmission headers); replays deduped without state duplication.
- Unknown/ambiguous provider outcomes never promoted to PAID (`PROVIDER_UNKNOWN` +
  reconciliation path proven by the PayPal 415 transient).
- All evidence files sanitized: no API secrets, tokens, webhook secrets, or full bank
  credentials; IBAN/BBAN/SWIFT/payer-payee account numbers stripped from
  `04_saltedge/transactions.json` (verified by file scan).
- "Approved" ≠ "captured" ≠ "PAID": buyer-approval and capture are separate lifecycle
  stages in the record; PAID only after provider-confirmed capture + reconciliation.
- Open Finance consent (Yapily/Salt Edge) is **data access only**, never payment authorization.
- Unverified and labelled as such: Postgres serializable edge cases beyond the 6-test
  acceptance run, full strict multi-institution SAFR federation E2E, managed KMS/HSM keys,
  real KYC/KYB, autonomous live settlement.

## 9. Remaining work (all non-code or dashboard-gated except Yapily connector drive)

1. **Yapily:** enable Direct API consent scope in the Yapily developer dashboard for the app
   behind the current credentials → then drive items 16–19 with the existing Paari connector
   (same pattern as the Salt Edge run). Until then G2 stays PARTIAL.
2. Re-run `alembic check` on both SQLite **and** Postgres after the model-touching migrations
   in any future release (known `alembic check` drift caveat noted in the report §10).
3. Production-provider certification, independent security audit, and live autonomous
   settlement remain out of scope for this sandbox programme by design.

---

### Where each claim lives

- Full tracker + gate verdicts + both 2026-11-28 close-out sections:
  `Paari_v4.1.0_Integration_Acceptance/05_paari_e2e/final_acceptance_report.md`
- Provider evidence: `01_razorpay/`, `02_paypal/`, `03_yapily/`, `04_saltedge/`
- Governance/stress evidence: `05_paari_e2e/allowed_transaction.md`,
  `denied_escalation_treasury.md`, `treasury_concurrency.md`
- Environment baseline: `00_environment/environment_report.md`, `health_checks.md`
