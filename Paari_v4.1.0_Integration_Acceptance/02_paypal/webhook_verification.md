# 02_paypal / webhook_verification.md — PayPal Webhook Verification & Idempotency

**Phase:** G3 secure callbacks (PayPal leg). **Date:** 2026-11-27 (live deliveries);
2026-11-28 (independent re-verification, read-only). **Tenant:** `paypal-test`.

## Verification mechanism (not client-ID stand-in)

- Paari uses PayPal's `POST /v1/notifications/verify-webhook-signature` with the
  **real registered webhook ID** for the `PAYPALTEST` tenant
  (`PAYPAL_WEBHOOK_ID__PAYPALTEST` set in `.env`; value never printed).
- Verification inputs (all five required transmission headers enforced —
  `app/providers/paypal.py::verify_webhook`): `paypal-auth-algo`, `paypal-cert-url`,
  `paypal-transmission-id`, `paypal-transmission-sig`, `paypal-transmission-time`,
  plus the raw event JSON. Missing any header → `False` (fail-closed).
- Only `verification_status == "SUCCESS"` from the provider verification API is
  treated as verified; receiver rejects unverified events with 401.
- Event ownership is checked against the tenant's provider account and the
  transaction bounds (amount/currency/tenant); mismatches are quarantined,
  never state-changing.

## Live event log for order 4WR69509D9686981Y (from Paari audit chain)

| # | kind | transmission/event id | note |
|---|------|----------------------|------|
| 99 | paypal_order_approved | `WH-3DP70951KN3129849-4TE35132HS0801333` | 1st delivery, verified |
| 100 | paypal_order_approved | `WH-6P038540P9204411G-5N342068CF733615N` | 2nd delivery (distinct transmission), verified |
| 101 | paypal_order_approved | `WH-3DP7…0801333` (repeat) | deduped — no state change duplicated |
| 102 | paypal_order_approved | `WH-3DP7…0801333` (repeat) | deduped |
| 103 | paypal_capture_submitted | `WH-3DP7…0801333` | capture evidence recorded |
| 104 | settlement_confirmed | — | `CAPTURED → PAID` via corroborated provider read (not webhook-minted) |

`provider_transactions.webhook_event_id` = `WH-3DP70951KN3129849-4TE35132HS0801333`.
The 4× `paypal_order_approved` rows are repeated deliveries of the same approval;
each was signature-verified and deduplicated without duplicating financial state
(this is the tracker item 29 "duplicate events/retries" behaviour on the PayPal leg).

## Key invariants demonstrated

- `PAYMENT.CAPTURE.COMPLETED`-equivalent evidence (capture `5JU16726915493421`
  COMPLETED, $1.00 USD) was corroborated by a **direct provider read**
  (`GET /v2/payments/captures/{id}`, re-run 2026-11-28: status=captured) before the
  `PAID` promotion — a webhook can move `PROVIDER_AUTHORIZED→CAPTURED` but never
  mints `PAID` on its own.
- 2026-11-28 read-only re-verification of live state: order `status=completed`,
  capture `5JU16726915493421 status=captured`, Paari `provider_transactions.state=PAID`,
  `reconciled_at=2026-11-27T17:10:23Z`.
- Deterministic failure paths (invalid signature → reject, amount mismatch →
  quarantine, missing webhook headers → fail-closed) are covered by
  `tests/test_paypal_integration.py` + `tests/test_provider_contract.py`
  (re-run 2026-11-28: 22 passed, 0 failed — 35s, no live calls in tests).

## Sanitization

No client secrets, OAuth tokens, cert URLs, or transmission signatures are stored
here. Event/transmission IDs are provider-side identifiers, not credentials.
