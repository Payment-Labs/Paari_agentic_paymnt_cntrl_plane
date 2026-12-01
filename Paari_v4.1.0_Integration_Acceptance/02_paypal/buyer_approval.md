# 02_paypal / buyer_approval.md — PayPal Sandbox Buyer Approval

**Phase:** G1 PayPal live sandbox buyer approval (interactive, no real money).
**Date:** 2026-11-27 (approval executed); 2026-11-28 (independently re-verified read-only).
**Tenant:** `paypal-test` (`PAYPALTEST` org tag). **Seller:** US Business sandbox account
(`sb-ycw…@business.example.com`, payee override active on order; values never printed).
**Buyer:** US Personal sandbox account (`sb-ze3…@personal.example.com`), funded with Checking ••••1030.

## Sequence (interactive step — cannot be run headless)

1. Paari-governed flow on the live backend: parent → agent (`a2ad4f71-9581-4a9c-8c44-810d5aec30cd`)
   → signed mandate → intent decision **ALLOW** → single-use bounded authorization
   `6d2d298a-69e2-452f-b6ae-8539766b6fe7` ($1.00 USD, 1 use) → consume → `order_submitted`.
2. Paari adapter created PayPal sandbox order **`4WR69509D9686981Y`** with
   `application_context` = `shipping_preference: NO_SHIPPING`, `user_action: PAY_NOW`
   (`app/providers/paypal.py::create_payment`), routed to the US Business seller via the
   payee override (IN-seller + US-buyer + USD was blocked in sandbox; this is the fix
   from the earlier "Continue loops back" symptom).
3. Approval URL opened in Incognito (no pre-existing session); US Personal buyer logged in.
4. Buyer selected **Checking ••••1030**, Continue → Review Order → Pay Now.
   No Ship-To screen (NO_SHIPPING took effect — the earlier loop was caused by
   stale server code that did not yet carry the `application_context` fix).
5. Order status moved `CREATED → APPROVED`. PayPal delivered repeated
   `PAYMENT.ORDER.APPROVED` webhooks; Paari verified signatures and deduped
   (audit shows 4 `paypal_order_approved` events, two distinct transmission ids
   `WH-3DP7…0801333` ×3 + `WH-6P03…33615N` ×1 — idempotent handling, no duplicated state).

## 2026-11-28 independent re-verification (read-only, live sandbox GETs)

- `GET /v2/checkout/orders/4WR69509D9686981Y` → **status=completed**, receipt = Paari authorization
  `6d2d298a-…` (order→governance linkage intact), `purchase_units[0].amount = 1.00 USD`,
  embedded capture `5JU16726915493421` status **COMPLETED**, `payee` set (US seller).
- `GET /v2/payments/captures/5JU16726915493421` → **status=captured**, `100` minor units USD,
  order_id `4WR69509D9686981Y`.
- Paari internal DB (`paari.db`, read-only): `provider_transactions` row state **PAID**,
  `reconciled_at = 2026-11-27 17:10:23Z`, provenance `paypal / test / api-m.sandbox.paypal.com / Ad1NHoqymEvB…`.

Approval URL is gone post-approval (expected; no re-use possible — one-time bounded authorization
was already consumed, `remaining_uses=0`). Buyer credentials were used only inside the buyer's
own Incognito session on sandbox.paypal.com; no credentials, tokens, or secret values are stored
in this evidence.

## Claim boundary

Buyer approval is a **separate lifecycle stage** from capture: this document proves the
APPROVED stage. Payment completion (`PAID`) is proven in `capture_result.json` only after
authoritative capture + reconciliation. Neither stage was bypassed; SAFR/mandate/treasury
gates preceded order creation.
