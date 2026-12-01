# PayPal Buyer Approval — FRESH Order B (2026-11-30)

**Order:** `4U844877C3048445G` · **TXN:** `TXN-PP-3bfc47` · **Org:** `paypal-test`

## Governance (before any provider call)
- Agent intent → **decision `allow`** (`all checks passed`), mandate + SAFR + treasury enforced.
- Authorization minted → **consumed** `AUTHORIZED → PROVIDER_SUBMITTED`, provider = `paypal`.
- Order created with `application_context` = `NO_SHIPPING` + `PAY_NOW`, payee = US Business seller
  (`PAYPAL_PAYEE_EMAIL` override) — so **no Ship-To loop** (unlike the earlier `39652240R0160484V` attempt
  that had no buyer approval because its webhook had 0 subscribed events).

## Buyer approval (manual, sandbox)
- Buyer opened `https://www.sandbox.paypal.com/checkoutnow?token=4U844877C3048445G` in Incognito,
  logged in as the US Personal buyer, selected a funding instrument, and completed the order.
- **Funding instrument (evidence-based):** `Checking ••••1030` (per the approval flow) — exact
  instrument id captured in `capture_result_fresh.json` once read back from the capture source.
- A transient PayPal buyer-page message (“Things don't appear to be working”) showed on the final
  step; this is a **sandbox buyer-side UI glitch**, NOT a Paari or capture failure — the order
  reached `COMPLETED` server-side and the capture is authoritative.

## Approval ≠ capture (claim boundary)
- Buyer approval alone is **not** settlement. Paari only recorded PAID after the genuine
  `CHECKOUT.ORDER.APPROVED` webhook (verified via PayPal `/v1/notifications/verify-webhook-signature`
  with the real webhook id) triggered the **server-side capture** and `PAYMENT.CAPTURE.COMPLETED`
  corroborated it. No fabricated or dashboard-forced event was used.

## Result
- Capture `0R782703MA4058747` = `COMPLETED` (see `capture_result_fresh.json`).
- Paari state `PAID`, webhook event `WH-0BJ40058YG312415C-9EB69478LR6398839`.

## Before/after only (NOT Phase-1 evidence)
- `39652240R0160484V` (order A): APPROVED in PayPal but its approval event was lost (webhook events
  were `[]` at that time) → dead-lettered. Kept as before/after + Phase 3 A1 data.
- `4WR69509D9686981Y`: prior day's PAID capture (`5JU16726915493421`).
