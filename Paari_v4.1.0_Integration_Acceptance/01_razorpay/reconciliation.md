# Razorpay Reconciliation — Dead-Letter + Duplicate-Webhook Behavior

Date: 2026-11-27 (reconcile evidence) / 2026-11-30 (dead-letter + duplicate-webhook
explanation added in the Phase 6 consolidation). Live test mode, no real money.

## Reconciliation model (`app/reconcile.py`)

- Settlement is **corroborating only**. `confirm_capture` promotes `CAPTURED -> PAID`
  only when a direct provider read returns `captured` with an amount + currency that
  **exactly** match the bounded authorization. A provider status of anything else, or a
  value mismatch, is left in `CAPTURED` (non-terminal) — it never self-mints `PAID`.
- `CAPTURED -> PAID` therefore requires the reconciler (or a corroborating read after a
  signed `payment.captured` webhook lands it in `CAPTURED`). Webhook alone is not settlement.
- Mismatches (amount/currency) are recorded as `reconcile_value_mismatch` and the row is
  left unreconciled — never silently promoted.

## Live evidence (`capture_result.json`)

- Payment `pay_U5GAfJyDIveEyk` (order `order_U5G1WxM8OqegC0`), ₹1.00 INR, `captured=true`.
- `paari_state: PAID`, `webhook_event_id` recorded, `reconciled_at` 2026-11-27T16:07:34Z.
- The authoritative settlement event is `payment.captured` from a **signature-verified**
  webhook; the reconciler corroborates it with a direct provider read before `PAID`.

## Dead-letter — "pending buyer must not die, real failure must die" (Phase 3 fix)

Symptom this fixed: the reconciliation worker dead-letters on a **fixed attempt count**.
For a payment that is still **awaiting the buyer** (`PROVIDER_SUBMITTED` /
`PROVIDER_AUTHORIZED`), that is wrong — the checkout may complete minutes later; the row
must keep being retried, not parked.

Fix (`app/reconcile_worker.py`, 2026-11-30):
- **Pending states never die on attempt count.** `PROVIDER_SUBMITTED` /
  `PROVIDER_AUTHORIZED` retry on an escalating **30s → 2min → 10min** backoff ladder and
  are parked for manual review only after a long wall-clock timeout
  (`PAARI_RECONCILE_PENDING_TIMEOUT_MINUTES`, default 30 min). Audit `reconcile_dead_letter`
  carries `reason: "pending timeout …"` and `manual_review_required: true`.
- **Real failures still die on attempt cap.** `FAILED` / `PROVIDER_UNKNOWN` / `CAPTURED`
  (stuck) keep the original `dead_letter_after` attempt-cap behavior.
- **Webhook re-arms a dead-lettered row.** A signature-verified webhook landing on a
  dead-lettered order records a `recovered_by_webhook` audit event, clears the
  dead-letter flag, and re-arms the worker (`_note_webhook_recovery`, wired into both the
  Razorpay and PayPal webhook handlers) — so recovery is **by design, not by luck**.

Live proof (PayPal, same worker logic): order `8XG71283EW3253305` was parked
dead-lettered while pending, then the genuine `CHECKOUT.ORDER.APPROVED` webhook fired the
recovery path → capture `868149997X086844N` → `PAID`. See `02_paypal/capture_result_orderD.json`.

## Duplicate webhook — "no duplicate financial state change"

- Dedup is by `webhook_event_id`: the handler checks both the row's stored
  `webhook_event_id` and a cross-row `filter_by(webhook_event_id=...)` before acting.
  A repeat event returns `duplicate_ignored` and mutates nothing.
- Out-of-order is safe: `CAPTURED` is the only state a webhook can promote to
  (via `payment.captured`); the terminal `PAID` is reached only through the corroborating
  reconciler read, so an older event cannot overwrite a newer authoritative state.
- Live proof (PayPal): order B's approval event was delivered 4 times; each repeat was
  deduped (`duplicate_ignored`) and capture ran exactly once. See
  `02_paypal/webhook_verification.md` and `02_paypal/buyer_approval_fresh.md`.

## Claim boundary

- This is a **sandbox** reconcile/dead-letter/dedup demonstration. No production
  certification. A provider response never overrides the governance decision: settlement
  still requires the verified-webhook + corroborating-read + exact-value checks above.
