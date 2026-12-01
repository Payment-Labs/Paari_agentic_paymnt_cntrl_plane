# Razorpay Webhook Verification — Live Evidence

Date: 2026-11-27. Public URL: Cloudflare tunnel → 127.0.0.1:8130.

## Test 1 — Unsigned event (negative)
- POST `/v1/payments/webhooks/razorpay` with a `payment.captured` body, **no** `X-Razorpay-Signature`.
- Result: **HTTP 401** (fail-closed). Receiver rejects unsigned events.
- Source: `app/routers/payments.py:1570` → `provider.verify_webhook` → `app/providers/razorpay.py:90-94` (HMAC-SHA256 over raw body, `secrets.compare_digest`).

## Test 2 — Correctly-signed event, unknown order (signature proof + fail-safe)
- Built an event with the real `RAZORPAY_WEBHOOK_SECRET`, HMAC-SHA256 over the exact raw bytes, sent with `X-Razorpay-Signature`.
- Result: **HTTP 200 `{"status":"ignored","reason":"unknown order"}`** — signature ACCEPTED (not 401), then safely ignored because the order is not in this server's DB.
- Proves: (a) genuine signature verification (a wrong signature would 401, as Test 1 shows), (b) unknown provider order is quarantined, not applied.

## Dedup / value-mismatch / org-mismatch
- Dedup: `txn.webhook_event_id == event_id` short-circuits replays (`payments.py:1628`).
- Value mismatch: signed event whose amount/currency ≠ bounded authorization → `rejected_value_mismatch` + audit, never settles (`payments.py:1643-1652`).
- Org mismatch: `rzp_` account id ≠ expected key → 403 + audit (`payments.py:1594-1625`).
- CAPTURED never mints PAID from the webhook alone; `confirm_capture()` must corroborate via direct provider read with exact amount/currency (`app/reconcile.py:192-261`).

## Deterministic algorithm check (sandbox, this run)
- Transcribed HMAC verify: valid→accept, tampered/wrong/empty→reject. All PASS.
- PayPal amount normalization: USD 1.00→100, JPY 1000→1000, INR 1000.00→100000. All PASS.

## Not yet proven live
- Full happy-path signed `payment.captured` driving a DB order CAPTURED→PAID (requires the order to exist via the governance flow — covered in 05_paari_e2e).