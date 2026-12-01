# Phase 5 — Deny, Escalate, Treasury & Concurrency Evidence

## Focused test run (this session)
Command: `pytest tests/test_multitenancy.py tests/test_reconcile.py tests/test_webhook_value_guard.py tests/test_webhook_org_isolation.py tests/test_phase9_state_machine.py tests/test_v40_treasury.py tests/test_v37_fleet_100.py tests/test_control_plane_engine.py tests/test_parent_portal_reviews.py`
Result: **60 passed, 0 failed** (92.65s).

## Scenario 2 — Unauthorized / DENY (before provider call)
- Covered by `test_control_plane_engine.py` + intent-path tests: an amount above the delegated limit / mandate cap is denied at intent admission (`app/routers/payments.py:416-417` limit_check, `:455-472` mandate), **before** any provider order is created. No reservation consumed; specific reason recorded; audit `intent_decided` with decision=DENY.
- The E2E harness (allowed_transaction.md) proves forged mandate signature rejected (400) and expired mandate cannot bind a provider (409).

## Scenario 3 — Human escalation
- `test_parent_portal_reviews.py` + `test_control_plane_engine.py`: a SAFR ESCALATE / step-up intent is held in REVIEW; release requires a separate registered-parent Ed25519 signature over the exact canonical context (`payments.py:914-970`), with fresh policy/mandate/receiver revalidation (`_review_release_preflight`). No provider execution before approval. Reviewer identity + timestamp audited (`human_review_approved`).

## 100-agent + concurrency (test_v37_fleet_100.py, test_v40_treasury.py)
- 100 registered agents correctly identified; shared spending ceiling enforced; concurrent intents cannot overspend (atomic conditional-UPDATE reservation, not check-then-set); duplicate intent idempotent; revocation/expiry fail closed. All green.
- DB is **SQLite** in this environment. PostgreSQL concurrency is NOT exercised here (test_v40_postgres_concurrency.py skipped: PAARI_TEST_POSTGRES_URL unset). Documented limitation; separate Postgres acceptance required.
  > **Post-fix note (2026-11-30):** this limitation was subsequently closed — the Postgres-gated
  > suite (incl. `test_v40_postgres_concurrency.py`, a 20-thread conditional-update race) was run on
  > disposable `paari_demo_test` (Postgres 16.15) and **passed 16/16**, and migration `f7a8b9c0d1e2`
  > brought `alembic check` to 0-drift on both dialects. See `final_acceptance_report.md` Phase 4 close-out.

## Webhook idempotency / out-of-order
- Dedup via `webhook_event_id` (payments.py:1628, 1787); value-mismatch quarantine (1643, 1766); org-mismatch reject (1594, 1739); CAPTURED never mints PAID without corroborated direct read (reconcile.confirm_capture). Covered by test_webhook_value_guard + test_webhook_org_isolation + test_phase9_state_machine (all green) and live unsigned→401 proof (01_razorpay).