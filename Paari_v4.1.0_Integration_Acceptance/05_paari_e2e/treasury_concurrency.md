# Postgres Acceptance — Real Postgres 16 (disposable DB)

Date: 2026-11-27. Container: `paari-v41-pg` (postgres:16, healthy). DB: `paari_v41_test` (disposable, name ends `_test`). Driver: `postgresql+psycopg://` (psycopg3; psycopg2 not installed).

## Concurrency / integrity (the G5 upgrade) — ALL PASSED
- test_postgres_atomic_shared_budget_conditional_update — PASSED
- test_single_use_reservation_admits_exactly_one_under_postgres — PASSED
- test_concurrent_reservations_capped_under_postgres — PASSED
- test_overlapping_mandate_budgets_are_serialized_under_postgres — PASSED
- test_duplicate_webhook_idempotent_under_postgres — PASSED
- test_state_and_audit_persist_across_engine_recreation — PASSED

## Full Postgres run (migration + hardening + resilience)
- Result: **13 passed, 2 failed** (70s).
- The only 2 failures are `alembic check` drift:
  - test_alembic_migrates_postgres_and_reports_no_drift
  - test_postgres_migrate_is_repeatable_with_no_drift
- Cause: unique-constraint normalization drift from migration `e8f901234567` — the exact item AGENTS.md flags as "not exercised against real Postgres in every environment — run alembic check + Postgres tests." This is a schema-parity finding, NOT a concurrency/behavior defect.

## Verdict
G5 financial-integrity concurrency is now proven on **real Postgres**, not just SQLite. The 2 drift failures are a real, narrow, pre-flagged migration-parity item to resolve before release; they do not affect reservation/settlement correctness (all behavior tests green).