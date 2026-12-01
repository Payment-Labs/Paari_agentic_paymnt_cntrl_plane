# Phase 5 — Unified Governance E2E (Authorized / ALLOW)

Source: `scripts/autonomous_payment_e2e.py --provider reference` (self-contained stack, own DB + port, no collision with live server). Run 2026-11-27.
Verdict: **AUTONOMOUS PAYMENT PROTOCOL E2E GREEN** (11/11 checks PASS).

## Chain proven (Scenario 1 — Authorized)
1. Agent delegated + authenticated over /v1 — PASS (agent_id 46a02957…)
2. Ed25519 signed user mandate accepted — PASS (mandate UM-E2E-69cfc8, active)
3. Forged mandate signature rejected (HTTP 400) — PASS
4. Agent reads user payment authority (signature_valid=true) — PASS
5. Expired mandate cannot take a provider binding (409) — PASS
5b. Active provider mandate/instrument reference bound — PASS
6. Governance ALLOW under signed mandate + causal ids — PASS (decision=allow)
7. Provider-native settlement → PAID — PASS (state=PAID, provider_payment_id pay_ref_…)
8. Authorization replay refused (409) — PASS (single-use enforced)
9. Audit chain verified through PAID — PASS (chain_verified=true; kinds: llm_tool_call, intent_decided, authorization_minted, authorization_consumed, provider_submitted, agentic_settlement)
10. Payment-result evidence self-describing — PASS (settlement_source=simulator, honestly labeled)
11. SDK exposes no raw capture/instrument path — PASS

## Honest scoping
- Provider mode: **reference-autonomous** (in-memory). `settlement_source=simulator`. NO REAL MONEY MOVED. This proves the *governance + protocol* chain end-to-end, not a live provider capture.
- Live Razorpay order creation is proven separately (01_razorpay). A live provider-native capture requires the Razorpay agentic mandate contract, which is not configured (by design, fail-closed).

## What this does NOT claim
- Does not claim a live real-money autonomous settlement.
- Deny + Escalate scenarios are covered by the test suite (governance/control-plane tests) and summarized in the final report.