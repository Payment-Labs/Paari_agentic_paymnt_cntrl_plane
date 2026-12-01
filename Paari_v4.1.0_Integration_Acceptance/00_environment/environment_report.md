# Paari v4.1.0 — Environment Baseline Report

Generated: 2026-11-27 (sandbox acceptance run). All values sanitized; no secrets included.

## Code & build
- VERSION file: `4.1.0-commercial-foundation`
- FastAPI app version: `4.1.0` (`app/main.py`)
- Python (venv): 3.11.8
- Git: **not a git repository** in this folder — no commit SHA available. Baseline frozen by DB backup instead.
- DB backup taken: `paari.db.baseline_backup_20261127_1255` (1,101,824 bytes)

## Backend health (verified live)
- Server listening on 127.0.0.1:8130 (PID observed at run time).
- `GET /health` → 200 `status=ok`, `env=sandbox`, `database=up`.
- `mandate_mode=standard`, `require_signed_mandate=true`.
- `signing_backend=local_pem` (managed=false, healthy=true), key_id `paari-sandbox-1`.
- `provider=real-razorpay(test-mode)`, `provider_environment=test`, api_base `https://api.razorpay.com/v1`, key prefix `rzp_test_TpN…`.
- `agentic_adapter_configured=false` → `NotConfiguredAgenticProvider` (autonomous settlement intentionally fail-closed).
- `GET /health/ready` → **503** (expected in sandbox: prod strict gates — mTLS, managed KMS/HSM, trusted KYC/KYB, control-plane enforcement — are not met). This is a documented launch blocker, not a defect.

## Public webhook reachability
- Cloudflare tunnel active: `https://fridge-mechanism-mardi-utilities.trycloudflare.com`
- `GET <tunnel>/health` → 200 (tunnel reaches backend). Tunnel URL is ephemeral and must be re-verified each session.

## Provider configuration (presence only — values never printed)
| Provider | Env keys present | Status |
|---|---|---|
| Razorpay | KEY_ID, KEY_SECRET, WEBHOOK_SECRET, API_BASE | Configured (test mode) |
| PayPal | CLIENT_ID/SECRET/WEBHOOK_ID/ENV under `__PAYPALTEST` suffix | Configured (sandbox) |
| Yapily | APPLICATION_ID, APPLICATION_SECRET, API_BASE_URL, ENABLED=true | Configured (sandbox) |
| Salt Edge | APP_ID, SECRET, API_BASE_URL, ENABLED=true | Configured (sandbox, v6) |

## Governance posture (sandbox)
- PAARI_ENV=sandbox, PAARI_MODE=standard
- PAARI_REQUIRE_REQUEST_PROOF=0, PAARI_REQUIRE_SAFR_ENVELOPE=0, PAARI_CONTROL_PLANE_ENFORCEMENT=0, PAARI_REQUIRE_TREASURY_BUDGET=0
- These are the legacy sandbox defaults; strict production enforcement is intentionally off.

## Known blockers identified during baseline
- Yapily `account-auth-requests` returns upstream **403 "You don't have the right scope"** — app credentials valid (institutions list works, `modelo-sandbox` visible) but the Yapily Console application lacks the consent/payment scope. Provider-side config, not a code defect.
- Salt Edge `POST /consents` returns upstream **404** while `fakebank_simple_xf` is `active` and discovery works — the enabled Salt Edge product/endpoint shape does not match the connector's v6 consent path. Provider-side config.
- Autonomous/agentic settlement not configured (by design, fail-closed).