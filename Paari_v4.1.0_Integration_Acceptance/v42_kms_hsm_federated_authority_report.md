# Paari v4.2 — Managed KMS/HSM + Federated Authority Exchange: Build & Acceptance Report

Date: 2026-11-30 · Working tree: `Paari_v4.1.0` (v4.1.0-commercial-foundation) · Environment: local sandbox only — no cloud KMS account, no physical HSM, no live money.
This report records the two v4.2 capabilities built and verified on top of the v4.1 acceptance baseline (Phases 0–6, 2026-11-30). Sanitized: no secrets, no key material, no private keys; only key handles, fingerprints and provider-side IDs.

## Strategic framing (from the v4.2 brief)

| Capability | Problem solved | Status |
|---|---|---|
| 1. Managed KMS/HSM | How Paari cryptographically proves an org/agent actually authorized a financial action without exposing private keys to app memory/admins | **BUILT + ACCEPTED (simulated boundary)** |
| 2. Federated authority exchange | How two independent orgs verify each other's financial authorization without sharing private keys or blindly trusting each other's systems | **BUILT + ACCEPTED (shared-instance two-org stage)** |

Architectural decision kept from the brief: **org signing key, Paari governance signing key, and agent signing key stay separate.** The managed boundary in this tree protects *organization/Paari* keys; agent keys remain with the agent (`sdk/paari_agent` unchanged).

---

## Capability 1 — Managed KMS/HSM

### 1.1 What was built

**`app/kms/__init__.py` + `app/kms/simulated_hsm.py`** (new, non-vendor):
- `SimulatedHsmVault` — in-process HSM: tenant-scoped Ed25519 key lifecycle (`create_signing_key`, `rotate_signing_key`, `retire_signing_key`, `revoke_signing_key`, `sign`, `public_key_pem`, `healthcheck`, `set_available`), with an operator audit trail (`vault.audit`).
- `SimulatedKmsHsmClient` — implements the **existing** `KmsHsmClient` protocol in `app/signing_backends.py` (the one `KmsHsmSigningBackend` wraps). Tenant-scoped workload identity: signing/fetching a key outside your tenant scope raises `KmsHsmError("…cross-tenant access denied")`.
- `build_simulated_backend()` — the `PAARI_SIGNING_ADAPTER=app.kms.simulated_hsm:build_simulated_backend` entry point; returns a `KmsHsmSigningBackend` (i.e. `managed=True`, exactly what `load_signing_backend` requires — the "arbitrary plugins cannot self-assert managed status" guard is respected).
- `KmsHsmClient`-level semantics:
  - **ACTIVE** keys sign; **RETIRED** (rotated) keys stop signing but their public key stays resolvable (historical verification during rotation grace); **REVOKED** keys are rejected for new signatures; unavailability (`set_available(False)`) fails every operation closed.
- Honest label: `provider_id = "simulated-hsm"`. This vault proves Paari's *managed-signing workflow*; it is **not** provider certification and **not** production key protection. A real AWS KMS/CloudHSM, Azure Managed HSM, or GCP KMS ships as another `KmsHsmClient` implementation — no protocol change needed.

No change to `app/security.py`, `app/signing_backends.py`, or the fail-closed startup guards: the managed path already existed (`PAARI_SIGNING_BACKEND=kms|kms_hsm` + adapter). Capability 1 plugs into it.

### 1.2 Acceptance — `tests/test_kms_hsm_production.py` (**11/11 PASS**, SQLite + Postgres)

Drives the **real `app.security` workflow** (`sign_agent_card`, `verify_agent_card`, `issue/decode_bounded_authorization_jwt`, `signing_backend_status`, `load_signing_backend`) through the managed backend.

| Acceptance row | Test | Raw result |
|---|---|---|
| Create organization signing key | `test_01_create_organization_signing_key_in_managed_service` | managed=True, key_id `org-abc-001-org-key-v1`, public PEM resolvable, private key not exposed |
| Sign an organization mandate | `test_02_sign_organization_mandate_via_real_security` | `sign_agent_card` 88-char b64 sig; bounded-auth JWS header `kid=org-abc-001-org-key-v1` |
| Verify mandate | `test_03_correct_public_key_verifies_mandate` | `verify_agent_card→True`; `decode_bounded_authorization_jwt` jti round-trips |
| Modify signed mandate | `test_04_modified_signed_mandate_fails_verification` | limit raised 5,000,000→50,000,000 minor units ⇒ `verify_agent_card→False` |
| Unauthorized application requests key | `test_05_unauthorized_tenant_cannot_use_the_key` | tenant `org-attacker` ⇒ sign **and** public-key read both `KmsHsmError "cross-tenant"` |
| Rotate signing key | `test_06_07_rotate_key_and_verify_historical_signature` (part 1) | v1→`RETIRED`, v2 `org-abc-001-org-key-v2` ACTIVE; new JWS header kid=v2 |
| Verify older mandate | same test (part 2) | pre-rotation v1 JWS **still decodes+verifies** against retained public key |
| Revoke compromised key | `test_08_revoke_compromised_key_rejects_new_signatures` | pre-revoke sig verifies; post-revoke `backend.sign()` raises; public key still resolvable |
| KMS unavailable | `test_09_kms_unavailable_fails_readiness_closed` | `signing_backend_status()` healthy True→**False**; signing raises; `app.main._signing_backend_health_metadata()["healthy"]=False` — the exact `/health/ready` input main.py maps to a launch blocker (503 endpoint behaviour itself covered by Phase-5 `test_health_ready_remains_503_without_managed_kms`) |
| Cross-tenant key access | `test_10_cross_tenant_key_access_denied` | org A signs own key OK; reaching org B's key ⇒ `KmsHsmError`; router mapping `_hsm_error` ⇒ **HTTP 403** |
| Restore after failure | `test_11_restore_after_failure_recovers` | `set_available(True)` ⇒ sign+verify works, healthy True again |
| Load path | `test_12_managed_load_path_reports_managed_and_healthy` | `PAARI_SIGNING_BACKEND=kms_hsm` + `PAARI_SIGNING_ADAPTER=app.kms.simulated_hsm:build_simulated_backend` ⇒ `load_signing_backend` returns `KmsHsmSigningBackend`, managed+healthy, per-tenant binding |

Supporting config values used: `PAARI_SIGNING_KEY_ID=org-abc-001-org-key-v1`, `PAARI_SIGNING_TENANT=org-abc-001`.

---

## Capability 2 — Federated authority exchange (two organizations)

### 2.1 What was built

**Models (`app/models.py`)** — 4 new tables, all following the confirmed-0-drift `tenant_usage_events` convention (model `unique=True, index=True` + migration creates a standalone unique index, no inline UNIQUE constraint):

| Table | Purpose | Unique ids |
|---|---|---|
| `federation_org_keys` | org's managed signing key (DB stores handle + fingerprint + version only; private material lives in the KMS boundary) | `key_id` |
| `federation_trust_anchors` | receiver's out-of-band pinned public-key snapshot of the issuer (public bytes only — no private key ever crosses the boundary) | `anchor_id` |
| `federation_authority_tokens` | issuer-org-signed transaction-specific authority: one agent + one receiver + one beneficiary + one amount/currency + one expiry + jti | `token_id`, `jti` |
| `federation_acknowledgements` | receiver-org's own signed ACCEPT/REJECT, pinned to token jti + digest + result | `acknowledgement_id` |

**Migration `alembic/versions/f9a0b1c2d3e4_v42_federated_authority_exchange.py`** (child of head `f7a8b9c0d1e2`, down_revision `f7a8b9c0d1e2`).

**Engine `app/federation/authority.py`**:
- `register_org_key` / `rotate_org_key` — versioned key lifecycle inside the managed boundary (v1 → v2 RETIRED-not-deleted).
- `pin_trust_anchor` / `revoke_trust_anchor` — receiver pins issuer public key (Ed25519 PEM validated early); **dual-org audit** (`federation_trust_pinned` on receiver + `federation_trust_pinned_by_receiver` on issuer).
- `issue_authority` — issuer org signs `AuthorityTokenClaims` (canonical JSON) with its active managed key: `iss`, `aud`, `sub` (agent), `beneficiary_id`, `transaction_reference`, `amount_minor_units` ≤ `max_authority_minor_units`, `currency`, `iat`/`exp` (≤30-day TTL, `TOKEN_TTL_MAX_DAYS=30`), `jti`, `kid`, `key_fingerprint`, `policy_digest`. Fails closed when the key is missing, the agent is not ACTIVE in the issuer org, or the signing boundary healthcheck fails.
- `verify_authority` — receiver-side independent checks, each with a specific reason code:
  `AUTHORITY_REVOKED`, `AUTHORITY_REPLAYED`, `WRONG_RECEIVER_ORG` (audience), `AUTHORITY_EXPIRED` / `AUTHORITY_ISSUED_IN_FUTURE`, `UNREGISTERED_ISSUER_OR_REVOKED_KEY` (no ACTIVE pin for that key fingerprint — covers unregistered issuer AND rotated/revoked keys), `SIGNATURE_MISMATCH`, `PAYLOAD_TAMPERED` (recomputed canonical digest ≠ stored digest), `AMOUNT_EXCEEDS_MAXIMUM_AUTHORITY`, `UNAUTHORIZED_BENEFICIARY` (receiver must own an ACTIVE `ReceiverBeneficiary`).
- `acknowledge` — receiver signs the acknowledgement with **its own** org key (distinct from issuer's); writes audit on **both** tenants (`federation_authority_acknowledged` + `federation_authority_ack_by_receiver`), token status → `ACKNOWLEDGED` (single-use; replays 409).
- `revoke_authority` — issuer revokes before acknowledgement; verify/acknowledge then fail closed.

**Router `app/federation/authority_router.py`** (mounted at `/control/v1/federation/authority` in `app/main.py`, same tenant control-key auth as the rest of the control plane):
`POST /org-keys` · `POST /org-keys/rotate` · `GET /org-keys` · `POST /trust/pin` · `GET /trust` · `POST /trust/{anchor_id}/revoke` · `POST /issue` · `GET /list` · `POST /verify` · `POST /acknowledge` · `POST /revoke/{token_id}`.
Error mapping: cross-tenant key refusal → **403**; no-active-key / unavailable-boundary → **409**; bad input → **422**; foreign-org token access → **403**; replay → **409**.

### 2.2 Acceptance — `tests/test_federation_authority.py` (**9/9 PASS**, SQLite + Postgres)

Shared-instance two-org world (the recommended first stage): issuer `org-abc-001` (ABC Manufacturing), receiver `org-glb-002` (Global Supplier), unregistered third `org-xtr-003`; ACTIVE agent `agent-proc-001` (org A); receiver `rec-glb-002` + beneficiary `ben-glb-002` (org B); org B pins org A's key via `/trust/pin`.

| Scenario | Test | Raw result |
|---|---|---|
| 1. Valid A→B authorization | `test_01_02_10_11_valid_authority_accept_and_dual_org_audit` | `/issue` 201 → `/verify` 200 `verified=true, reason=AUTHORITY_VERIFIED` |
| 2. Organization A signature verification | same | verify re-checks canonical-JSON sig under the pinned PEM; ack row has `token_signature_verified=true` |
| 10. Org B's signed acknowledgement | same | `POST /acknowledge` 201; ack signed with B's key `org-glb-002-org-key-v1` (receiver_key_id matches B's active handle); replay 409 |
| 11. Independent audit at both orgs | same | audit chain `federation:<token_id>` contains org-A `federation_authority_issued` + org-B `federation_authority_acknowledged` + org-A mirror `federation_authority_ack_by_receiver`; `verify_chain()` hash-linked = True |
| 3. Unregistered organization issuer | `test_03_unregistered_issuer_is_rejected` | token with `iss=org-xtr-003` (never pinned) ⇒ `UNREGISTERED_ISSUER_OR_REVOKED_KEY` |
| 4. Tampered payment amount | `test_04_tampered_amount_is_rejected` | DB-row amount 185,000→1,850,000 minor units ⇒ `SIGNATURE_MISMATCH`/`PAYLOAD_TAMPERED` |
| 5. Wrong receiving organization | `test_05_wrong_receiver_org_is_rejected` | non-addressed org gets **403** at the route; aud-mismatch verify ⇒ `WRONG_RECEIVER_ORG` |
| 6. Expired mandate/authority | `test_06_expired_authority_is_rejected` | backdated `exp` (re-signed consistently so only expiry fails) ⇒ `AUTHORITY_EXPIRED` |
| 7. Revoked organization signing key | `test_07_revoked_issuer_key_rejected` | rotate A to v2, then B revokes its anchor ⇒ new token's v2 fingerprint has no pin ⇒ `UNREGISTERED_ISSUER_OR_REVOKED_KEY` |
| 8. Replayed authorization token | `test_08_replayed_token_is_rejected` | 2nd `/acknowledge` ⇒ **HTTP 409** ("already acknowledged; replay refused"); duplicate `jti` re-issue raises unique-index `IntegrityError` |
| 9. Unauthorized beneficiary | `test_09_unauthorized_beneficiary_is_rejected` | `beneficiary_id=ben-unknown` ⇒ `UNAUTHORIZED_BENEFICIARY` |
| (extra) Receiver signed REJECT | `test_12_receiver_signed_rejection` | `REJECT` ack 201, `token_signature_verified=false`, reason "supplier not on current approved list" |

Key rotation row (acceptance #7) exercised live: `POST /org-keys/rotate` → v1 RETIRED / v2 ACTIVE, `historical_keys_retained=true`.

### 2.3 Postgres-only bug found by dual-dialect verification (the value of running on both)

`audit_events.kind` is `VARCHAR(40)` on Postgres (SQLite is unbounded). The first draft's audit kind `federation_authority_acknowledged_by_receiver` (44 chars) **passed on SQLite and failed on Postgres** with `psycopg.errors.StringDataRightTruncation: value too long for type character varying(40)`. Fixed by shortening to `federation_authority_ack_by_receiver` (36 chars); all other new kinds are ≤40. This is exactly the class of latent divergence the AGENTS.md "run on both dialects" rule targets.

---

## Verification record (raw)

| Check | Command / target | Result |
|---|---|---|
| Syntax | `python -m compileall -q app sdk scripts tests alembic` | exit 0 |
| New tests, SQLite | `pytest tests/test_kms_hsm_production.py tests/test_federation_authority.py` | **20 passed, 0 failed** (11 KMS + 9 federation), ~19s |
| New tests, Postgres | same, `TEST_DATABASE_URL=postgresql+psycopg://…@127.0.0.1:5439/paari_v42_fed_test` | **20 passed, 0 failed**, ~31s |
| `alembic check` SQLite | fresh `.phase5_test.db` up to head `f9a0b1c2d3e4` | **0 drift** ("No new upgrade operations detected") |
| `alembic check` Postgres | disposable `paari_v42_fed_test` (Postgres 16, `paari-v41-pg`), up to head `f9a0b1c2d3e4` | **0 drift** (incl. the 4 new tables; sequence notes only) |
| Regression sweep (SQLite) | 16 modules: control-plane api/engine, mandate hardening, phase8 security, phase9 state machine, PQC federation, reconcile (+worker), SAFR portability, security headers, strict phase5, user mandates, v40 treasury, webhook (3 modules) | **114 passed, 1 skipped, 0 failed** (3:21) |

Claim boundaries (kept honest, per release-note discipline):
- **KMS:** workflow-proven against a simulated HSM boundary; no cloud KMS/HSM is deployed, and `/health/ready` in a real prod still requires an actual managed adapter + the other launch blockers (KYC/KYB, mTLS, PostgreSQL certification).
- **Federation:** shared-instance two-organization demonstration (recommended stage 1). Two separately deployed Paari instances + two independently controlled keys + separate DBs is the stronger end-stage proof and remains future work.
- A verified authority token / signed acknowledgement is **governance evidence, not settlement**: it never replaces the bounded-authorization → provider → webhook → reconcile → PAID chain.

## File index

| File | Kind |
|---|---|
| `app/kms/__init__.py`, `app/kms/simulated_hsm.py` | new — managed HSM boundary (simulated) |
| `app/models.py` | 4 new model classes (federation v4.2 block) |
| `alembic/versions/f9a0b1c2d3e4_v42_federated_authority_exchange.py` | new migration (head) |
| `app/federation/authority.py` | new — exchange engine (issue/verify/acknowledge/revoke/trust/keys) |
| `app/federation/authority_router.py` | new — control-plane API |
| `app/main.py` | router inclusion only |
| `tests/test_kms_hsm_production.py` | new — 11-test KMS acceptance |
| `tests/test_federation_authority.py` | new — 9-test two-org acceptance |
