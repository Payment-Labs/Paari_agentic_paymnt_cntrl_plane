# Paari v4.3 - Independent Institutional Federation: Build & Acceptance Report

**Date:** 2026-11-30
**Scope:** Prove that two independently deployed Paari control planes, operated by two
different organizations, establish cryptographic trust, exchange financial authority,
independently verify, and complete one governed payment with independently verifiable
evidence at both ends - without sharing databases or private keys.

This is the next milestone beyond the v4.2 shared-instance demonstration
(`v42_kms_hsm_federated_authority_report.md`). Where v4.2 exchanged authority between two
orgs *inside one deployment* (dual-org audit rows in one database), v4.3 moves the whole
exchange across the boundary between two separately administered Paari instances.

---

## 1. What was built

### 1.1 P0 - Versioned federation contract
- `AuthorityTokenClaims` carries `contract_version` (default `v1`, back-compatible with v4.2
  tokens) and the full v4.3 field set: `iss / aud / sub / beneficiary_id / transaction_reference
  / amount_minor_units / currency / mandate_id / policy_digest / iat / exp / jti / kid /
  key_fingerprint`.
- New operator knob `PAARI_FEDERATION_TTL_MAX_MINUTES` tightens routinely-issued authority
  expiry to a minutes scale; the 30-day hard ceiling only ever tightens, never widens.
  `issue` request accepts `ttl_minutes` (clamped to the cap); over-cap lifetimes are refused.

### 1.2 P3 - Cross-deployment models + migration
- 5 new models: `FederationRegistration`, `FederationReceivedAuthority`,
  `FederationReceivedAcknowledgement`, `FederationOutcomeNotification`,
  `FederationServiceCredential`. All follow the confirmed 0-drift convention
  (plain `unique=True, index=True` columns; standalone unique indexes, names
  matching SQLAlchemy auto-generation `ix_<table>_<col>`).
- Migration `a0b1c2d3e4f5` (child of v4.2's `f9a0b1c2d3e4`).
- **0-drift verified on SQLite** (fresh `alembic upgrade head` + `alembic check` →
  "No new upgrade operations detected"). **Postgres drift check blocked** - no
  PostgreSQL server on this host (connection to 127.0.0.1:5432 times out); the
  migration must be re-verified against a real Postgres before live launch,
  consistent with the standing v4.1/v4.2 caveat.

### 1.3 P3/P4/P5 - Cross-deployment engine (`app/federation/remote.py`)
Signed, canonical-JSON wire packages signed by each org's **managed organization key**;
the counterparty verifies with its **pinned public-key snapshot** - no issuer-database
access, no private material ever crosses the boundary:

| Package | Direction | Verification |
|---|---|---|
| registration (public key + fingerprint, self-signed, out-of-band attested fingerprint) | A→B, B→A | embedded-key signature + target's own offline attestation + jti single-use + expiry |
| authority (transaction-specific `AuthorityTokenClaims`) | A→B | pinned-key signature + canonical digest + policy boundaries (contract version, aud, expiry, amount cap, beneficiary ownership) |
| acknowledgement (signed ACCEPT/REJECT) | B→A | pinned counterparty key |
| outcome (signed final provider state) | A→B | pinned issuer key; correlation evidence only |

Replay guards on every jti: a re-sent package is marked `REPLAYED` (status +
`verify_ok=False` + reason `*_REPLAYED`), never re-pinned or re-settled.

### 1.4 P4/P5 - Dedicated service-credential surface (`app/federation/remote_router.py`)
- `/control/v1/federation/remote/*` authenticated by a **dedicated federation service
  credential** (`PAARI_FEDERATION_SERVICE_CREDENTIAL`, compared via
  `secrets.compare_digest`, unprovisioned → 503 fail-closed), explicitly NOT the tenant
  control-plane keys - per the plan, tenant keys must not be exposed as shared
  cross-company credentials.
- **P5 execution gate** `POST /authority/{jti}/execute-payment`: runs only on the issuer's
  deployment, only after an ingested signature-verified ACCEPT (`accepted_acknowledgement`),
  re-mints the session from DB rows, then drives the *existing* governed
  `submit_payment_intent` → bounded authorization → `consume_authorization` chain in-process
  (so parent, mandate, treasury, SAFR, provider execution and reconciliation all still apply),
  and signs the outcome for the receiver. Single-use idempotency: a re-execution surfaces the
  already-PAID outcome, never a second payment.

### 1.5 P1/P2 - Two independent deployments (harness `tests/federation_independent/_stack.py`)
Each deployment is a real, separately-configured uvicorn subprocess with its own SQLite file
(`PAARI_DATABASE_URL` pinned per deployment so an ambient test DB can never be inherited),
own admin key, own simulated managed-HSM vault (per-tenant `PAARI_SIGNING_TENANT`), own
federation credential, own beneficiary hash salt, and its own per-org
`reference-autonomous` provider. The KMS outage seam: while `PAARI_KMS_HSM_DOWN_FILE`
points at an existing file, every managed signing operation on that deployment fails
closed - no restart required.

### 1.6 P6 - 10 acceptance test files, 53 tests
`test_deployment_isolation`, `test_cross_deployment_trust`, `test_remote_authority_issue`,
`test_remote_authority_verify`, `test_signed_acknowledgement`,
`test_cross_deployment_replay`, `test_key_rotation`, `test_kms_failure`,
`test_federated_payment_e2e`, `test_dual_organization_audit`.

---

## 2. Verification results (recorded on this tree)

| Check | Result |
|---|---|
| Independent suite `tests/federation_independent` (SQLite) | **53/53 passed**, 239.83s |
| One-command demo `scripts/federated_payment_demo.py` | **GREEN** in 11.8s, receipt sequence exact |
| Regression sweep (v4.2 + control-plane): `test_federation_authority`, `test_kms_hsm_production`, `test_control_plane_api`, `test_health`, `test_deployment_guards`, `test_transitions` | **42/42 passed**, 34.62s |
| `python -m compileall -q app sdk scripts tests alembic local_demo llm_agent` | clean (exit 0) |
| `alembic check` on fresh SQLite after `upgrade head` | "No new upgrade operations detected" |
| `alembic check` on PostgreSQL | **blocked - no PostgreSQL on this host** (must re-run in CI/Postgres env) |
| Orphan-process check after demo | 0 stray `uvicorn app.main:app` processes (tree-kill teardown verified) |

### Demo raw values (from `federated_payment_demo_evidence.json`, run `09872092`)
- Deployments: A `org-abc-001` @ `http://127.0.0.1:55449` (`paari_a.db`), B `org-glb-002` @
  `http://127.0.0.1:55450` (`paari_b.db`).
- Pinned trust: A's key fingerprint on B =
  `66d3b77942aef4d642113aae8447fe9432f5049ae41dfa7cda2dd25faa2df3a3`; B's on A =
  `4df88dcf2a9c4f613ea0da7c60f9cfa30281d57c62ff3890b75a3cf6133debaf`.
- Authority: jti `7640bcf6807f4804a0750b4d75c3776d`, token `0e6a39a2-f32d-42b3-bd0b-5b9c602740e3`,
  ₹1,850 (185,000 INR minor units; `amount_minor_units=185000`, settled at that exact amount by the
  `reference-autonomous` provider), B verdict `AUTHORITY_VERIFIED`.
- **Agent identity (the two IDs are intentional, not a mismatch):** Deployment A's onboarding
  **primary** agent is `73b6f23a-8ec0-4bf7-8f65-e9b69dfc2735` (recorded under
  `deployments.A.primary_agent_id`). The demo deliberately issued the authority under a separately
  **spawned, velocity-isolated** agent `a8366950-4796-4d7c-9e50-cd6ade602fb0` (recorded under
  `authority.agent_id` and `agents.issued_and_executed`), because the governed path caps an agent at
  5 intents/minute and a fresh agent keeps the decision a clean ALLOW instead of a velocity-REVIEW.
  The signed token's `sub` claim and the in-process execution both resolve to
  `a8366950…` — **that agent is the one that initiated and executed the transaction**;
  `73b6f23a…` is a distinct onboarding record that did not issue this authority. Both rows live in
  A's own database (`federation_authority_tokens.sub` and the `agents`/`user_payment_mandates`
  tables).
- Acknowledgement: B signed ACCEPT under its own managed key, A verdict
  `ACKNOWLEDGEMENT_VERIFIED` (B key fingerprint `4df88dcf2a9c…`).
- Execution: `POST /authority/.../execute-payment` → 201, `final_state=PAID`,
  `authorization_id=e5135135-b9e0-4c06-9cf0-fe209c2f6146`,
  `provider_payment_id=pay_ref_e5135135-b9e0-4c06`, `settlement_source=simulated`.
- Outcome: B verdict `OUTCOME_VERIFIED`, notification `c759dc27-7d5e-414d-81f4-09579215a901`.
- **Receipt sequence: `AUTHORITY_VERIFIED → RECEIVER_ACCEPTED → PROVIDER_SUBMITTED → PAID`**

---

## 3. Final acceptance checklist (28 items)

### Independent infrastructure (4)
1. Deployment A and B run separately - **PASS** (two uvicorn processes, PIDs verified distinct)
2. Separate databases - **PASS** (`paari_a.db` / `paari_b.db`, pinned via `PAARI_DATABASE_URL`)
3. Separate organization signing keys - **PASS** (per-deployment vaults, fingerprints differ)
4. No shared private keys or database credentials - **PASS** (`test_private_keys_never_transferred`,
   cross-deployment admin-key refusal 401, KMS vaults per process)

### Managed KMS/HSM (5)
5. KMS integration present - **PASS** (simulated managed HSM behind the existing
   `KmsHsmClient → KmsHsmSigningBackend` protocol; a real cloud KMS adapter slots in at the
   same seam - **not** provider-certified)
6. Org A signs independently - **PASS**
7. Org B signs independently - **PASS**
8. Key rotation & revocation - **PASS** (`test_key_rotation`: v1 retired, v2 active,
   historical public keys retained; revocation path covered by v4.2 suite)
9. KMS failure blocks signing - **PASS** (`test_kms_failure`: outage → 409 fail-closed on
   key creation + authority issue; flag removal restores without restart)

### Federation trust (4)
10. B pins A's public key - **PASS** (out-of-band fingerprint attestation; mismatch refused)
11. Both orgs authenticate federation requests - **PASS** (dedicated service credential per
    deployment; cross-deployment credentials refused 401)
12. Trust revocation works - **PASS** (`test_revoked_trust_anchor_blocks_verification`)
13. Key rotation independently verified - **PASS** (re-pin → v2-signed authority verifies)

### Authority exchange (5)
14. A issues signed transaction authority - **PASS**
15. B independently verifies authority - **PASS** (8 negative rows: unregistered issuer,
    tamper, wrong receiver, expired, over-cap, unknown beneficiary, digest mismatch)
16. B signs ACCEPT and REJECT - **PASS** (both round-trips verified on A; forged ack refused)
17. Replay & tampering blocked - **PASS** (registration/authority/ack/outcome replays all
    marked REPLAYED; tampered packages fail signature)
18. Both orgs keep independent audit records - **PASS** (`test_dual_organization_audit`:
    each DB read read-only shows its own rows only; hash-linked chains verified per deployment)

### Financial execution (5)
19. A revalidates authority before payment - **PASS** (gate re-checks token status +
    expiry + ingested ACCEPT before touching the governed path)
20. Provider captures the (sandbox) payment - **PASS** (`pay_ref_*`, reference-autonomous
    simulation - **no real money**)
21. Signed webhook verified - **NOT APPLICABLE at this stage** (reference provider has no
    webhook; provider-native signed-webhook settlement remains the standing v4.1/v4.2 boundary)
22. Reconciliation produces correct final state - **PARTIAL** (state machine reaches PAID via
    corroborating read; the background reconciler + dead-letter path is exercised by the
    existing v4.1 suites, not by the federation path itself)
23. B verifies the signed outcome - **PASS** (`OUTCOME_VERIFIED`, correlation evidence only)

### Production security (5)
24. Cross-deployment security tests pass - **PASS** (isolation + replay + forged-credential
    suites green)
25. PostgreSQL concurrency tests pass - **UNPROVEN** (no PostgreSQL on this host; the
    Postgres-only test family remains skipped/blocked as in v4.1/v4.2)
26. Provider failures & recovery tested - **PARTIAL** (governed-path failure rows covered in
    v4.1 suites; the federation gate returns 502 with "reconciliation required" on
    non-PAID terminal states)
27. Backup & disaster recovery tested - **NOT DONE** (out of scope for this milestone)
28. Independent security assessment - **NOT DONE** (out of scope; claim boundary preserved)

---

## 4. Claim discipline (what this does and does not prove)

- **Proven:** two *independently administered* Paari instances (separate processes, DBs,
  keys, credentials, KMS vaults) completed one end-to-end, sandbox-governed payment with
  independently verifiable evidence at both ends; the receiver's acceptance never moved
  money - the issuer's governed path did, and the outcome shipped back as correlation
  evidence only.
- **Not proven:** independent *hosting* / network-transport security (mTLS) / infrastructure
  resilience - two processes on one host prove application separation only. A real cloud KMS
  (AWS/Azure/GCP) remains to be certified; the simulated HSM proves the workflow, not the
  vendor. PostgreSQL concurrency, provider-native settlement via signed webhooks, and DR
  remain open, as in the v4.1/v4.2 programme.
- This is a **partially verified local development milestone**, not a production-certified
  release.
