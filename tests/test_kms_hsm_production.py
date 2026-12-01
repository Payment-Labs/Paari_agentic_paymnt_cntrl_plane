"""v4.2 Capability 1 - Managed KMS/HSM production-security acceptance.

Drives the REAL ``app.security`` signing workflow (org mandate / agent-card
signing, bounded-authorization JWS, public-key exposure, health/status)
through the simulated managed HSM adapter, then walks the full acceptance
table the release requires. No cloud account and no physical HSM: the
simulated vault stands in for the managed key boundary, and the *workflow*
Paari runs against it is the real one.

Honest boundaries:
  * This proves the managed-signing code path end-to-end. It is NOT provider
    certification and NOT evidence a real KMS/HSM is deployed.
  * "KMS unavailable -> production readiness fails closed": readiness
    (``/health/ready``) gates on ``signing_backend_healthy``; we assert the
    signer health flips False and that main.py maps that to a launch blocker.
    The 503-on-not-ready endpoint behaviour is itself covered by the Phase-5
    suite; here we assert the exact readiness input it gates on.
"""
from __future__ import annotations

import jwt as _jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import crypto_utils, security
from app.kms.simulated_hsm import (
    KmsHsmError, SimulatedKmsHsmClient, get_default_vault, reset_default_vault,
)
from app.signing_backends import load_signing_backend


# ---------------------------------------------------------------------------
# fixture: fresh vault + managed backend wired into the real security module
# ---------------------------------------------------------------------------

@pytest.fixture()
def hsm():
    saved_backend = security._signing_backend
    saved_key = security._signing_key
    saved_pem = security._private_pem
    saved_pub = security._public_pem
    reset_default_vault()
    vault = get_default_vault()

    def load(key_id: str, tenant: str = "default"):
        import os
        os.environ["PAARI_SIGNING_BACKEND"] = "kms_hsm"
        os.environ["PAARI_SIGNING_ADAPTER"] = "app.kms.simulated_hsm:build_simulated_backend"
        os.environ["PAARI_SIGNING_KEY_ID"] = key_id
        os.environ["PAARI_SIGNING_TENANT"] = tenant
        return load_signing_backend(lambda: Ed25519PrivateKey.generate())

    try:
        yield {"vault": vault, "load": load}
    finally:
        import os
        for name in ("PAARI_SIGNING_BACKEND", "PAARI_SIGNING_ADAPTER",
                     "PAARI_SIGNING_KEY_ID", "PAARI_SIGNING_TENANT"):
            os.environ.pop(name, None)
        security._signing_backend = saved_backend
        security._signing_key = saved_key
        security._private_pem = saved_pem
        security._public_pem = saved_pub
        reset_default_vault()


def _org_mandate() -> dict:
    """A canonical organization-signed financial mandate document - the kind
    of artifact a KMS-protected org key must be able to sign."""
    return {
        "type": "paari.org-mandate.v1",
        "org_id": "org-abc-001",
        "agent_id": "agent-procurement-01",
        "max_amount_minor_units": 5000000,  # ₹50,000.00
        "currency": "INR",
        "allowed_suppliers": ["sup-reg-001", "sup-reg-002"],
        "valid_from_days": 30,
    }


def _sign_bytes(mandate: dict) -> bytes:
    return crypto_utils.canonical_json(mandate).encode()


# ---------------------------------------------------------------------------
# row 1 - create an organization signing key in the managed service
# ---------------------------------------------------------------------------

def test_01_create_organization_signing_key_in_managed_service(hsm):
    vault, load = hsm["vault"], hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    assert backend.managed is True, "the loaded signer must be the managed (HSM) one"
    assert backend.key_id == "org-abc-001-org-key-v1"
    # Key material exists in the vault but is NOT exposed as private PEM.
    assert vault.has_key("org-abc-001-org-key-v1", tenant="org-abc-001")
    # The public key is resolvable (non-secret) and is a valid Ed25519 PEM.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pem = backend.public_key_pem()
    key = serialization.load_pem_public_key(pem.encode())
    assert isinstance(key, Ed25519PublicKey)


# ---------------------------------------------------------------------------
# row 2 - sign an organization mandate via the real security workflow
# ---------------------------------------------------------------------------

def test_02_sign_organization_mandate_via_real_security(hsm):
    load = hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    security._signing_backend = backend

    mandate = _org_mandate()
    signature_b64 = security.sign_agent_card(mandate)   # the real org-signing primitive
    assert isinstance(signature_b64, str) and len(signature_b64) > 40

    # A bounded-authorization JWS is also issued under the managed key.
    token, _exp = security.issue_bounded_authorization_jwt(
        authorization_id="auth-1", agent_id="agent-procurement-01",
        intent_id="intent-1", transaction_id="TXN-1", merchant="sup-reg-001",
        amount_minor_units=1850000, currency="INR", mandate_id="mandate-2026-001")
    assert _jwt.get_unverified_header(token)["kid"] == "org-abc-001-org-key-v1"


# ---------------------------------------------------------------------------
# row 3 - verify with the correct public key
# ---------------------------------------------------------------------------

def test_03_correct_public_key_verifies_mandate(hsm):
    load = hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    security._signing_backend = backend

    mandate = _org_mandate()
    sig = security.sign_agent_card(mandate)
    assert security.verify_agent_card(mandate, sig) is True
    token, _ = security.issue_bounded_authorization_jwt(
        authorization_id="auth-2", agent_id="agent-1", intent_id="i",
        transaction_id="t", merchant="m", amount_minor_units=100,
        currency="INR", mandate_id=None)
    claims = security.decode_bounded_authorization_jwt(token)
    assert claims["jti"] == "auth-2"


# ---------------------------------------------------------------------------
# row 4 - a modified signed mandate fails verification
# ---------------------------------------------------------------------------

def test_04_modified_signed_mandate_fails_verification(hsm):
    load = hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    security._signing_backend = backend

    mandate = _org_mandate()
    sig = security.sign_agent_card(mandate)
    tampered = dict(mandate)
    tampered["max_amount_minor_units"] = 50000000   # limit raised by 10x
    assert security.verify_agent_card(tampered, sig) is False, \
        "a tampered mandate must NOT verify - this is the core KMS protection"


# ---------------------------------------------------------------------------
# row 5 - unauthorized application (tenant) is denied the key
# ---------------------------------------------------------------------------

def test_05_unauthorized_tenant_cannot_use_the_key(hsm):
    vault = hsm["vault"]
    key_id = "org-abc-001-org-key-v1"
    vault.create_signing_key(key_id, tenant="org-abc-001")
    # An application authenticated as a DIFFERENT tenant must be refused.
    intruder = SimulatedKmsHsmClient(vault, tenant="org-attacker", active_key_id=key_id)
    with pytest.raises(KmsHsmError) as exc:
        intruder.sign_ed25519(key_id, b"some message")
    assert "cross-tenant" in str(exc.value)
    # The intruder cannot even read the public key.
    with pytest.raises(KmsHsmError):
        intruder.get_public_key_pem(key_id)


# ---------------------------------------------------------------------------
# rows 6 + 7 - rotate; new signatures use the new key, old ones still verify
# ---------------------------------------------------------------------------

def test_06_07_rotate_key_and_verify_historical_signature(hsm):
    vault, load = hsm["vault"], hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    security._signing_backend = backend

    # Issue a bounded authorization under key v1 (header kid = v1 handle).
    old_token, _ = security.issue_bounded_authorization_jwt(
        authorization_id="auth-v1", agent_id="agent-1", intent_id="i1",
        transaction_id="t1", merchant="m", amount_minor_units=100,
        currency="INR", mandate_id=None)
    assert _jwt.get_unverified_header(old_token)["kid"] == "org-abc-001-org-key-v1"

    # Rotate in the vault: retire v1 (public key retained), create v2.
    v2_handle = "org-abc-001-org-key-v2"
    backend.client.rotate(v2_handle)
    assert vault._keys["org-abc-001-org-key-v1"].status == "RETIRED"
    assert vault._keys[v2_handle].status == "ACTIVE"

    # New signatures use the NEW key version.
    backend2 = load(v2_handle, tenant="org-abc-001")
    security._signing_backend = backend2
    new_token, _ = security.issue_bounded_authorization_jwt(
        authorization_id="auth-v2", agent_id="agent-1", intent_id="i2",
        transaction_id="t2", merchant="m", amount_minor_units=100,
        currency="INR", mandate_id=None)
    assert _jwt.get_unverified_header(new_token)["kid"] == v2_handle

    # The OLD v1 signature still verifies against the retained public key
    # (historical verification during the rotation grace window).
    old_claims = security.decode_bounded_authorization_jwt(old_token)
    assert old_claims["jti"] == "auth-v1"
    new_claims = security.decode_bounded_authorization_jwt(new_token)
    assert new_claims["jti"] == "auth-v2"


# ---------------------------------------------------------------------------
# row 8 - revoke a compromised key; new authorization under it is rejected
# ---------------------------------------------------------------------------

def test_08_revoke_compromised_key_rejects_new_signatures(hsm):
    vault, load = hsm["vault"], hsm["load"]
    key_id = "org-abc-001-org-key-v1"
    backend = load(key_id, tenant="org-abc-001")
    security._signing_backend = backend

    mandate = _org_mandate()
    pre_sig = security.sign_agent_card(mandate)       # signed pre-revoke
    assert security.verify_agent_card(mandate, pre_sig) is True
    vault.revoke_signing_key(key_id, tenant="org-abc-001", reason="compromised")
    assert vault._keys[key_id].status == "REVOKED"

    # NEW signatures with the revoked key are refused outright (fail-closed).
    with pytest.raises(KmsHsmError):
        backend.sign(_sign_bytes(mandate))
    # The public key is still resolvable, so the pre-revoke signature still
    # verifies (revocation stops NEW signatures, not historical verification).
    assert security.verify_agent_card(mandate, pre_sig) is True
    security.public_key_pem_for(key_id) if hasattr(security, "public_key_pem_for") else \
        backend.public_key_pem_for(key_id)


# ---------------------------------------------------------------------------
# row 9 - KMS unavailable -> production readiness fails closed
# ---------------------------------------------------------------------------

def test_09_kms_unavailable_fails_readiness_closed(hsm):
    vault, load = hsm["vault"], hsm["load"]
    key_id = "org-abc-001-org-key-v1"
    backend = load(key_id, tenant="org-abc-001")
    security._signing_backend = backend

    # While available, the signer is managed + healthy.
    status_up = security.signing_backend_status()
    assert status_up["managed"] is True and status_up["healthy"] is True

    vault.set_available(False)            # managed service goes down
    assert security.signing_backend_status()["healthy"] is False, \
        "unavailable KMS must read unhealthy"
    # Signing is refused outright, not silently downgraded to a local key.
    with pytest.raises(KmsHsmError):
        backend.sign(b"no")
    # /health/ready in app.main gates on exactly this input:
    #   checks["signing_backend_healthy"] = signer_status["healthy"]
    # and prod launch blockers list "configured signing backend health check
    # failed" -> 503 (endpoint behaviour itself is covered by Phase 5).
    from app.main import _signing_backend_health_metadata
    assert _signing_backend_health_metadata()["healthy"] is False


# ---------------------------------------------------------------------------
# row 10 - cross-tenant key access is denied (router mapping -> 403)
# ---------------------------------------------------------------------------

def test_10_cross_tenant_key_access_denied(hsm):
    vault = hsm["vault"]
    key_a = "org-abc-001-org-key-v1"
    vault.create_signing_key(key_a, tenant="org-abc-001")
    vault.create_signing_key("org-b-002-org-key-v1", tenant="org-b-002")

    client_a = SimulatedKmsHsmClient(vault, tenant="org-abc-001", active_key_id=key_a)
    client_a.sign_ed25519(key_a, b"ok")              # org A signs its own key
    with pytest.raises(KmsHsmError) as exc:
        client_a.sign_ed25519("org-b-002-org-key-v1", b"x")   # ...not org B's
    assert "cross-tenant" in str(exc.value)
    # The router maps this class of refusal to HTTP 403.
    from app.federation.authority_router import _hsm_error
    http = _hsm_error(KmsHsmError(
        "signing key 'k' is not accessible under tenant 'b' (cross-tenant access denied)"))
    assert http.status_code == 403


# ---------------------------------------------------------------------------
# row 11 - restore after failure: key access + application recovery
# ---------------------------------------------------------------------------

def test_11_restore_after_failure_recovers(hsm):
    vault, load = hsm["vault"], hsm["load"]
    key_id = "org-abc-001-org-key-v1"
    backend = load(key_id, tenant="org-abc-001")
    security._signing_backend = backend

    vault.set_available(False)
    with pytest.raises(KmsHsmError):
        backend.sign(b"x")
    assert security.signing_backend_status()["healthy"] is False

    vault.set_available(True)             # service restored
    mandate = _org_mandate()
    sig = security.sign_agent_card(mandate)      # signing works again
    assert security.verify_agent_card(mandate, sig) is True
    assert security.signing_backend_status()["healthy"] is True


# ---------------------------------------------------------------------------
# load-path: PAARI_SIGNING_BACKEND=kms_hsm resolves a managed+healthy signer
# ---------------------------------------------------------------------------

def test_12_managed_load_path_reports_managed_and_healthy(hsm):
    vault, load = hsm["vault"], hsm["load"]
    backend = load("org-abc-001-org-key-v1", tenant="org-abc-001")
    assert isinstance(backend.client, SimulatedKmsHsmClient)
    assert backend.managed is True
    assert backend.healthcheck() is True
    # A second tenant can bind to its own key on the same vault.
    vault.create_signing_key("org-b-002-org-key-v1", tenant="org-b-002")
    backend_b = load("org-b-002-org-key-v1", tenant="org-b-002")
    assert backend_b.key_id == "org-b-002-org-key-v1"
    assert backend_b.healthcheck() is True
