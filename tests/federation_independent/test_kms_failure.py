"""P2/P6 - Managed KMS/HSM failure is fail-closed, and recovers.

The federation signing boundary is the simulated managed HSM vault. A
deployment whose KMS is unavailable must refuse federation signing entirely
(no local fallback, no open path), and must recover once the KMS is back -
without a restart. The harness models the outage by creating the deployment's
KMS down-flag file (the server consults it before every managed signing op).
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_B, AMOUNT


def test_baseline_federation_signing_works(fresh_stack):
    stack = fresh_stack
    oob = stack.out_of_band_fingerprints()
    pkg = stack.a.build_registration(ORG_B, oob["a"])
    assert stack.b.ingest_registration(pkg, oob["a"]).status_code == 201


def test_kms_outage_fails_federation_signing_closed(fresh_stack):
    stack = fresh_stack
    # Take A's managed KMS down at runtime.
    stack.a.set_kms_unavailable(True)
    try:
        # org-key registration / rotation must all fail closed:
        r = stack.a.http.post(
            "/control/v1/federation/authority/org-keys",
            json={"note": "should fail closed"}, headers=stack.a._ctl())
        assert r.status_code == 409, \
            f"org-key creation with KMS down must be 409 fail-closed: {r.status_code} {r.text[:160]}"

        # Issuing an authority through the remote surface must fail closed too.
        r2 = stack.a.http.post(
            "/control/v1/federation/remote/authority/issue", json={
                "agent_id": stack.a.agent_id, "receiver_org": ORG_B,
                "beneficiary_id": stack.b.beneficiary_id, "amount_minor_units": AMOUNT,
                "currency": "INR", "max_authority_minor_units": 2_000_000,
                "action": "make_payment", "purpose": "kms-down",
                "transaction_reference": f"INV-DOWN-{uuid.uuid4().hex[:6]}",
                "ttl_minutes": 15},
            headers=stack.a._fed())
        assert r2.status_code in {409, 503}, \
            f"authority issue with KMS down must fail closed: {r2.status_code} {r2.text[:160]}"
    finally:
        stack.a.set_kms_unavailable(False)

    # Recovery: with the flag gone, signing works again WITHOUT a restart.
    r3 = stack.a.http.post(
        "/control/v1/federation/remote/authority/issue", json={
            "agent_id": stack.a.agent_id, "receiver_org": ORG_B,
            "beneficiary_id": stack.b.beneficiary_id, "amount_minor_units": AMOUNT,
            "currency": "INR", "max_authority_minor_units": 2_000_000,
            "action": "make_payment", "purpose": "recovered",
            "transaction_reference": f"INV-REC-{uuid.uuid4().hex[:6]}",
            "ttl_minutes": 15},
        headers=stack.a._fed())
    assert r3.status_code == 201, \
        f"signing must recover after KMS restoration: {r3.status_code} {r3.text[:160]}"


def test_kms_down_at_boot_fails_key_registration(fresh_stack):
    """A deployment booted with its KMS already down cannot register a
    federation org key - the managed boundary is required, not optional."""
    # fresh_stack is booted healthy + trusted. Simulate a KMS-down deployment
    # by taking B's vault down and confirming its key registration path is
    # refused while A (healthy) can still pin B's EXISTING key.
    stack = fresh_stack
    stack.b.set_kms_unavailable(True)
    try:
        r = stack.b.http.post(
            "/control/v1/federation/authority/org-keys",
            json={"note": "must be refused"}, headers=stack.b._ctl())
        assert r.status_code == 409, \
            f"KMS-down deployment must refuse key creation: {r.status_code} {r.text[:160]}"
        # A still holds B's trust anchor from establish_trust(); the
        # availability flag does not evict already-pinned public keys, so
        # historical verification of prior B signatures stays intact.
        assert stack.a.anchor_for(ORG_B) is not None
    finally:
        stack.b.set_kms_unavailable(False)
