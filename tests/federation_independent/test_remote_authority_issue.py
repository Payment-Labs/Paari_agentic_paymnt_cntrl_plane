"""P4 - Remote authority issuance (issuer side, managed KMS signing).

Deployment A mints a transaction-specific authority through its managed
organization signing key and exposes the wire package. These rows prove the
issuer-side contract: the token is signed by the managed key, carries the
v4.3 Phase-0 field set, respects the operator TTL knob, and refuses to issue
a token for a receiver it is itself, or an amount above the maximum.
"""
from __future__ import annotations

import time
import uuid

from tests.federation_independent._stack import ORG_A, ORG_B, AMOUNT


def test_issue_produces_signed_wire_package(fed_stack):
    ref = f"INV-ISS-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(receiver_org=ORG_B,
                                       beneficiary_id=fed_stack.b.beneficiary_id,
                                       ref=ref, ttl_minutes=15)
    assert tok["token_id"] and tok["jti"]
    wire = tok["wire_package"]
    # The wire package carries exactly what the receiver needs to verify
    # independently - no issuer-database access and no private material.
    for k in ("payload", "payload_digest", "signature_b64", "signature_algorithm",
              "issuer_org", "issuer_key_fingerprint", "jti"):
        assert k in wire, f"wire package missing {k}"
    # The signed claims match the v4.3 Phase-0 contract.
    p = wire["payload"]
    assert p["iss"] == ORG_A and p["aud"] == ORG_B
    assert p["sub"] == fed_stack.a.agent_id
    assert p["beneficiary_id"] == fed_stack.b.beneficiary_id
    assert p["amount_minor_units"] == AMOUNT
    assert p["contract_version"] == "v1"
    assert p["transaction_reference"] == ref
    assert len(wire["signature_b64"]) > 0
    assert "managed_boundary" not in wire  # no vault internals leak
    # The issuer keeps an independent record of what it issued.
    issued = fed_stack.a.list_issued_authorities()
    assert any(x["jti"] == tok["jti"] and x["status"] in {"ISSUED", "ACKNOWLEDGED"}
               for x in issued)


def test_issue_signs_with_active_managed_key(fed_stack):
    ref = f"INV-KEY-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id, ref, ttl_minutes=15)
    assert tok["wire_package"]["issuer_key_fingerprint"] == \
        fed_stack.a.active_key_fingerprint, \
        "the authority must be signed under the issuer's ACTIVE managed key"


def test_cannot_issue_for_self(fed_stack):
    """An issuer must not mint authority addressed to its own organization."""
    r = fed_stack.a.http.post(
        "/control/v1/federation/remote/authority/issue", json={
            "agent_id": fed_stack.a.agent_id, "receiver_org": ORG_A,
            "beneficiary_id": fed_stack.b.beneficiary_id, "amount_minor_units": AMOUNT,
            "currency": "INR", "max_authority_minor_units": 2_000_000,
            "action": "make_payment", "purpose": "self", 
            "transaction_reference": f"SELF-{uuid.uuid4().hex[:6]}",
            "ttl_minutes": 15},
        headers=fed_stack.a._fed())
    assert r.status_code == 422, f"self-issued authority must be refused: {r.status_code}"


def test_amount_above_maximum_is_refused(fed_stack):
    """The amount cannot exceed the token's maximum authority."""
    r = fed_stack.a.http.post(
        "/control/v1/federation/remote/authority/issue", json={
            "agent_id": fed_stack.a.agent_id, "receiver_org": ORG_B,
            "beneficiary_id": fed_stack.b.beneficiary_id, "amount_minor_units": 500_000_000,
            "currency": "INR", "max_authority_minor_units": 1_000,
            "action": "make_payment", "purpose": "over-cap",
            "transaction_reference": f"CAP-{uuid.uuid4().hex[:6]}",
            "ttl_minutes": 15},
        headers=fed_stack.a._fed())
    assert r.status_code in {409, 422}, \
        f"amount above maximum authority must be refused: {r.status_code} {r.text[:160]}"


def test_ttl_knob_tightens_routinely_issued_expiry(fed_stack):
    """With PAARI_FEDERATION_TTL_MAX_MINUTES=30 on the harness, a 20-minute
    authority expires in ~20 min, and a 45-minute request is clamped to the
    30-minute cap - the hard ceiling only ever tightens, never widens."""
    ref1 = f"INV-TTL-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id, ref1, ttl_minutes=20)
    exp = tok["wire_package"]["payload"]["exp"]
    assert abs(exp - (int(time.time()) + 20 * 60)) <= 90, \
        "ttl_minutes=20 must produce a ~20-minute authority"

    # 45 requested -> clamped to the 30-minute operator cap.
    tok2 = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id,
                                       ref1 + "-c", ttl_minutes=45)
    exp2 = tok2["wire_package"]["payload"]["exp"]
    assert abs(exp2 - (int(time.time()) + 30 * 60)) <= 90, \
        "ttl_minutes=45 must clamp to the 30-minute operator cap"


def test_over_cap_lifetime_via_ttl_hours_is_refused(fed_stack):
    """The default ttl_hours=24 would exceed the 30-minute operator cap and
    must be refused, not silently widened."""
    r = fed_stack.a.http.post(
        "/control/v1/federation/remote/authority/issue", json={
            "agent_id": fed_stack.a.agent_id, "receiver_org": ORG_B,
            "beneficiary_id": fed_stack.b.beneficiary_id, "amount_minor_units": AMOUNT,
            "currency": "INR", "max_authority_minor_units": 2_000_000,
            "action": "make_payment", "purpose": "long",
            "transaction_reference": f"LONG-{uuid.uuid4().hex[:6]}",
            "ttl_hours": 24},
        headers=fed_stack.a._fed())
    assert r.status_code in {409, 422}, \
        f"lifetime beyond the operator cap must be refused: {r.status_code} {r.text[:160]}"
