"""P4 - Receiver-side independent verification of a remote authority.

Deployment B must be able to REFUSE a federated authority on any of the
fail-closed rows without ever calling back to the issuer's database. Each
row pins a synthetic issuer key on B (or deliberately does not), then hands
B a locally-signed wire package shaped to trip exactly one verdict.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_B
from tests.federation_independent._synth import synth_package

SYN_ISSUER = "org-syn-999"      # an issuer B will pin for these rows
SYN_ISSUER_UNPINNED = "org-syn-777"


def _key_and_pin(stack, issuer_org: str, pin: bool = True):
    priv, pub = synth_keypair()
    if pin:
        stack.b.pin_trust(issuer_org, pub)
    return priv, pub


def synth_keypair():
    from paari_agent.crypto import generate_keypair
    return generate_keypair()


def test_valid_authority_from_pinned_issuer_verifies(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub),
                         ref=f"SYN-OK-{uuid.uuid4().hex[:6]}")
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED", recv
    assert recv["status"] == "VERIFIED"


def test_unregistered_issuer_is_rejected(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    # Do NOT pin this issuer's key on B.
    wire = synth_package(issuer_org=SYN_ISSUER_UNPINNED, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub))
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "UNREGISTERED_ISSUER_OR_REVOKED_KEY", recv


def test_tampered_amount_fails_signature(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub))
    # Tamper the signed amount AFTER the signature was produced.
    tampered = dict(wire["payload"])
    tampered["amount_minor_units"] = 999_999
    wire = {**wire, "payload": tampered}
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "SIGNATURE_MISMATCH", recv


def test_wrong_receiver_org_is_rejected(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub),
                         aud_override="org-xtr-003")
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "WRONG_RECEIVER_ORG", recv


def test_expired_authority_is_rejected(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub),
                         exp_delta_s=-600, iat_offset_s=-900)
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "AUTHORITY_EXPIRED", recv


def test_amount_above_max_is_rejected(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    # amount > max_authority; signature still valid over the (legit) payload.
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub),
                         amount=1_000_000, max_amount=500_000)
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "AMOUNT_EXCEEDS_MAXIMUM_AUTHORITY", recv


def test_unauthorized_beneficiary_is_rejected(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=f"ben-never-registered-{uuid.uuid4().hex[:6]}",
                         key=(priv, pub))
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "UNAUTHORIZED_BENEFICIARY", recv


def test_digest_mismatch_fails_payload_tampered_check(fresh_stack):
    stack = fresh_stack
    priv, pub = synth_keypair()
    stack.b.pin_trust(SYN_ISSUER, pub)
    wire = synth_package(issuer_org=SYN_ISSUER, receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(priv, pub))
    # A signature-VALID package but a corrupted claimed payload_digest field.
    # The signature check passes (the signed payload is intact), so the
    # defence-in-depth canonical-digest check is what trips - deterministically
    # PAYLOAD_TAMPERED.
    wire = {**wire, "payload_digest": "f" * 64}
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "PAYLOAD_TAMPERED", recv
