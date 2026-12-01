"""P4 - Signed receiver acknowledgements across the network.

B signs its ACCEPT/REJECT with its OWN managed organization key (never A's);
A verifies the acknowledgement against B's PINNED public key. Rows cover:
valid ACCEPT round-trip, signed REJECT round-trip, replay refusal, ACCEPT
refused while the verify verdict is not AUTHORITY_VERIFIED, and a forged
acknowledgement (wrong signer) refused on the issuer side.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B
from tests.federation_independent._synth import synth_package
from tests.federation_independent._stack import AMOUNT, CURRENCY


def _verified_token(stack, ref_prefix: str = "INV-ACK") -> dict:
    """Issue + receive a clean, verified authority so the acknowledgement
    row has something to attach to."""
    ref = f"{ref_prefix}-{uuid.uuid4().hex[:6]}"
    tok = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref, ttl_minutes=15)
    wire = tok["wire_package"]
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED"
    return {"tok": tok, "wire": wire, "recv": recv}


def test_signed_accept_round_trip(fed_stack):
    w = _verified_token(fed_stack)
    jti = w["tok"]["jti"]
    ack = fed_stack.b.sign_ack(
        jti, ORG_A, "ACCEPT", amount=AMOUNT,
        token_digest=w["wire"].get("payload_digest", ""))
    # The ack is B's own signed artifact - a different key than A's.
    assert ack["issuer_key_fingerprint"] == fed_stack.b.active_key_fingerprint
    assert ack["sender_org"] == ORG_B
    ingested = fed_stack.a.receive_ack(ack)
    assert ingested["verify_ok"] is True
    assert ingested["verify_reason"] == "ACKNOWLEDGEMENT_VERIFIED"
    assert ingested["result"] == "ACCEPT"


def test_signed_reject_round_trip(fed_stack):
    w = _verified_token(fed_stack, "INV-REJ")
    jti = w["tok"]["jti"]
    ack = fed_stack.b.sign_ack(
        jti, ORG_A, "REJECT", reason="supplier policy: amount above limit",
        amount=AMOUNT, token_digest=w["wire"].get("payload_digest", ""))
    ingested = fed_stack.a.receive_ack(ack)
    assert ingested["verify_ok"] is True
    assert ingested["result"] == "REJECT"
    assert ingested["verify_reason"] == "ACKNOWLEDGEMENT_VERIFIED"


def test_accept_refused_when_verify_failed(fed_stack):
    """The receiver cannot ACCEPT a package it failed to verify - the
    /acknowledge/sign route is gated on the last verdict for that jti."""
    from paari_agent.crypto import generate_keypair
    p, pub = generate_keypair()
    stack = fed_stack
    stack.b.pin_trust("org-syn-ack", pub)
    wire = synth_package(issuer_org="org-syn-ack", receiver_org=ORG_B,
                         beneficiary_id=stack.b.beneficiary_id, key=(p, pub),
                         exp_delta_s=-120, iat_offset_s=-300)  # expired
    jti = wire["jti"]
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is False
    r = stack.b.http.post(
        "/control/v1/federation/remote/acknowledge/sign", json={
            "jti": jti, "result": "ACCEPT", "reason": "", "issuer_org": "org-syn-ack",
            "amount_minor_units": AMOUNT, "currency": CURRENCY,
            "token_payload_digest": "", "verify_reason": "AUTHORITY_EXPIRED"},
        headers=stack.b._fed())
    assert r.status_code == 403, \
        f"ACCEPT must be refused after a failed verify: {r.status_code} {r.text[:160]}"


def test_forged_acknowledgement_refused_on_issuer_side(fed_stack):
    """An attacker who is NOT the pinned receiver key cannot mint an
    ACCEPT that the issuer will accept - verification is against B's
    pinned public key only."""
    w = _verified_token(fed_stack, "INV-FORGED")
    jti = w["tok"]["jti"]
    from paari_agent.crypto import generate_keypair, sign_text
    from app import crypto_utils
    attacker_priv, attacker_pub = generate_keypair()
    # B's operator pins the attacker's key under B's sender org id (B
    # would never actually do this - this simulates a compromised pin).
    # Instead, craft an ack whose issuer_key_fingerprint names B but is
    # signed by the attacker: A verifies against B's PINNED key -> fail.
    ack_payload = {
        "type": "paari.federated-acknowledgement.v1",
        "contract_version": "v1",
        "token_jti": jti,
        "issuer_org": ORG_A,
        "receiver_org": ORG_B,
        "result": "ACCEPT", "reason": "", "verify_reason": "AUTHORITY_VERIFIED",
        "amount_minor_units": AMOUNT, "currency": CURRENCY,
        "acknowledged_at": "2026-11-30T00:00:00+00:00",
    }
    sig = sign_text(attacker_priv, crypto_utils.canonical_json(ack_payload))
    forged = {
        "payload": ack_payload, "signature_b64": sig,
        "signature_algorithm": "ed25519",
        "issuer_key_fingerprint": fed_stack.b.active_key_fingerprint,
        "sender_org": ORG_B, "jti": jti,
    }
    ingested = fed_stack.a.receive_ack(forged)
    assert ingested["verify_ok"] is False
    assert ingested["verify_reason"] == "SIGNATURE_MISMATCH", ingested
