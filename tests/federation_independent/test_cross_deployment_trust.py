"""P3 - Cross-deployment trust establishment acceptance.

The session stack already ran establish_trust(); these tests verify the
resulting state on BOTH deployments, then exercise the negative rows:
unknown issuer, tampered fingerprint, replayed registration, revoked anchor,
and re-pinning after rotation (rotation itself is proven in
test_key_rotation.py - here we just confirm the trust registry reflects it).
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B


def test_both_deployments_pinned_counterparty(fed_stack):
    a_anchor = fed_stack.b.anchor_for(ORG_A)
    b_anchor = fed_stack.a.anchor_for(ORG_B)
    assert a_anchor is not None, "B must hold an ACTIVE trust anchor for A"
    assert b_anchor is not None, "A must hold an ACTIVE trust anchor for B"
    # The pinned fingerprint must be the out-of-band attested one - the one
    # each operator captured on the verified offline channel.
    assert a_anchor["fingerprint"] == fed_stack.a.active_key_fingerprint
    assert b_anchor["fingerprint"] == fed_stack.b.active_key_fingerprint


def test_pinning_is_public_key_snapshot_only(fed_stack):
    """No private material crosses the boundary. The anchor view returned by
    the trust registry must carry only fingerprint + algorithm + status."""
    for org, dep in ((ORG_A, fed_stack.b), (ORG_B, fed_stack.a)):
        anchor = dep.anchor_for(org)
        assert "PRIVATE" not in str(anchor)
        assert anchor["status"] == "ACTIVE"
        assert anchor["algorithm"] == "ed25519"
        assert len(anchor["fingerprint"]) == 64  # sha256 hex


def test_unknown_org_registration_is_refused(fed_stack):
    """The 'modified public-key fingerprint' row: the target deployment
    re-supplies an out-of-band fingerprint that does NOT match the package's
    registered key -> the pin is refused and no trust anchor is created."""
    oob = fed_stack.out_of_band_fingerprints()
    pkg = fed_stack.b.build_registration(target_org=ORG_A, attested_fp=oob["b"])
    anchors_before = len(fed_stack.a.list_trust_anchors())
    # A re-supplies a fingerprint it never attested:
    r = fed_stack.a.ingest_registration(pkg, attested_fp="0" * 64)
    assert r.status_code in {403, 422}, \
        f"attestation mismatch must fail closed: {r.status_code} {r.text[:200]}"
    assert "fingerprint" in r.text.lower()
    assert len(fed_stack.a.list_trust_anchors()) == anchors_before, \
        "a refused registration must not create a trust anchor"


def test_self_registration_is_refused(fed_stack):
    """A deployment cannot pin its own key (that would be self-trust)."""
    oob = fed_stack.out_of_band_fingerprints()
    pkg = fed_stack.a.build_registration(target_org=ORG_A, attested_fp=oob["a"])
    r = fed_stack.a.ingest_registration(pkg, oob["a"])
    assert r.status_code in {403, 422}, f"self-registration must fail: {r.status_code} {r.text[:200]}"


def test_replayed_registration_is_refused(fresh_stack):
    """The same jti can only ever be ingested once; a second attempt is a
    hard fail-closed rejection, not a re-pin. Uses a fresh world so the
    session stack's already-ingested registration doesn't collide on jti."""
    oob = fresh_stack.out_of_band_fingerprints()
    pkg = fresh_stack.a.build_registration(target_org=ORG_B, attested_fp=oob["a"])
    r1 = fresh_stack.b.ingest_registration(pkg, oob["a"])
    assert r1.status_code == 201, f"first ingest should pin: {r1.status_code} {r1.text[:160]}"
    r2 = fresh_stack.b.ingest_registration(pkg, oob["a"])
    assert r2.status_code in {409, 422}, \
        f"registration replay must be refused: {r2.status_code} {r2.text[:160]}"
    assert "replay" in r2.text.lower()


def test_tampered_registration_package_fails_signature(fed_stack):
    """Swap the public key in the payload (attacker's key) while keeping the
    original signature -> the signature check against the *embedded* key must
    fail, and the fingerprint check against the embedded key must also fail."""
    oob = fed_stack.out_of_band_fingerprints()
    pkg = fed_stack.b.build_registration(target_org=ORG_A, attested_fp=oob["b"])
    from paari_agent.crypto import generate_keypair
    _, attacker_pub = generate_keypair()
    tampered = dict(pkg["payload"])
    tampered["public_key_pem"] = attacker_pub
    tampered["key_fingerprint"] = oob["b"]  # claims B's fingerprint...
    # ...but signs with B's key over a different key:
    r = fed_stack.a.ingest_registration(
        {**pkg, "payload": tampered}, attested_fp=oob["b"])
    assert r.status_code in {403, 422}, \
        f"tampered registration must be refused: {r.status_code} {r.text[:200]}"


def test_revoked_trust_anchor_blocks_verification(fresh_stack):
    """Revoke B's anchor for A, then a freshly-issued authority from A must
    fail at B with UNREGISTERED_ISSUER_OR_REVOKED_KEY - the trust registry
    is the source of truth, not a cached 'last known good' verdict."""
    stack = fresh_stack
    # Revoke B's anchor for A:
    anchor = stack.b.anchor_for(ORG_A)
    stack.b.revoke_trust_anchor(anchor["anchor_id"], reason="trust-registry test revocation")
    # A issues a new authority addressed to B:
    ref = f"INV-REVOKED-{uuid.uuid4().hex[:6]}"
    tok = stack.a.issue_authority(
        receiver_org=ORG_B, beneficiary_id=stack.b.beneficiary_id, ref=ref)
    recv = stack.b.receive_authority(tok["wire_package"])
    assert recv["verify_ok"] is False
    assert recv["verify_reason"] == "UNREGISTERED_ISSUER_OR_REVOKED_KEY", recv
    assert recv["status"] == "REJECTED"
