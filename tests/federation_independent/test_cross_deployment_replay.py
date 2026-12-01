"""P6 - Cross-deployment replay protection.

Every federated jti is single-use on each side of the wire: a registration
package, an authority package, an acknowledgement, and an outcome notification
can each be ingested exactly once. Re-sending the same package must be
refused (or, for authorities, re-marked REPLAYED) - never silently re-pinned,
re-executed, or re-settled.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B, AMOUNT


def test_registration_replay_refused(fresh_stack):
    stack = fresh_stack
    oob = stack.out_of_band_fingerprints()
    pkg = stack.a.build_registration(target_org=ORG_B, attested_fp=oob["a"])
    r1 = stack.b.ingest_registration(pkg, oob["a"])
    assert r1.status_code == 201
    r2 = stack.b.ingest_registration(pkg, oob["a"])
    assert r2.status_code in {409, 422} and "replay" in r2.text.lower()


def test_authority_replay_is_remarked_not_reverified(fed_stack):
    ref = f"INV-RPL-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id,
                                      ref, ttl_minutes=15)
    wire = tok["wire_package"]
    r1 = fed_stack.b.receive_authority(wire)
    assert r1["verify_ok"] is True and r1["status"] == "VERIFIED"
    r2 = fed_stack.b.receive_authority(wire)
    assert r2["verify_ok"] is False
    assert r2["verify_reason"] == "AUTHORITY_REPLAYED"
    assert r2["status"] == "REPLAYED"
    # The receiver must still hold exactly ONE row for this jti.
    got = [x for x in fed_stack.b.list_received_authorities() if x["jti"] == tok["jti"]]
    assert len(got) == 1


def test_acknowledgement_replay_refused(fed_stack):
    ref = f"INV-RPL-ACK-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id,
                                      ref, ttl_minutes=15)
    wire = tok["wire_package"]
    assert fed_stack.b.receive_authority(wire)["verify_ok"] is True
    ack = fed_stack.b.sign_ack(tok["jti"], ORG_A, "ACCEPT", amount=AMOUNT)
    g1 = fed_stack.a.receive_ack(ack)
    assert g1["verify_ok"] is True
    g2 = fed_stack.a.receive_ack(ack)
    assert g2["verify_ok"] is False
    assert g2["verify_reason"] == "ACKNOWLEDGEMENT_REPLAYED"
    assert g2["status"] == "REPLAYED"


def test_outcome_replay_refused(fed_stack):
    ref = f"INV-RPL-OUT-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id,
                                      ref, ttl_minutes=15)
    wire = tok["wire_package"]
    assert fed_stack.b.receive_authority(wire)["verify_ok"] is True
    ack = fed_stack.b.sign_ack(tok["jti"], ORG_A, "ACCEPT", amount=AMOUNT)
    assert fed_stack.a.receive_ack(ack)["verify_ok"] is True
    # Sign the outcome twice under the same jti (idempotent signing; the
    # receiver-side single-use gate is what matters).
    outcome = fed_stack.a.sign_outcome(
        tok["jti"], "PAID", "pay_ref_test", amount=AMOUNT)
    o1 = fed_stack.b.receive_outcome(outcome)
    assert o1["verify_ok"] is True
    o2 = fed_stack.b.receive_outcome(outcome)
    assert o2["verify_ok"] is False
    assert o2["verify_reason"] == "OUTCOME_REPLAYED"
    assert o2["status"] == "REPLAYED"


def test_execution_gate_rejects_replayed_acceptance(fed_stack):
    """After a jti's ACCEPT has been consumed by the execution gate, the
    gate's idempotency key prevents a second governed payment: the same
    jti + fresh ack cannot mint a second bounded authorization. A fresh
    velocity-isolated agent keeps the decision a clean ALLOW."""
    ref = f"INV-RPL-EX-{uuid.uuid4().hex[:6]}"
    spawn_id = fed_stack.a.spawn_issuer_agent()
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id,
                                      ref, ttl_minutes=15, agent_id=spawn_id)
    wire = tok["wire_package"]
    assert fed_stack.b.receive_authority(wire)["verify_ok"] is True
    ack = fed_stack.b.sign_ack(tok["jti"], ORG_A, "ACCEPT", amount=AMOUNT)
    assert fed_stack.a.receive_ack(ack)["verify_ok"] is True
    # First execution: PAID (governed path on the issuer side).
    status1, body1 = fed_stack.a.execute_payment(tok["jti"], merchant="Global Supplier")
    assert status1 == 201 and body1.get("final_state") == "PAID", body1
    # Second attempt under the same jti: the bounded authorization is
    # single-use and the provider idempotency key is bound to it - the
    # gate surfaces the already-executed outcome, not a new payment.
    status2, body2 = fed_stack.a.execute_payment(tok["jti"], merchant="Global Supplier")
    assert (status2 == 201 and body2.get("already_executed") is True
            and body2.get("final_state") == "PAID"), \
        f"re-execution must not mint a new payment: {status2} {body2}"


def test_cross_org_token_reuse_refused(fresh_stack):
    """Another organization cannot reuse an authority jti: the execution
    gate only runs on the ISSUER side, and only for tokens it issued."""
    stack = fresh_stack
    # B tries to execute A's jti - B never issued the token.
    ref = f"INV-XORG-{uuid.uuid4().hex[:6]}"
    tok = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref, ttl_minutes=15)
    status, body = stack.b.execute_payment(tok["jti"], merchant="Global Supplier")
    assert status == 404, f"non-issuing deployment must not execute: {status} {body}"
