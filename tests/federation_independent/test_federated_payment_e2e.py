"""P5 - One end-to-end, sandbox-governed payment across two independent
deployments. This is the v4.3 "definition of done": two separately
administered Paari control planes complete a governed payment where

    A: AUTHORITY_VERIFIED -> B signs RECEIVER_ACCEPTED
      -> A executes -> PROVIDER_SUBMITTED -> PAID (A's own provider)
      -> B verifies the signed OUTCOME

The receipt sequence A returns to the operator is exactly
AUTHORITY_VERIFIED -> RECEIVER_ACCEPTED -> PROVIDER_SUBMITTED -> PAID.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B, MERCHANT
from tests.federation_independent._flow import run_paid_federation_payment


def test_end_to_end_paid_federation_payment(fed_stack):
    ev = run_paid_federation_payment(fed_stack)
    # The operator-visible receipt sequence.
    assert ev["execution"]["receipt_sequence"] == \
        ["AUTHORITY_VERIFIED", "RECEIVER_ACCEPTED", "PROVIDER_SUBMITTED", "PAID"], \
        ev["execution"]["receipt_sequence"]
    assert ev["execution"]["intent_decision"] == "allow"
    assert ev["execution"]["final_state"] == "PAID"
    assert ev["execution"]["settlement_source"] == "simulated"
    assert ev["provider_payment_id"], "the provider payment reference must be surfaced"
    # Independent evidence at BOTH ends, correlated by the same jti.
    assert ev["received"]["verify_reason"] == "AUTHORITY_VERIFIED"
    assert ev["ack_ingested"]["verify_reason"] == "ACKNOWLEDGEMENT_VERIFIED"
    outs = fed_stack.b.list_outcomes()
    matched = [o for o in outs if o["jti"] == ev["jti"] and o["final_state"] == "PAID"]
    assert matched and matched[0]["verify_ok"] is True


def test_receipt_claims_governance_evidence_not_settlement(fed_stack):
    """The claim boundary must be stated explicitly in the execution response:
    the receiver's acceptance never moved money; settlement happened on the
    issuer's governed path, and the outcome is correlation evidence only."""
    ev = run_paid_federation_payment(fed_stack)
    assert "acceptance" in ev["execution"]["claim_boundary"].lower()
    assert "outcome_wire_package" in ev["execution"]


def test_supplier_rejection_never_reaches_provider(fed_stack):
    """The P5 failure row: B signs a REJECT. A's execution gate must refuse
    to run the governed payment - no bounded authorization, no provider call,
    no PAID. The authority stays ISSUED (never acknowledged with ACCEPT)."""
    ref = f"INV-REJ-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id, ref, ttl_minutes=15)
    wire = tok["wire_package"]
    jti = tok["jti"]
    assert fed_stack.b.receive_authority(wire)["verify_ok"] is True
    rej = fed_stack.b.sign_reject(jti, ORG_A, reason="supplier policy: rejected invoice")
    ingested = fed_stack.a.receive_ack(rej)
    assert ingested["verify_ok"] is True and ingested["result"] == "REJECT"
    # The gate sees a REJECT (no verified ACCEPT), not an ACCEPT -> no execution.
    status, body = fed_stack.a.execute_payment(jti, merchant=MERCHANT)
    detail = str(body.get("detail", ""))
    assert status == 409 and "FEDERATION" in detail.upper() and "ACCEPT" in detail.upper(), \
        f"a REJECT must block execution: {status} {body}"
    # And B never receives a PAID outcome for this jti.
    assert all(o.get("final_state") != "PAID" for o in fed_stack.b.list_outcomes()
               if o["jti"] == jti)


def test_execution_gate_requires_ingested_accept(fed_stack):
    """Without B's ACCEPT ingested on A's side, the gate refuses to run -
    a signed authority token is evidence of permission, not a payment
    instruction. B must have verified + accepted before A executes."""
    ref = f"INV-NOACK-{uuid.uuid4().hex[:6]}"
    tok = fed_stack.a.issue_authority(ORG_B, fed_stack.b.beneficiary_id, ref, ttl_minutes=15)
    wire = tok["wire_package"]
    # B verifies it (independent verdict only - no payment executed).
    assert fed_stack.b.receive_authority(wire)["verify_ok"] is True
    # No acknowledgement ingested yet -> the gate must refuse.
    status, body = fed_stack.a.execute_payment(tok["jti"], merchant=MERCHANT)
    assert status == 409 and "FEDERATION_ACCEPTANCE_REQUIRED" in body.get("detail", ""), \
        f"the gate must require an ingested, verified ACCEPT: {status} {body}"
