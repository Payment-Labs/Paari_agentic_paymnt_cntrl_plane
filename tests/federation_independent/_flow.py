"""Reusable federated payment flows for the acceptance suite.

``run_paid_federation_payment`` drives one complete cross-deployment payment:
A issues a signed authority, B independently verifies + signs ACCEPT, A ingests
the ACCEPT and runs the governed execution gate (PAID on A's own provider), and
A signs the outcome which B independently verifies. Returns the full evidence
so tests can assert on jti correlation, provider ids, and per-org verdicts.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B, MERCHANT


def run_paid_federation_payment(stack, *, ref: str | None = None,
                                amount: int = 185000,
                                merchant: str = MERCHANT,
                                execute: bool = True,
                                fresh_agent: bool = True,
                                ) -> dict:
    ref = ref or f"INV-FED-{uuid.uuid4().hex[:8]}"
    # A fresh velocity-isolated issuer agent keeps each execution under the
    # 5-intents/minute per-agent cap so the governance decision is a clean
    # ALLOW, not a velocity-REVIEW.
    agent_id = stack.a.spawn_issuer_agent() if fresh_agent else None
    tok = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref,
                                   amount=amount, ttl_minutes=20, agent_id=agent_id)
    wire = tok["wire_package"]
    jti = tok["jti"]
    recv = stack.b.receive_authority(wire)
    assert recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED", \
        f"receiver must independently verify the authority: {recv}"

    ack = stack.b.sign_ack(jti, ORG_A, "ACCEPT", amount=amount,
                           token_digest=wire.get("payload_digest", ""))
    ingested_ack = stack.a.receive_ack(ack)
    assert ingested_ack["verify_ok"] is True and ingested_ack["result"] == "ACCEPT", \
        f"issuer must verify the receiver's signed ACCEPT: {ingested_ack}"

    outcome_body: dict | None = None
    if execute:
        status, body = stack.a.execute_payment(jti, merchant=merchant)
        assert status == 201 and body.get("final_state") == "PAID", \
            f"governed execution must settle PAID on the issuer side: {status} {body}"
        outcome_body = body
        out = stack.b.receive_outcome(body["outcome_wire_package"])
        assert out["verify_ok"] is True and out["verify_reason"] == "OUTCOME_VERIFIED", \
            f"receiver must verify the signed outcome: {out}"

    return {
        "ref": ref,
        "jti": jti,
        "agent_id": agent_id or stack.a.agent_id,
        "issuer_fingerprint": stack.a.active_key_fingerprint,
        "receiver_fingerprint": stack.b.active_key_fingerprint,
        "authority_token_id": tok["token_id"],
        "issuer": stack.a,
        "receiver": stack.b,
        "received": recv,
        "ack_ingested": ingested_ack,
        "execution": outcome_body,
        "provider_payment_id": (outcome_body or {}).get("provider_payment_id"),
        "already_executed": (outcome_body or {}).get("already_executed") is True,
    }
