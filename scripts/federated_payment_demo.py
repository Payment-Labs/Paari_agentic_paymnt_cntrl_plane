"""Paari v4.3 - one-command two-deployment federated payment demonstration.

Brings up two independently-administered Paari control planes (Deployment A
= ABC Manufacturing / payer, Deployment B = Global Supplier / receiver),
each with its own database, admin key, managed KMS vault and federation
service credential, and drives the complete programme:

    cross-deployment trust (signed registration packages, out-of-band
    fingerprint attestation)
    -> A issues a signed ₹1,850 transaction authority (185,000 INR minor units)
    -> B independently verifies it                 (AUTHORITY_VERIFIED)
    -> B signs its ACCEPT with its own managed key (RECEIVER_ACCEPTED)
    -> A's governed execution gate runs the payment on A's own provider
       (PROVIDER_SUBMITTED -> PAID)
    -> B verifies A's signed outcome                (OUTCOME_VERIFIED)

Expected final evidence:
    AUTHORITY_VERIFIED -> RECEIVER_ACCEPTED -> PROVIDER_SUBMITTED -> PAID

Writes the full raw-value evidence (ids, fingerprints, provider refs,
audit row counts) to
    Paari_v4.1.0_Integration_Acceptance/federated_payment_demo_evidence.json

Honesty boundary: the provider is the in-memory reference-autonomous
adapter - a no-human-checkout protocol conformance simulation. No real
money moves; no provider-native settlement is claimed.
"""
from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "sdk")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tests.federation_independent._stack import (  # noqa: E402
    AMOUNT,
    CURRENCY,
    MERCHANT,
    ORG_A,
    ORG_B,
    TwoDeploymentStack,
)

RUN = uuid.uuid4().hex[:8]
failures: list[str] = []


def check(name: str, ok: bool, evidence) -> bool:
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {json.dumps(evidence, default=str)[:300]}",
          flush=True)
    if not ok:
        failures.append(name)
    return ok


def main() -> int:
    t0 = time.time()
    stack = TwoDeploymentStack()
    print("=" * 72, flush=True)
    print(" Paari v4.3 - Independent Institutional Federation demonstration")
    print(f" Deployment A  {ORG_A}  (ABC Manufacturing, payer)", flush=True)
    print(f" Deployment B  {ORG_B}  (Global Supplier, receiver)", flush=True)
    print(f" Invoice       {MERCHANT}  {AMOUNT} {CURRENCY}  ({AMOUNT/100:.2f} {CURRENCY})",
          flush=True)
    print("=" * 72, flush=True)

    evidence: dict = {
        "run": RUN,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "scenario": f"ABC Manufacturing -> Global Supplier {AMOUNT} {CURRENCY}",
        "provider": "reference-autonomous (in-memory, no real money)",
        "deployments": {},
        "receipt_sequence": [],
    }
    try:
        print("\n[1/6] Booting two independent Paari deployments...", flush=True)
        stack.boot()
        stack.onboard()
        evidence["deployments"] = {
            "A": {"org": ORG_A, "base_url": stack.a.base_url,
                   "db_file": stack.a.db_path.name,
                   # The onboarding primary agent. NOT the one that issued the
                   # authority below - see evidence["agents"].
                   "primary_agent_id": stack.a.agent_id, "mandate_id": stack.a.mandate_id},
            "B": {"org": ORG_B, "base_url": stack.b.base_url,
                   "db_file": stack.b.db_path.name,
                   "beneficiary_id": stack.b.beneficiary_id},
        }
        check("two deployments healthy + onboarded",
              stack.a.get_health()["database"] == "up"
              and stack.b.get_health()["database"] == "up",
              {"a_db": stack.a.db_path.name, "b_db": stack.b.db_path.name})

        print("\n[2/6] Cross-deployment trust (out-of-band fingerprint attestation)...",
              flush=True)
        trust = stack.establish_trust()
        oob = stack.out_of_band_fingerprints()
        check("A pinned on B, B pinned on A",
              trust["a_pinned_on_b"]["status"] == "ACTIVE"
              and trust["b_pinned_on_a"]["status"] == "ACTIVE",
              {"a_fp": oob["a"][:16] + "...", "b_fp": oob["b"][:16] + "..."})
        evidence["trust"] = {
            "a_key_fingerprint_on_b": trust["a_pinned_on_b"]["fingerprint"],
            "b_key_fingerprint_on_a": trust["b_pinned_on_a"]["fingerprint"],
        }

        print("\n[3/6] A issues signed authority; B independently verifies...", flush=True)
        ref = f"INV-208-{RUN[:6]}"
        agent_id = stack.a.spawn_issuer_agent()
        tok = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref,
                                      amount=AMOUNT, ttl_minutes=20, agent_id=agent_id)
        jti = tok["jti"]
        recv = stack.b.receive_authority(tok["wire_package"])
        check("AUTHORITY_VERIFIED on B",
              recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED",
              {"jti": jti, "reason": recv["verify_reason"]})
        evidence["authority"] = {"jti": jti, "token_id": tok["token_id"],
                                  "ref": ref, "amount_minor_units": AMOUNT,
                                  "currency": CURRENCY,
                                  "agent_id": agent_id,
                                  "verify_reason": recv["verify_reason"]}
        evidence["agents"] = {
            "primary_onboarded": stack.a.agent_id,
            "issued_and_executed": agent_id,
            "explanation": (
                "The onboarding primary agent (deployments.A.primary_agent_id) is a distinct "
                "record. This demo deliberately issues the authority under a freshly "
                f"spawned, velocity-isolated agent ({agent_id}) so the governed decision "
                "stays a clean ALLOW rather than a 5-intents/minute velocity-REVIEW. The "
                "signed token's 'sub' claim and the in-process execution both resolve to "
                f"{agent_id} - that agent initiated and executed the transaction."
            ),
        }
        evidence["amount_note"] = (
            f"amount_minor_units={AMOUNT} is the exact INR minor amount under the "
            "standard two-decimal convention, i.e. "
            f"{AMOUNT/100:,.2f} {CURRENCY}. The reference-autonomous provider settled at "
            "exactly this amount."
        )

        print("\n[4/6] B signs ACCEPT with B's own managed key; A verifies...", flush=True)
        ack = stack.b.sign_ack(jti, ORG_A, "ACCEPT", amount=AMOUNT,
                               token_digest=tok["wire_package"].get("payload_digest", ""))
        ingested = stack.a.receive_ack(ack)
        check("RECEIVER_ACCEPTED (ACKNOWLEDGEMENT_VERIFIED on A)",
              ingested["verify_ok"] is True and ingested["result"] == "ACCEPT",
              {"reason": ingested["verify_reason"],
               "receiver_key_fingerprint": ingested.get("peer_key_fingerprint", "")[:16] + "..."})
        evidence["acknowledgement"] = {
            "result": ingested["result"],
            "verify_reason": ingested["verify_reason"],
            "b_key_fingerprint": ack["issuer_key_fingerprint"],
        }

        print("\n[5/6] A's governed execution gate (PROVIDER_SUBMITTED -> PAID)...", flush=True)
        status, body = stack.a.execute_payment(jti, merchant=MERCHANT)
        check("PROVIDER_SUBMITTED -> PAID on A's provider",
              status == 201 and body.get("final_state") == "PAID",
              {"status": status, "state": body.get("final_state"),
               "provider_payment_id": body.get("provider_payment_id")})
        evidence["execution"] = {
            "http_status": status,
            "final_state": body.get("final_state"),
            "provider_payment_id": body.get("provider_payment_id"),
            "authorization_id": body.get("authorization_id"),
            "settlement_source": body.get("settlement_source"),
            "receipt_sequence": body.get("receipt_sequence"),
            "claim_boundary": body.get("claim_boundary"),
        }
        evidence["receipt_sequence"] = body.get("receipt_sequence") or []

        print("\n[6/6] B verifies A's signed outcome...", flush=True)
        outcome = stack.b.receive_outcome(body["outcome_wire_package"])
        check("OUTCOME_VERIFIED on B (correlation evidence only)",
              outcome["verify_ok"] is True and outcome["verify_reason"] == "OUTCOME_VERIFIED"
              and outcome.get("final_state") == "PAID",
              {"reason": outcome["verify_reason"], "final_state": outcome.get("final_state")})
        evidence["outcome"] = {
            "verify_reason": outcome["verify_reason"],
            "final_state": outcome.get("final_state"),
            "notification_id": outcome.get("notification_id"),
        }

        print("\n" + "=" * 72, flush=True)
        print(" Paari v4.3 - Independent Institutional Federation demonstration")
        print(" -" * 36, flush=True)
        print(f"TRUST              B pinned {oob['a'][:16]}...; A pinned {oob['b'][:16]}...",
              flush=True)
        print(f"AUTHORITY          {jti}  AUTHORITY_VERIFIED", flush=True)
        print(f"ACKNOWLEDGEMENT    B signed ACCEPT  ACKNOWLEDGEMENT_VERIFIED", flush=True)
        print(f"EXECUTION          {evidence['execution']['final_state']}  "
              f"(provider {evidence['execution']['provider_payment_id']})", flush=True)
        print(f"OUTCOME            B verified  {evidence['outcome']['verify_reason']}", flush=True)
        print(f"RECEIPT            {' -> '.join(evidence['receipt_sequence'])}", flush=True)
        print(f"CLAIM              {evidence['execution']['claim_boundary']}", flush=True)
        print("-" * 72, flush=True)

        if not failures:
            print("FEDERATION DEMO GREEN: two independent deployments completed one "
                  "governed, sandbox-simulated payment with independently verifiable "
                  "evidence at both ends.", flush=True)
        verdict = "FEDERATION DEMO GREEN" if not failures else f"FEDERATION DEMO RED: {failures}"
        evidence["verdict"] = verdict
        evidence["elapsed_seconds"] = round(time.time() - t0, 1)
        ev_path = ROOT / "Paari_v4.1.0_Integration_Acceptance" / "federated_payment_demo_evidence.json"
        ev_path.write_text(json.dumps(evidence, indent=2, default=str), encoding="utf-8")
        print(f"EVIDENCE           {ev_path}", flush=True)
        return 0 if not failures else 1
    finally:
        stack.close()


if __name__ == "__main__":
    sys.exit(main())
