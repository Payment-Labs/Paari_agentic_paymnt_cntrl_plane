"""Manual smoke test for the two-deployment harness. Not collected by pytest."""
import sys
import time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]   # project root (tests/federation_independent/_smoke.py)
for _p in (str(ROOT), str(ROOT / "sdk")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tests.federation_independent._stack import TwoDeploymentStack


def main() -> int:
    stack = TwoDeploymentStack()
    t0 = time.time()
    try:
        print("== booting two deployments ==")
        stack.boot()
        print(f"[ok] healthy in {time.time()-t0:.1f}s  a={stack.a.base_url} b={stack.b.base_url}")

        print("== onboarding ==")
        stack.onboard()
        print(f"[ok] a.agent={stack.a.agent_id} a.mandate={stack.a.mandate_id}")
        print(f"[ok] b.beneficiary={stack.b.beneficiary_id}")

        oob = stack.out_of_band_fingerprints()
        print("== cross-deployment trust (out-of-band fingerprint attestation) ==")
        # B's operator attests A's active key fingerprint via the offline channel
        a_pkg = stack.a.build_registration(
            target_org=stack.b.org, attested_fp=oob["a"], channel="scratchpad-1")
        r = stack.b.ingest_registration(a_pkg, oob["a"])
        print(f"[ingest a->b] {r.status_code}: {r.text[:200]}")
        assert r.status_code == 201, r.text
        # A pins B (bidirectional trust - issuer needs it for ack + outcome verify)
        b_pkg = stack.b.build_registration(
            target_org=stack.a.org, attested_fp=oob["b"], channel="scratchpad-1")
        r = stack.a.ingest_registration(b_pkg, oob["b"])
        print(f"[ingest b->a] {r.status_code}: {r.text[:200]}")
        assert r.status_code == 201, r.text

        print("== P4 - authority exchange ==")
        ref = f"INV-{int(time.time()) % 100000}"
        tok = stack.a.issue_authority(
            receiver_org=stack.b.org,
            beneficiary_id=stack.b.beneficiary_id,
            ref=ref,
        )
        jti = tok["jti"]
        print(f"[ok] a issued jti={jti} wire_payload_keys={sorted(tok['wire_package']['payload'].keys())[:5]}...")

        recv = stack.b.receive_authority(tok["wire_package"])
        print(f"[ok] b received: verify_ok={recv['verify_ok']} reason={recv['verify_reason']}")
        assert recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED", recv

        print("== P4 - signed acknowledgement ==")
        ack = stack.b.sign_ack(
            jti=jti, issuer_org=stack.a.org, result="ACCEPT",
            amount=185000, token_digest=tok["wire_package"].get("payload_digest", ""),
            verify_reason="AUTHORITY_VERIFIED")
        print(f"[ok] b signed ACCEPT jti={ack['jti']}")
        got = stack.a.receive_ack(ack)
        print(f"[ok] a ingested ack: verify_ok={got['verify_ok']} reason={got['verify_reason']} result={got['result']}")
        assert got["verify_ok"] is True and got["result"] == "ACCEPT"

        print("== P5 - gated execution (issuer side) ==")
        status, body = stack.a.execute_payment(jti, merchant="Global Supplier")
        print(f"[execute] status={status}")
        print(f"[execute] body keys: {list(body.keys())[:12]}")
        print(f"[execute] final_state={body.get('final_state')} provider_payment_id={body.get('provider_payment_id')}")
        assert status == 201, body
        assert body.get("final_state") == "PAID"

        print("== P5 - signed outcome to receiver ==")
        outcome = body["outcome_wire_package"]
        got2 = stack.b.receive_outcome(outcome)
        print(f"[ok] b received outcome: verify_ok={got2['verify_ok']} reason={got2['verify_reason']} final_state={got2.get('final_state')}")
        assert got2["verify_ok"] is True and got2["final_state"] == "PAID"

        print("\n== replay guard ==")
        r2 = stack.b.ingest_registration(a_pkg, oob["a"])
        print(f"[registration replay] {r2.status_code}: {r2.text[:160]}")
        try:
            replay_detail = r2.json().get("detail", "")
        except (ValueError, json.JSONDecodeError):
            replay_detail = r2.text
        refused = r2.status_code in {409, 422} and ("replay" in str(replay_detail).lower()
                                                     or "already ingested" in str(replay_detail).lower())
        assert refused, f"registration replay was NOT refused: {r2.status_code} {replay_detail[:160]}"

        # Authority replay on B: re-send the same wire package -> REPLAYED verdict.
        recv2 = stack.b.receive_authority(tok["wire_package"])
        print(f"[authority replay] status={recv2['status']} reason={recv2['verify_reason']}")
        assert recv2["status"] == "REPLAYED" and recv2["verify_reason"] == "AUTHORITY_REPLAYED", recv2

        print("\n== dual-org audit trail ==")
        b_auths = stack.b.list_received_authorities()
        b_outs = stack.b.list_outcomes()
        print(f"[ok] b.received_authorities={len(b_auths)} b.outcomes={len(b_outs)}")
        assert any(x["jti"] == jti for x in b_auths)
        assert any(x["jti"] == jti and x["final_state"] == "PAID" for x in b_outs)

        print(f"\n=== SMOKE GREEN in {time.time()-t0:.1f}s ===")
        return 0
    except Exception as exc:
        import traceback
        traceback.print_exc()
        print(f"\n=== SMOKE RED: {exc!r} ===")
        return 1
    finally:
        stack.close()


if __name__ == "__main__":
    sys.exit(main())
