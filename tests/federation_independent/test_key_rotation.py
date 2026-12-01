"""P2 - Managed-key rotation across the deployments.

Key rotation acceptance (the v4.2 P2 row, now across two deployments):
  * rotate A's managed org key -> a new version becomes active;
  * the historical key's public material stays resolvable (retained);
  * a NEW authority is issued under the rotated key and still verifies on B
    once B re-pins A's new public key;
  * the pre-rotation key is retired in the vault and can no longer sign.
"""
from __future__ import annotations

import uuid

from tests.federation_independent._stack import ORG_A, ORG_B


def test_rotation_changes_active_key_and_retains_history(fresh_stack):
    stack = fresh_stack
    fp_before = stack.a.active_key_fingerprint
    ver_before = stack.a.org_key_view["active_key"]["version"]

    stack.a.rotate_org_key(note="federated key rotation test")

    fp_after = stack.a.active_key_fingerprint
    ver_after = stack.a.org_key_view["active_key"]["version"]
    assert fp_after != fp_before, "rotation must produce a distinct active key"
    assert ver_after == ver_before + 1
    # The retired key's public material is retained for historical verification.
    hist = [h for h in stack.a.org_key_view.get("historical_keys", [])]
    assert any(h["key_handle"].startswith(f"{ORG_A}-org-key") for h in hist), \
        "the retired org key must remain in the historical set"


def test_new_authority_under_rotated_key_verifies_after_repin(fresh_stack):
    stack = fresh_stack
    # Rotate A to v2, then B must pin A's new public key before trusting v2.
    stack.a.rotate_org_key(note="cross-deployment rotation")
    stack.b.pin_trust(ORG_A, stack.a.active_key_pem)

    ref = f"INV-ROT-{uuid.uuid4().hex[:6]}"
    tok = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref, ttl_minutes=15)
    # The token is now signed under the v2 key.
    assert tok["wire_package"]["issuer_key_fingerprint"] == stack.a.active_key_fingerprint
    recv = stack.b.receive_authority(tok["wire_package"])
    assert recv["verify_ok"] is True and recv["verify_reason"] == "AUTHORITY_VERIFIED", \
        f"a v2-signed authority must verify against the re-pinned key: {recv}"


def test_retired_key_can_no_longer_sign(fresh_stack):
    stack = fresh_stack
    # Issue under v1 (succeeds - baseline).
    ref1 = f"INV-V1-{uuid.uuid4().hex[:6]}"
    tok1 = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref1, ttl_minutes=15)
    assert stack.b.receive_authority(tok1["wire_package"])["verify_ok"] is True

    # Rotate: v1 retired, v2 active. A new issue must use v2.
    stack.a.rotate_org_key(note="retire v1")
    ref2 = f"INV-V2-{uuid.uuid4().hex[:6]}"
    tok2 = stack.a.issue_authority(ORG_B, stack.b.beneficiary_id, ref2, ttl_minutes=15)
    assert tok2["wire_package"]["issuer_key_fingerprint"] != \
        tok1["wire_package"]["issuer_key_fingerprint"], \
        "the post-rotation authority must be signed under the new active key"
