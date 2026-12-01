"""P6 - Dual-organization independent audit verification.

The critical v4.3 database design change: with separate deployments, each
organization stores its OWN issued + received records and correlates with
the counterparty ONLY via jti + payload digest + public-key fingerprint.
This file proves both directions by reading each deployment's own database
file (read-only) after one complete paid federated transaction.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from tests.federation_independent._stack import ORG_A, ORG_B
from tests.federation_independent._flow import run_paid_federation_payment


def _read_rows(db_path: Path, query: str, params: tuple = ()) -> list:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return conn.execute(query, params).fetchall()
    finally:
        conn.close()


def test_each_deployment_holds_its_own_audit_rows(fed_stack):
    ev = run_paid_federation_payment(fed_stack)
    jti = ev["jti"]
    a_db, b_db = fed_stack.a.db_path, fed_stack.b.db_path

    # --- Issuer side (A's own database) --------------------------------
    issued = _read_rows(
        a_db, "SELECT jti, issuer_org_id, receiver_org_id, status "
              "FROM federation_authority_tokens WHERE jti=?", (jti,))
    assert len(issued) == 1 and issued[0][0] == jti, \
        "A's DB must hold its own issued authority row"
    ingested_acks = _read_rows(
        a_db, "SELECT jti, result, verify_ok FROM federation_received_acknowledgements "
              "WHERE jti=?", (jti,))
    assert ingested_acks and all(r[2] == 1 for r in ingested_acks) \
        and any(r[1] == "ACCEPT" for r in ingested_acks), \
        "A's DB must hold the verified receiver ACCEPT row"
    a_audit = [k for (k,) in _read_rows(
        a_db, "SELECT kind FROM audit_events WHERE transaction_id=?",
        (f"federation:{jti}",))]
    assert "federation_payment_executed" in a_audit, \
        f"A's audit chain must record the execution: {a_audit}"

    # --- Receiver side (B's own database) ------------------------------
    received = _read_rows(
        b_db, "SELECT jti, verify_ok, verify_reason FROM federation_received_authorities "
              "WHERE jti=?", (jti,))
    assert received and received[0][1] == 1 and received[0][2] == "AUTHORITY_VERIFIED", \
        "B's DB must hold its own verified-authority verdict"
    b_acks = _read_rows(
        b_db, "SELECT token_jti, result, receiver_key_fingerprint "
              "FROM federation_acknowledgements WHERE token_jti=?", (jti,))
    assert b_acks and b_acks[0][1] == "ACCEPT" and \
        b_acks[0][2] == fed_stack.b.active_key_fingerprint, \
        "B's DB must hold B's OWN signed ACCEPT under B's managed key"
    outcome_rows = _read_rows(
        b_db, "SELECT jti, payload, verify_ok FROM federation_outcome_notifications "
              "WHERE jti=?", (jti,))
    assert outcome_rows and outcome_rows[0][2] == 1, \
        "B's DB must hold the independently verified outcome"
    import json as _json
    outcome_payload = _json.loads(outcome_rows[0][1])
    assert outcome_payload.get("final_state") == "PAID", \
        "B's outcome record must show the PAID final state"
    b_audit = [k for (k,) in _read_rows(
        b_db, "SELECT kind FROM audit_events WHERE transaction_id=?",
        (f"federation:{jti}",))]
    assert "federation_outcome_received" in b_audit, \
        f"B's audit chain must record the outcome: {b_audit}"


def test_no_cross_database_writes(fed_stack):
    """After a paid transaction, A's database contains no rows B wrote,
    and B's database contains no issuer-side rows A wrote. Correlation is
    jti + digest + fingerprint only - not shared tables."""
    ev = run_paid_federation_payment(fed_stack)
    jti = ev["jti"]
    a_db, b_db = fed_stack.a.db_path, fed_stack.b.db_path

    # B must have received-authority + outcome rows but NOT issuer rows.
    assert _read_rows(b_db, "SELECT 1 FROM federation_authority_tokens "
                            "WHERE jti=?", (jti,)) == [], \
        "B's DB must not hold A's issuer-side token row"
    assert _read_rows(b_db, "SELECT 1 FROM federation_received_acknowledgements "
                            "WHERE jti=?", (jti,)) == [], \
        "ingested-ACK rows live on the ISSUER's DB, not the receiver's"

    # A must have issued + ingested rows but NOT receiver-side rows.
    assert _read_rows(a_db, "SELECT 1 FROM federation_received_authorities "
                            "WHERE jti=?", (jti,)) == [], \
        "A's DB must not hold B's received-authority verdict row"
    assert _read_rows(a_db, "SELECT 1 FROM federation_outcome_notifications "
                            "WHERE jti=?", (jti,)) == [], \
        "outcome-notification rows live on the RECEIVER's DB"
    assert _read_rows(a_db, "SELECT 1 FROM federation_acknowledgements "
                            "WHERE token_jti=?", (jti,)) == [], \
        "signed-ACK rows live on B's DB (the signer's own record)"


def test_trust_registries_are_independently_maintained(fed_stack):
    """Each deployment pins its counterparty's key in ITS OWN trust
    registry; neither deployment's registry is reachable from the other."""
    a_db, b_db = fed_stack.a.db_path, fed_stack.b.db_path
    a_pins = _read_rows(
        a_db, "SELECT pinned_org_id, pinned_key_fingerprint, status "
              "FROM federation_trust_anchors")
    b_pins = _read_rows(
        b_db, "SELECT pinned_org_id, pinned_key_fingerprint, status "
              "FROM federation_trust_anchors")
    assert any(p[0] == ORG_B and p[2] == "ACTIVE" for p in a_pins), \
        "A must pin B in A's own trust registry"
    assert any(p[0] == ORG_A and p[2] == "ACTIVE" for p in b_pins), \
        "B must pin A in B's own trust registry"
    # The pinned fingerprints match the out-of-band attested keys:
    assert any(p[0] == ORG_B and p[1] == fed_stack.b.active_key_fingerprint
               for p in a_pins)
    assert any(p[0] == ORG_A and p[1] == fed_stack.a.active_key_fingerprint
               for p in b_pins)


def test_audit_chains_are_hash_linked_per_deployment(fed_stack):
    """Each organization's hash-chained audit trail is independently
    verifiable - tampering one row breaks only that organization's chain."""
    ev = run_paid_federation_payment(fed_stack)
    jti = ev["jti"]
    for dep in (fed_stack.a, fed_stack.b):
        rows = _read_rows(
            dep.db_path,
            "SELECT event_hash, prev_hash FROM audit_events "
            "WHERE transaction_id=? ORDER BY id", (f"federation:{jti}",))
        assert len(rows) >= 2, f"{dep.tag} audit chain must be multi-row: {rows}"
        # Verify the hash linkage (v2 includes prev_hash in the event hash
        # inputs; at minimum prev_hash must equal the prior row's event_hash).
        for prev, cur in zip(rows, rows[1:]):
            assert cur[1] == prev[0], \
                f"{dep.tag} audit chain broken: prev_hash mismatch"
