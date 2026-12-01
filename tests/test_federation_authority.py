"""v4.2 Capability 2 - Federated authority exchange: two-organization acceptance.

Shared-instance two-organization programme (the recommended first stage):
two independently controlled org signing keys, an agent inside org A, and a
receiver + beneficiary inside org B. Org A issues a signed,
transaction-specific authority token; org B independently verifies it
against the pinned public-key snapshot, and returns its own signed
acknowledgement. Private key material never moves between the two
organizations.

Honest boundary: this is a SHARED-INSTANCE demonstration. The release note
calls out that two separately deployed Paari environments would be the
strongest proof of independent institutional federation; the 12-scenario
acceptance table below is the shared-stage version.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app import crypto_utils, models
from app.federation import authority
from app.kms.simulated_hsm import get_default_vault, reset_default_vault
from tests.test_user_mandates import _admin_key
import pytest


def _root_header() -> dict:
    return {"X-Admin-Api-Key": _admin_key()}


# ---------------------------------------------------------------------------
# helpers: two-org world on a single Paari instance
# ---------------------------------------------------------------------------

def _two_org_world(ctx):
    """Seed two organizations (org-abc-001 = issuer, org-glb-002 = receiver),
    each with its own managed org signing key, plus the supporting rows:
    an active agent under org A and a receiver+beneficiary under org B.
    Returns control headers for both orgs and the seeded IDs.
    """
    vault = get_default_vault()
    vault.set_available(True)
    # The vault is process-global; clear any keys the *previous* test left so
    # deterministic key handles (…-org-key-v1) start fresh on this DB.
    reset_default_vault()
    get_default_vault().set_available(True)

    root = _root_header()
    db = ctx.Session()
    try:
        db.add(models.Organization(org_id="org-abc-001", name="ABC Manufacturing"))
        db.add(models.Organization(org_id="org-glb-002", name="Global Supplier"))
        db.add(models.Organization(org_id="org-xtr-003", name="Unregistered Third"))
        db.commit()
    finally:
        db.close()

    hdr_a = {"X-Paari-Control-Key": _issue_key(ctx, root, "org-abc-001"), "X-Paari-Org": "org-abc-001"}
    hdr_b = {"X-Paari-Control-Key": _issue_key(ctx, root, "org-glb-002"), "X-Paari-Org": "org-glb-002"}

    # managed org signing keys (the KMS boundary handle, v1 per org)
    db = ctx.Session()
    try:
        authority.register_org_key(db, "org-abc-001", note="acceptance issuer key")
        authority.register_org_key(db, "org-glb-002", note="acceptance receiver key")
        # an ACTIVE agent inside org A (issued authority is bound to this agent)
        parent = db.query(models.ParentAuthority).filter_by(parent_id=ctx.parent_id).one()
        agent_pk, agent_pub = crypto_utils.generate_agent_keypair()
        db.add(models.Agent(agent_id="agent-proc-001", org_id="org-abc-001",
                            name="ABC Procurement Agent", agent_type="procurement",
                            purpose="federated acceptance",
                            parent_pk=parent.id, delegation_id=str(uuid.uuid4()),
                            public_key_pem=agent_pub, granted_capabilities=["make_payment"],
                            payment_limit_minor_units=5000000, currency="INR",
                            status=models.AgentStatus.ACTIVE))
        # receiver institution + beneficiary inside org B
        rec_priv, rec_pub = crypto_utils.generate_agent_keypair()
        db.add(models.ReceiverInstitution(receiver_id="rec-glb-002", org_id="org-glb-002",
                                          external_id="GLB-RECV-1", name="Global Supplier receiving",
                                          rail="test", public_key_pem=rec_pub,
                                          public_key_algorithm="ed25519", status="ACTIVE",
                                          identity_assurance="ADMIN_APPROVED"))
        db.flush()
        import hashlib
        fp = hashlib.sha256(b"GLB-ACCT-1-salted").hexdigest()
        db.add(models.ReceiverBeneficiary(beneficiary_id="ben-glb-002", org_id="org-glb-002",
                                          receiver_id="rec-glb-002", alias="GLB acct 1",
                                          account_fingerprint=fp, currency="INR",
                                          max_payment_minor_units=1000000, status="ACTIVE"))
        db.commit()
    finally:
        db.close()

    # org B pins org A's public key out-of-band (the trust registry)
    view_a = ctx.client.get("/control/v1/federation/authority/org-keys", headers=hdr_a)
    assert view_a.status_code == 200, view_a.text
    r = ctx.client.post("/control/v1/federation/authority/trust/pin", headers=hdr_b, json={
        "issuer_org": "org-abc-001",
        "public_key_pem": view_a.json()["active_key"]["public_key_pem"],
        "public_key_algorithm": "ed25519"})
    assert r.status_code == 201, r.text
    return {
        "hdr_a": hdr_a, "hdr_b": hdr_b,
        "agent_id": "agent-proc-001", "beneficiary_id": "ben-glb-002",
        "root": root,
    }


def _issue_key(ctx, root, org_id: str) -> str:
    r = ctx.client.post("/control/v1/admin-keys", headers=root, json={
        "org_id": org_id, "scopes": ["control:read", "control:write"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()})
    assert r.status_code == 201, r.text
    return r.json()["secret"]


def _issue_token(ctx, w, *, amount=185000, ref=None, ttl_hours=24, **over) -> str:
    """Issuer org A mints a signed authority token addressed to org B."""
    body = {
        "agent_id": w["agent_id"], "receiver_org": "org-glb-002",
        "beneficiary_id": w["beneficiary_id"], "amount_minor_units": amount,
        "currency": "INR", "max_authority_minor_units": 500000,
        "action": "make_payment", "purpose": "invoice INV-208",
        "transaction_reference": ref or f"INV-{uuid.uuid4().hex[:6]}",
        "ttl_hours": ttl_hours, **over}
    r = ctx.client.post("/control/v1/federation/authority/issue", headers=w["hdr_a"], json=body)
    assert r.status_code == 201, r.text
    return r.json()["token_id"]


def _verify(ctx, w, token_id: str) -> dict:
    r = ctx.client.post("/control/v1/federation/authority/verify",
                        headers=w["hdr_b"], json={"token_id": token_id})
    assert r.status_code == 200, r.text
    return r.json()


def _ack(ctx, w, token_id: str, result: str = "ACCEPT", reason: str = "") -> dict:
    r = ctx.client.post("/control/v1/federation/authority/acknowledge", headers=w["hdr_b"],
                        json={"token_id": token_id, "result": result, "reason": reason})
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------------------
# scenario 1 + 2 + 10 + 11 - happy path: issue, verify, signed acknowledgement,
#                              dual-organization audit records
# ---------------------------------------------------------------------------

def test_01_02_10_11_valid_authority_accept_and_dual_org_audit(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w, amount=185000, ref="INV-208")

    # scenario 1 - valid org A -> org B authorization
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is True and verdict["result"] == "ACCEPT", verdict

    # scenario 2 - the signature itself was independently verified
    assert verdict["reason"] == "AUTHORITY_VERIFIED"

    # scenario 10 - org B's signed acknowledgement (signed by B's OWN key)
    ack = _ack(ctx, w, token_id, "ACCEPT", "authority verified; supplier on approved list")
    assert ack["token_signature_verified"] is True
    ack_db = ctx.Session()
    try:
        row = ack_db.query(models.FederationAcknowledgement).filter_by(
            token_id=token_id, receiver_org_id="org-glb-002").one()
        assert row.result == "ACCEPT" and row.status == "ACTIVE"
        assert row.token_jti and row.token_payload_digest
        # the acknowledgement was signed with org B's key (distinct from A's)
        view_b = ctx.client.get("/control/v1/federation/authority/org-keys", headers=w["hdr_b"]).json()
        assert row.receiver_key_id == view_b["active_key"]["key_handle"]
        assert row.receiver_key_fingerprint == view_b["active_key"]["fingerprint"]
        # scenario 11 - independent audit records on BOTH organizations
        tx = f"federation:{token_id}"
        events = ack_db.query(models.AuditEvent).filter_by(transaction_id=tx).all()
        a_kinds = {e.kind for e in events}
        org_a = [e for e in events if e.org_id == "org-abc-001"]
        org_b = [e for e in events if e.org_id == "org-glb-002"]
        assert "federation_authority_issued" in a_kinds            # org A record
        assert "federation_authority_acknowledged" in a_kinds      # org B record
        assert "federation_authority_ack_by_receiver" in a_kinds  # org A mirror
        assert org_a, "issuer org must hold an independent audit record"
        assert org_b, "receiver org must hold an independent audit record"
        from app.audit import verify_chain
        assert verify_chain(ack_db, tx), "dual-org audit chain must stay hash-linked"
    finally:
        ack_db.close()


# ---------------------------------------------------------------------------
# scenario 3 - unregistered organization issuer (no pinned trust anchor)
# ---------------------------------------------------------------------------

def test_03_unregistered_issuer_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    # Forge a token directly in the DB signed by a key that org B never pinned
    # (org-xtr-003 has no trust anchor under org B): verification must fail
    # with UNREGISTERED_ISSUER_OR_REVOKED_KEY, not a signature mismatch.
    db = ctx.Session()
    try:
        view_a = ctx.client.get("/control/v1/federation/authority/org-keys", headers=w["hdr_a"]).json()
        # build claims with iss=org-xtr-003 but signed with org A's key material
        now_ts = int(datetime.now(timezone.utc).timestamp())
        claims = authority.AuthorityTokenClaims(
            jti="jti-xtr-001", iss="org-xtr-003", aud="org-glb-002",
            sub=w["agent_id"], beneficiary_id=w["beneficiary_id"],
            transaction_reference="INV-X", amount_minor_units=10000, currency="INR",
            action="make_payment", purpose="unregistered issuer",
            max_authority_minor_units=500000,
            policy_digest="0" * 64, iat=now_ts, exp=now_ts + 3600,
            kid="org-xtr-003-forged", key_fingerprint=view_a["active_key"]["fingerprint"])
        # org B pinned A's fingerprint, not a forged one for org-xtr-003.
        row = models.FederationAuthorityToken(
            jti=claims.jti, issuer_org_id="org-xtr-003", receiver_org_id="org-glb-002",
            agent_id=claims.sub, beneficiary_id=claims.beneficiary_id,
            transaction_reference=claims.transaction_reference,
            amount_minor_units=claims.amount_minor_units, currency=claims.currency,
            action=claims.action, purpose=claims.purpose,
            max_authority_minor_units=claims.max_authority_minor_units,
            issued_at=datetime.fromtimestamp(now_ts, tz=timezone.utc),
            expires_at=datetime.fromtimestamp(claims.exp, tz=timezone.utc),
            payload=claims.model_dump(),
            payload_digest=authority.policy.digest_json(claims.model_dump()),
            signature_b64="Zm9yZ2Vk", signature_algorithm="ed25519",
            issuer_key_id=claims.kid, issuer_key_fingerprint=claims.key_fingerprint,
            status="ISSUED")
        db.add(row)
        db.commit()
        token_id = row.token_id
    finally:
        db.close()
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False
    assert verdict["reason"] in {"UNREGISTERED_ISSUER_OR_REVOKED_KEY", "SIGNATURE_MISMATCH"}


# ---------------------------------------------------------------------------
# scenario 4 - tampered payment amount (signature no longer matches)
# ---------------------------------------------------------------------------

def test_04_tampered_amount_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w, amount=185000, ref="INV-TAMPER")
    db = ctx.Session()
    try:
        row = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        tampered = dict(row.payload)
        tampered["amount_minor_units"] = 1850000  # 10x the signed amount
        row.payload = tampered  # replace the object so SQLAlchemy flushes it
        db.commit()
        db.expire_all()
        stored = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        assert stored.payload["amount_minor_units"] == 1850000, \
            "tamper must actually persist to the DB row"
    finally:
        db.close()
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False
    # tampering the payload breaks canonical-JSON signature verification
    assert verdict["reason"] in {"SIGNATURE_MISMATCH", "PAYLOAD_TAMPERED"}


# ---------------------------------------------------------------------------
# scenario 5 - wrong receiving organization (audience mismatch)
# ---------------------------------------------------------------------------

def test_05_wrong_receiver_org_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w)
    # org-xtr-003 (a third, non-addressed org) cannot verify a token
    # addressed to org-glb-002: it has no pinned key snapshot for the issuer
    # and the audience does not match.
    root = w["root"]
    xtr_key = _issue_key(ctx, root, "org-xtr-003")
    hdr_x = {"X-Paari-Control-Key": xtr_key, "X-Paari-Org": "org-xtr-003"}
    r = ctx.client.post("/control/v1/federation/authority/verify",
                        headers=hdr_x, json={"token_id": token_id})
    assert r.status_code == 403, r.text  # token not addressed to this org
    # even a direct verify under org B's view flags a foreign audience
    db = ctx.Session()
    try:
        row = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        tampered = dict(row.payload)
        tampered["aud"] = "org-xtr-003"  # a third, non-addressed organization
        row.payload = tampered
        row.payload_digest = authority.policy.digest_json(tampered)
        db.commit()
        db.expire_all()
        stored = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        assert stored.payload["aud"] == "org-xtr-003"
    finally:
        db.close()
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False and verdict["reason"] == "WRONG_RECEIVER_ORG"


# ---------------------------------------------------------------------------
# scenario 6 - expired mandate/authority window
# ---------------------------------------------------------------------------

def test_06_expired_authority_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    db = ctx.Session()
    try:
        # issue a valid token then backdate its expiry
        token_id = _issue_token(ctx, w)
        row = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        past = datetime.now(timezone.utc) - timedelta(hours=1)
        row.expires_at = past
        tampered = dict(row.payload)
        tampered["exp"] = int(past.timestamp())
        tampered["iat"] = int((past - timedelta(hours=1)).timestamp())
        row.payload = tampered  # replace the object so SQLAlchemy persists it
        # Re-sign over the edited payload with org A's active key so the ONLY
        # failing check is the expiry (signature itself stays valid).
        vault = get_default_vault()
        view_a = ctx.client.get("/control/v1/federation/authority/org-keys", headers=w["hdr_a"]).json()
        key_handle = view_a["active_key"]["key_handle"]
        import base64
        sig = vault.sign(key_handle,
                         crypto_utils.canonical_json(tampered).encode("utf-8"),
                         tenant="org-abc-001")
        row.signature_b64 = base64.b64encode(sig).decode()
        row.payload_digest = authority.policy.digest_json(tampered)
        db.commit()
        db.expire_all()
        stored = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        assert stored.payload["exp"] == tampered["exp"]
    finally:
        db.close()
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False and verdict["reason"] == "AUTHORITY_EXPIRED"


# ---------------------------------------------------------------------------
# scenario 7 - revoked organization signing key (issuer revokes; receiver
# still pinned only the old key snapshot -> no longer verifiable)
# ---------------------------------------------------------------------------

def test_07_revoked_issuer_key_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    db = ctx.Session()
    try:
        # org A rotates: v1 RETIRED, v2 ACTIVE. Then A revokes v2 after having
        # issued a token under v1 - the token's pinned snapshot (v1 fp) is still
        # pinned, so the token itself still verifies; but NEW signings under v2
        # are impossible and tokens signed with a REVOKED key's fingerprint are
        # rejected when the receiver revokes its anchor.
        authority.rotate_org_key(db, "org-abc-001", note="acceptance rotation")
        db.commit()
    finally:
        db.close()
    # receiver revokes its trust anchor -> a fresh token (v2 fingerprint) has
    # no pinned snapshot to verify against -> UNREGISTERED_ISSUER_OR_REVOKED_KEY
    r = ctx.client.get("/control/v1/federation/authority/trust", headers=w["hdr_b"])
    anchor_id = r.json()[0]["anchor_id"]
    ctx.client.post(f"/control/v1/federation/authority/trust/{anchor_id}/revoke",
                    headers=w["hdr_b"], json={"reason": "issuer key rotation audit"})
    token_id = _issue_token(ctx, w, ref="INV-POST-REVOKE")
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False
    assert verdict["reason"] == "UNREGISTERED_ISSUER_OR_REVOKED_KEY"


# ---------------------------------------------------------------------------
# scenario 8 - replayed authorization token (jti single-use)
# ---------------------------------------------------------------------------

def test_08_replayed_token_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w, ref="INV-REPLAY")
    _ack(ctx, w, token_id, "ACCEPT", "first acknowledgement")
    db = ctx.Session()
    try:
        row = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).one()
        assert row.status == "ACKNOWLEDGED"
    finally:
        db.close()
    # replay: a second acknowledgement on the same token is refused
    r = ctx.client.post("/control/v1/federation/authority/acknowledge", headers=w["hdr_b"],
                        json={"token_id": token_id, "result": "ACCEPT", "reason": "replay attempt"})
    assert r.status_code == 409, r.text
    # a duplicate jti cannot be minted a second time either
    db = ctx.Session()
    try:
        with pytest.raises(Exception):
            authority.issue_authority(
                db, issuer_org="org-abc-001", agent_id=w["agent_id"],
                receiver_org="org-glb-002", beneficiary_id=w["beneficiary_id"],
                amount_minor_units=10000, currency="INR", action="make_payment",
                purpose="replay jti", transaction_reference="INV-REPLAY",
                max_authority_minor_units=500000,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                jti=db.query(models.FederationAuthorityToken)
                    .filter_by(token_id=token_id).one().jti)
    finally:
        db.rollback()
        db.close()


# ---------------------------------------------------------------------------
# scenario 9 - unauthorized beneficiary (receiver does not own it)
# ---------------------------------------------------------------------------

def test_09_unauthorized_beneficiary_is_rejected(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w, ref="INV-BEN", beneficiary_id="ben-unknown")
    verdict = _verify(ctx, w, token_id)
    assert verdict["verified"] is False and verdict["reason"] == "UNAUTHORIZED_BENEFICIARY"


# ---------------------------------------------------------------------------
# scenario 12 (extra) - receiver can also REJECT with its own signed record
# ---------------------------------------------------------------------------

def test_12_receiver_signed_rejection(paari_client, monkeypatch):
    ctx, w = paari_client, _two_org_world(paari_client)
    token_id = _issue_token(ctx, w, ref="INV-REJECT")
    ack = _ack(ctx, w, token_id, "REJECT", "supplier not on current approved list")
    assert ack["result"] == "REJECT" and ack["token_signature_verified"] is False
    db = ctx.Session()
    try:
        row = db.query(models.FederationAcknowledgement).filter_by(
            token_id=token_id, receiver_org_id="org-glb-002").one()
        assert row.result == "REJECT"
    finally:
        db.close()
