"""Phase 5 — strict security re-run (production gates ON, sandbox-only).

Turns ON the four enforcement gates and proves the payment path still behaves
correctly WITHOUT weakening any control:
  * PAARI_REQUIRE_REQUEST_PROOF      -> every call carries a sender-constrained proof
  * PAARI_REQUIRE_SAFR_ENVELOPE      -> consume is fail-closed until a processed SAFR envelope
  * PAARI_CONTROL_PLANE_ENFORCEMENT -> institutional AUTO_EXECUTE decision persisted
  * PAARI_REQUIRE_TREASURY_BUDGET   -> every authorization reserves shared tenant exposure

This is the durable regression that closes the "no treasury reservation row for
the tenant" gap noted in Phase 1: a seeded TreasuryBudgetPolicy makes the ALLOW
path create a real reservation + `treasury_exposure_reserved` audit event.

Deterministic: real FastAPI app + real (disposable) DB + real Ed25519 signatures.
No live provider, no real money.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone


from app import models, security


# ---------------------------------------------------------------------------
# helpers (mirror the canonical strict setup in test_control_plane_api.py)
# ---------------------------------------------------------------------------

def _root_header(monkeypatch):
    key = "test-root-control-key-phase5"
    monkeypatch.setattr(security, "_ADMIN_API_KEY", key)
    return {"X-Admin-Api-Key": key}


def _ensure_org(ctx, org_id="default"):
    db = ctx.Session()
    try:
        if not db.query(models.Organization).filter_by(org_id=org_id).first():
            db.add(models.Organization(org_id=org_id, name="Phase5 Test Organization"))
            db.commit()
    finally:
        db.close()


def _issue_org_key(ctx, monkeypatch):
    _ensure_org(ctx)
    r = ctx.client.post("/control/v1/admin-keys", headers=_root_header(monkeypatch), json={
        "org_id": "default", "scopes": ["control:read", "control:write"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
    })
    assert r.status_code == 201, r.text
    return r.json()["secret"]


def _proof(ctx, method: str, path: str) -> str:
    from sdk.paari_agent.crypto import build_request_proof
    return build_request_proof(ctx.agent_private, agent_id=ctx.agent_id,
                               access_token=ctx.session_token, method=method, path=path)


def _post_intent(ctx, amount: int, suffix: str, currency: str = "INR",
                 token: str | None = None, agent_id: str | None = None,
                 expected_status: int = 200):
    """POST /payments/intent with a sender-constrained proof (strict request-proof)."""
    from tests.test_v2_governance import _user_keypair  # noqa: F401  (ensures import order)
    token = token or ctx.session_token
    agent_id = agent_id or ctx.agent_id
    payload = {
        "agent_id": agent_id,
        "transaction_id": f"TXN-p5-{suffix}",
        "idempotency_key": f"idem-p5-{suffix}",
        "merchant": "Phase5Merchant",
        "amount_minor_units": amount,
        "currency": currency,
        "action": "make_payment",
        "purpose": "phase5 strict re-run",
        "session_token": token,
    }
    r = ctx.client.post("/payments/intent", json=payload, headers={
        "Authorization": f"Bearer {token}",
        "X-Paari-Proof": _proof(ctx, "POST", "/payments/intent"),
    })
    assert r.status_code == expected_status, f"{r.status_code}: {r.text[:300]}"
    return r


def _seed_treasury_policy(ctx, limit_minor_units: int, currency: str = "INR") -> str:
    """Seed a tenant treasury budget policy so the ALLOW path must reserve exposure.

    (This is the 'seed a budget bucket' step that closes the Phase-1 gap.)
    Returns the policy_id for assertions.
    """
    db = ctx.Session()
    try:
        pid = "p5-budget-" + uuid.uuid4().hex[:12]
        db.add(models.TreasuryBudgetPolicy(
            policy_id=pid, org_id="default", currency=currency,
            limit_minor_units=limit_minor_units, period="DAILY", status="ACTIVE"))
        db.commit()
        return pid
    finally:
        db.close()


def _setup_strict(ctx, monkeypatch, *, treasury_limit: int | None = 500000):
    """Bring up the full strict control-plane world the ALLOW path needs."""
    from tests.test_v2_governance import _signed_mandate_post, _user_keypair
    monkeypatch.setenv("PAARI_REQUIRE_REQUEST_PROOF", "1")
    monkeypatch.setenv("PAARI_REQUIRE_SAFR_ENVELOPE", "1")
    monkeypatch.setenv("PAARI_CONTROL_PLANE_ENFORCEMENT", "1")
    monkeypatch.setenv("PAARI_REQUIRE_TREASURY_BUDGET", "1")
    monkeypatch.setenv("PAARI_MODE", "autonomous")
    monkeypatch.setenv("PAARI_REQUIRE_SIGNED_MANDATE", "1")

    _ensure_org(ctx)
    key = _issue_org_key(ctx, monkeypatch)
    headers = {"X-Paari-Control-Key": key, "X-Paari-Org": "default"}

    # parent trust tier must be strong enough for automatic execution
    db = ctx.Session()
    try:
        parent = db.query(models.ParentAuthority).filter_by(parent_id=ctx.parent_id).one()
        parent.trust_tier = "admin_approved"
        db.commit()
    finally:
        db.close()

    pr = ctx.client.post("/control/v1/principals", headers=headers, json={
        "external_subject_id": "user-p5", "identity_provider": "oidc:bank-example",
        "display_name": "Phase5 principal"})
    assert pr.status_code == 201, pr.text
    principal_id = pr.json()["principal_id"]
    at = ctx.client.post(f"/control/v1/principals/{principal_id}/attest", headers=headers,
                         json={"attestation_reference": "kyc-p5"})
    assert at.status_code == 200, at.text
    db = ctx.Session()
    try:
        db.query(models.PrincipalIdentity).filter_by(principal_id=principal_id).one().assurance_level = "high"
        db.commit()
    finally:
        db.close()

    rs = ctx.client.post("/control/v1/resources", headers=headers, json={
        "resource_type": "bank_account", "provider_id": "razorpay",
        "external_resource_ref": "p5-source", "owner_principal_id": principal_id,
        "currency": "INR", "classification": "restricted", "metadata": {}})
    assert rs.status_code == 201, rs.text
    resource_id = rs.json()["resource_id"]

    pl = ctx.client.post("/control/v1/policies", headers=headers, json={
        "policy_name": "payment_execution", "version": "p5-1", "activate": True,
        "min_evidence_quality_bps": 8500, "observe_threshold_bps": 2500,
        "escalate_threshold_bps": 6000, "deny_threshold_bps": 9000,
        "require_signed_mandate": True})
    assert pl.status_code == 201, pl.text

    now = datetime.now(timezone.utc)
    for subject_type, subject_id in (("principal", principal_id), ("agent", ctx.agent_id)):
        g = ctx.client.post(f"/control/v1/resources/{resource_id}/grants", headers=headers, json={
            "subject_type": subject_type, "subject_id": subject_id,
            "actions": ["payment:execute"], "consent_reference": f"p5-{subject_type}",
            "valid_from": (now - timedelta(seconds=1)).isoformat(),
            "valid_until": (now + timedelta(days=10)).isoformat()})
        assert g.status_code == 201, g.text

    user_private, user_public = _user_keypair()
    mandate = _signed_mandate_post(ctx, user_private, user_public, user_id="user-p5")
    bind = ctx.client.post(f"/v1/mandates/{mandate['mandate_id']}/provider-binding",
                           headers=_root_header(monkeypatch), json={
                               "provider": "razorpay", "source_resource_id": resource_id,
                               "provider_mandate_ref": "p5-ref", "provider_instrument_ref": "p5-inst",
                               "currency": "INR", "max_amount_minor_units": 200000,
                               "expires_at": (now + timedelta(days=10)).isoformat()})
    assert bind.status_code == 200, bind.text

    if treasury_limit is not None:
        _seed_treasury_policy(ctx, treasury_limit)
    return {"principal_id": principal_id, "resource_id": resource_id,
            "mandate_id": mandate["mandate_id"], "headers": headers}


# ---------------------------------------------------------------------------
# 1) ALLOW under all four gates + treasury reservation row (the gap, closed)
# ---------------------------------------------------------------------------

def test_allow_reserves_treasury_under_all_strict_gates(paari_client, monkeypatch):
    ctx = paari_client
    _setup_strict(ctx, monkeypatch, treasury_limit=500000)  # ₹5,000.00 budget

    r = _post_intent(ctx, amount=10000, suffix="allow")     # ₹100.00, within limit
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"] == "allow", body
    auth_id = body["authorization"]["authorization_id"]
    assert auth_id, "a strict ALLOW must still mint a bounded authorization"

    db = ctx.Session()
    try:
        resv = db.query(models.TreasuryReservation).filter_by(authorization_id=auth_id).one()
        assert resv.org_id == "default" and resv.status == "RESERVED"
        assert resv.amount_minor_units == 10000
        ev = db.query(models.AuditEvent).filter_by(
            transaction_id=body["transaction_id"], kind="treasury_exposure_reserved").one()
        assert ev.detail["amount_minor_units"] == 10000
        from app.audit import verify_chain
        assert verify_chain(db, body["transaction_id"])
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 2) DENY before provider: amount over the signed-mandate limit
# ---------------------------------------------------------------------------

def test_denied_before_provider_when_over_mandate_limit(paari_client, monkeypatch):
    ctx = paari_client
    _setup_strict(ctx, monkeypatch, treasury_limit=500000)

    # signed mandate max_per_transaction = 200000 (₹2,000). ₹3,000 = 300000 > limit.
    r = _post_intent(ctx, amount=300000, suffix="over-limit", expected_status=200)
    body = r.json()
    assert body["decision"] == "deny", body
    assert body["authorization"] is None, "a DENY must not mint an authorization"
    assert any("limit" in reason.lower() for reason in body["reasons"]), body["reasons"]

    db = ctx.Session()
    try:
        # no provider transaction, no treasury reservation for the denied intent
        intent = db.query(models.PaymentIntent).filter_by(transaction_id=body["transaction_id"]).one()
        assert intent.decision == models.GovernanceDecision.DENY
        assert db.query(models.ProviderTransaction).filter_by(intent_id=intent.intent_id).count() == 0
        assert db.query(models.TreasuryReservation).filter_by(intent_id=intent.intent_id).count() == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3) Treasury ceiling: within mandate limit but above the tenant budget -> 409
# ---------------------------------------------------------------------------

def test_treasury_ceiling_blocks_mint_when_budget_exhausted(paari_client, monkeypatch):
    ctx = paari_client
    _setup_strict(ctx, monkeypatch, treasury_limit=50000)  # ₹500.00 budget

    # ₹1,000.00 (100000) is within the ₹2,000 mandate limit but above the ₹500 budget.
    r = _post_intent(ctx, amount=100000, suffix="budget-exhausted", expected_status=409)
    assert "treasury" in r.text.lower() or "ceiling" in r.text.lower() or "budget" in r.text.lower(), r.text


# ---------------------------------------------------------------------------
# 4) Expired / revoked authority still fail closed under strict gates
# ---------------------------------------------------------------------------

def test_expired_mandate_and_revoked_agent_fail_closed(paari_client, monkeypatch):
    ctx = paari_client
    setup = _setup_strict(ctx, monkeypatch, treasury_limit=500000)
    db = ctx.Session()
    try:
        # expired mandate
        mid = setup["mandate_id"]
        m = db.query(models.UserPaymentMandate).filter_by(mandate_id=mid).one()
        m.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        m.status = models.MandateStatus.EXPIRED
        db.commit()
    finally:
        db.close()

    r = _post_intent(ctx, amount=10000, suffix="expired-mandate", expected_status=200)
    assert r.json()["decision"] != "allow", r.json()

    # now a revoked agent must be refused outright
    db = ctx.Session()
    try:
        ag = db.query(models.Agent).filter_by(agent_id=ctx.agent_id).one()
        ag.status = models.AgentStatus.REVOKED
        db.commit()
    finally:
        db.close()
    r2 = _post_intent(ctx, amount=10000, suffix="revoked-agent", expected_status=401)
    assert "active" in r2.text.lower() or "revok" in r2.text.lower(), r2.text


# ---------------------------------------------------------------------------
# 5) Cross-tenant isolation: another org's control key cannot read this decision
# ---------------------------------------------------------------------------

def test_cross_tenant_control_key_is_denied(paari_client, monkeypatch):
    ctx = paari_client
    setup = _setup_strict(ctx, monkeypatch, treasury_limit=500000)
    db = ctx.Session()
    try:
        db.add(models.Organization(org_id="other-org", name="Other Org"))
        db.commit()
    finally:
        db.close()
    ok_root = ctx.client.post("/control/v1/admin-keys", headers=_root_header(monkeypatch), json={
        "org_id": "other-org", "scopes": ["control:read", "control:write"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()})
    assert ok_root.status_code == 201, ok_root.text
    other = {"X-Paari-Control-Key": ok_root.json()["secret"], "X-Paari-Org": "other-org"}

    r = _post_intent(ctx, amount=10000, suffix="cross-tenant", expected_status=200)
    intent_id = r.json()["intent_id"]
    # Tenant isolation: another org's valid control key must not see this org's
    # decisions. A valid same-org key returns 200 with ITS decisions only; the
    # default org's intent must be absent from that other tenant's view.
    isolated = ctx.client.get("/control/v1/decisions", headers=other)
    assert isolated.status_code == 200, isolated.text
    visible_intent_ids = [d.get("intent_id") for d in isolated.json()]
    assert intent_id not in visible_intent_ids, \
        f"cross-tenant leak: {intent_id} visible to other-org key"

    # A control key used against the WRONG org (key is for default, header says
    # other-org) must be rejected outright.
    default_key = setup["headers"]["X-Paari-Control-Key"]
    wrong_org = ctx.client.get("/control/v1/decisions",
                               headers={"X-Paari-Control-Key": default_key, "X-Paari-Org": "other-org"})
    assert wrong_org.status_code == 401, wrong_org.text


# ---------------------------------------------------------------------------
# 6) /health/ready stays 503 even with all four gates on (no managed KMS in sandbox)
# ---------------------------------------------------------------------------

def test_health_ready_remains_503_without_managed_kms(paari_client, monkeypatch):
    ctx = paari_client
    monkeypatch.setenv("PAARI_REQUIRE_REQUEST_PROOF", "1")
    monkeypatch.setenv("PAARI_REQUIRE_SAFR_ENVELOPE", "1")
    monkeypatch.setenv("PAARI_CONTROL_PLANE_ENFORCEMENT", "1")
    monkeypatch.setenv("PAARI_REQUIRE_TREASURY_BUDGET", "1")
    # signing backend is local_pem (sandbox) -> not a managed KMS/HSM
    r = ctx.client.get("/health/ready")
    assert r.status_code == 503, f"expected 503 (not live-ready), got {r.status_code}: {r.text[:300]}"
    body = r.json()
    assert body["status"] == "not_ready"
    # In sandbox the 503 is driven by blocking_checks (enforcement/mTLS/signer
    # posture), NOT by the production-only launch_blockers (no managed KMS in
    # sandbox). Record both honestly.
    assert body.get("blocking_checks"), "a not-ready sandbox must list at least one failing check"
    print("blocking_checks:", body.get("blocking_checks"))
    print("production_launch_blockers:", body.get("production_launch_blockers"))
