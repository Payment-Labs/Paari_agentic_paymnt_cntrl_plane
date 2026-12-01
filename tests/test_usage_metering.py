"""v4.1 privacy-minimized tenant usage metering tests."""
from datetime import datetime, timezone
import hashlib


def test_new_governance_intent_is_metered_once_in_same_tenant(paari_client):
    ctx = paari_client
    suffix = "metering-once"
    payload = {
        "session_token": ctx.session_token,
        "transaction_id": f"TXN-{suffix}",
        "idempotency_key": f"idem-{suffix}",
        "merchant": "MeteringTestMerchant",
        "amount_minor_units": 120000,
        "currency": "INR",
        "action": "make_payment",
        "purpose": "usage meter regression",
    }
    first = ctx.client.post("/payments/intent", json=payload)
    assert first.status_code == 200, first.text
    intent_id = first.json()["intent_id"]

    # Exact idempotent replay returns the existing decision and does not create
    # a second commercial usage unit.
    replay = ctx.client.post("/payments/intent", json=payload)
    assert replay.status_code == 200, replay.text
    assert replay.json()["intent_id"] == intent_id

    db = ctx.Session()
    try:
        import app.models as models
        rows = db.query(models.TenantUsageEvent).filter_by(
            org_id="default", event_key=f"governance-intent:{intent_id}"
        ).all()
        assert len(rows) == 1
        assert rows[0].metric == "governance.intent_evaluated"
        assert rows[0].quantity == 1
        assert rows[0].unit == "intent"
        assert rows[0].source_ref == intent_id
        # Metering deliberately stores no amount, beneficiary, purpose or raw payload.
        assert not hasattr(rows[0], "amount_minor_units")
        assert not hasattr(rows[0], "beneficiary_id")
    finally:
        db.close()


def test_usage_summary_is_tenant_scoped(paari_client):
    import app.models as models
    from app.usage_metering import usage_summary

    ctx = paari_client
    db = ctx.Session()
    try:
        now = datetime.now(timezone.utc)
        period = now.strftime("%Y-%m")
        db.add_all([
            models.TenantUsageEvent(
                org_id="tenant-a", metric="governance.intent_evaluated",
                event_key="tenant-a:one", quantity=1, unit="intent",
                source_ref="intent-a", period_key=period, created_at=now,
            ),
            models.TenantUsageEvent(
                org_id="tenant-b", metric="governance.intent_evaluated",
                event_key="tenant-b:one", quantity=1, unit="intent",
                source_ref="intent-b", period_key=period, created_at=now,
            ),
        ])
        db.commit()
        summary = usage_summary(db, "tenant-a", period)
        assert summary["tenant_id"] == "tenant-a"
        assert summary["total_metered_units"] == 1
        assert set(summary["metrics"]) == {"governance.intent_evaluated"}
        assert summary["billing_enabled"] is False
        assert summary["charges_generated"] is False
    finally:
        db.close()


def test_usage_endpoint_requires_tenant_control_read_scope(paari_client):
    import app.models as models
    from datetime import timedelta

    ctx = paari_client
    org_id = "commercial-tenant"
    raw_key = "test-tenant-control-read-key-0123456789"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    db = ctx.Session()
    try:
        db.add(models.Organization(org_id=org_id, name="Commercial Tenant", status="ACTIVE"))
        db.add(models.OrganizationAdminKey(
            org_id=org_id, key_hash=digest, key_prefix=raw_key[:12],
            scopes=["control:read"], status="ACTIVE",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            created_by="test",
        ))
        db.commit()
    finally:
        db.close()

    headers = {"X-Paari-Control-Key": raw_key, "X-Paari-Org": org_id}
    response = ctx.client.get("/control/v1/commercial/usage", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tenant_id"] == org_id
    assert body["billing_enabled"] is False
    assert body["total_metered_units"] == 0

    invalid = ctx.client.get(
        "/control/v1/commercial/usage?period=2026-13", headers=headers
    )
    assert invalid.status_code == 422
