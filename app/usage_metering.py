"""Privacy-minimized, tenant-scoped usage metering for Paari SaaS/PaaS.

This module records product usage only. It does not calculate prices, enforce
commercial entitlements, create invoices, or charge a payment method. Usage
records are written in the same database transaction as the corresponding
persisted governance decision so a committed decision cannot silently miss
its usage event.
"""
from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models

METRIC_GOVERNANCE_INTENT_EVALUATED = "governance.intent_evaluated"


def _period_key(value: datetime) -> str:
    # Treat naive values as UTC for consistency with the repository's
    # UTCDateTime database type and avoid host-local timezone drift.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m")


def record_governance_evaluation(db: Session, intent: models.PaymentIntent) -> models.TenantUsageEvent:
    """Record one idempotent governance-evaluation unit for a new intent."""
    if not intent.org_id or not intent.intent_id:
        raise ValueError("Usage metering requires a tenant and persisted intent identifier")
    event_key = f"governance-intent:{intent.intent_id}"
    existing = db.query(models.TenantUsageEvent).filter_by(
        org_id=intent.org_id, event_key=event_key
    ).first()
    if existing:
        return existing

    occurred_at = intent.created_at or datetime.now(timezone.utc)
    row = models.TenantUsageEvent(
        org_id=intent.org_id,
        metric=METRIC_GOVERNANCE_INTENT_EVALUATED,
        event_key=event_key,
        quantity=1,
        unit="intent",
        source_ref=intent.intent_id,
        period_key=_period_key(occurred_at),
        created_at=occurred_at,
    )
    try:
        # A savepoint makes a concurrent duplicate idempotent without rolling
        # back the payment-intent transaction surrounding the metering call.
        with db.begin_nested():
            db.add(row)
            db.flush()
        return row
    except IntegrityError:
        duplicate = db.query(models.TenantUsageEvent).filter_by(
            org_id=intent.org_id, event_key=event_key
        ).first()
        if duplicate:
            return duplicate
        raise


def usage_summary(db: Session, org_id: str, period_key: str) -> dict:
    """Return tenant-only aggregate counts for a UTC calendar month."""
    rows = (
        db.query(
            models.TenantUsageEvent.metric,
            func.coalesce(func.sum(models.TenantUsageEvent.quantity), 0),
            func.count(models.TenantUsageEvent.id),
        )
        .filter(
            models.TenantUsageEvent.org_id == org_id,
            models.TenantUsageEvent.period_key == period_key,
        )
        .group_by(models.TenantUsageEvent.metric)
        .order_by(models.TenantUsageEvent.metric.asc())
        .all()
    )
    metrics = {
        metric: {"quantity": int(quantity or 0), "event_records": int(records)}
        for metric, quantity, records in rows
    }
    return {
        "tenant_id": org_id,
        "period": period_key,
        "metrics": metrics,
        "total_metered_units": sum(item["quantity"] for item in metrics.values()),
        "metering_mode": "preview_only",
        "billing_enabled": False,
        "charges_generated": False,
    }
