"""Tenant-scoped commercial usage visibility (metering preview only)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.control_plane.router import _tenant
from app.usage_metering import usage_summary

router = APIRouter(prefix="/control/v1/commercial", tags=["commercial-usage"])
_PERIOD = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")


def _current_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


@router.get("/usage")
def get_tenant_usage(
    period: str = Query(default="", description="UTC calendar month in YYYY-MM format; defaults to the current month"),
    x_paari_control_key: str = Header(default=""),
    x_paari_org: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Show aggregate usage for the authenticated tenant only.

    The endpoint intentionally returns counts, not payment amounts or
    beneficiary/provider data. It is not an invoice or billing statement.
    """
    org_id = _tenant(db, x_paari_control_key, x_paari_org, required_scope="control:read")
    selected_period = (period or _current_period()).strip()
    if not _PERIOD.fullmatch(selected_period):
        raise HTTPException(status_code=422, detail="period must use YYYY-MM format")
    return usage_summary(db, org_id, selected_period)
