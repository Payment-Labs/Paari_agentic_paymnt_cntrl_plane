"""Admin-gated Salt Edge Open Banking Gateway (v6) sandbox endpoints.

No secrets are returned by these routes. Salt Edge signing (Expires-at +
Signature) is enabled automatically when SALTEDGE_SIGNING_KEY_PATH points at a
PEM private key; otherwise Test/Pending clients rely on the App-id/Secret
headers alone, per the Salt Edge docs.
"""
from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app.financial_context.normalizer import normalize_saltedge_accounts
from app.integrations.saltedge.client import (
    SaltEdgeClient, SaltEdgeConfigError, SaltEdgeUpstreamError,
)

router = APIRouter(prefix="/integrations/saltedge", tags=["Salt Edge Open Banking sandbox"])


def _enabled() -> bool:
    return os.getenv("SALTEDGE_ENABLED", "false").lower() in {"1", "true", "yes"}


def _admin(key: str | None) -> None:
    expected = os.getenv("PAARI_ADMIN_API_KEY", "")
    if not expected or not key or not hmac.compare_digest(key, expected):
        raise HTTPException(401, "Admin authentication required")


def _client() -> SaltEdgeClient:
    if not _enabled():
        raise HTTPException(503, "Salt Edge integration disabled")
    try:
        return SaltEdgeClient()
    except SaltEdgeConfigError as exc:
        raise HTTPException(503, str(exc)) from exc


def _call(operation):
    try:
        return operation()
    except SaltEdgeUpstreamError as exc:
        raise HTTPException(502, str(exc)) from exc


class ProvidersQuery(BaseModel):
    sandbox: bool = True
    limit: int = 100
    country: str | None = None


class CreateCustomerRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=256)
    email: str | None = Field(default=None, max_length=256)


class InitiateConsentRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    provider_code: str = Field(min_length=1, max_length=64)
    scopes: list[str] | None = None


class ConnectSessionRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    scopes: list[str] | None = None
    from_date: str = Field(default="2024-11-10", max_length=10)
    return_to: str = Field(default="", max_length=512,
                           description="Required by the live v6 API; HTTPS callback URL.")


class RevokeConsentRequest(BaseModel):
    consent_id: str = Field(min_length=1, max_length=64)


class AccountsRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    connection_id: str = Field(min_length=1, max_length=64)


class TransactionsRequest(BaseModel):
    customer_id: str = Field(min_length=1, max_length=64)
    connection_id: str = Field(min_length=1, max_length=64)
    account_id: str | None = Field(default=None, max_length=64)
    from_date: str | None = None
    to_date: str | None = None
    limit: int = 100


@router.get("/status")
def status():
    return {
        "enabled": _enabled(),
        "credentials_configured": all(
            os.getenv(name) for name in ("SALTEDGE_APP_ID", "SALTEDGE_SECRET")
        ),
        "signing_configured": bool(os.getenv("SALTEDGE_SIGNING_KEY_PATH")),
        "api_base": os.getenv("SALTEDGE_API_BASE_URL", "https://www.saltedge.com/api/v6"),
        "mode": os.getenv("SALTEDGE_ENV", "sandbox"),
        "note": "Open finance data connector only; not a payment-initiation seam.",
    }


@router.get("/providers")
def providers(sandbox: bool = True, limit: int = 100,
              country: str | None = None,
              x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().providers(sandbox=sandbox, limit=limit, country=country))


@router.get("/providers/{provider_code}")
def show_provider(provider_code: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().provider(provider_code))


@router.get("/countries")
def countries(limit: int = 100, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().countries(limit=limit))


@router.post("/customers")
def create_customer(body: CreateCustomerRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().create_customer(body.identifier, body.email))


@router.get("/customers/{customer_id}")
def show_customer(customer_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().show_customer(customer_id))


@router.post("/consents")
def initiate_consents(body: InitiateConsentRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().initiate_consents(
        body.customer_id, body.provider_code, body.scopes))


@router.post("/connect-sessions")
def create_connect_session(body: ConnectSessionRequest, x_paari_admin_key: str | None = Header(None)):
    """Start a v6 Salt Edge Connect widget session; returns data.connect_url.

    ``return_to`` is required by the live API (must be a reachable HTTPS
    callback); an empty value is rejected 400 before any upstream call.
    """
    _admin(x_paari_admin_key)
    if not body.return_to:
        raise HTTPException(
            400,
            "return_to is required: the live Salt Edge v6 API rejects empty "
            "attempt objects. Pass a reachable HTTPS callback URL.")
    try:
        return _call(lambda: _client().create_connect_session(
            body.customer_id, body.scopes, body.from_date, body.return_to))
    except SaltEdgeConfigError as exc:
        raise HTTPException(503, str(exc)) from exc


@router.get("/callback")
def callback(
    result: str | None = None,
    customer_id: str | None = None,
    connection_id: str | None = None,
):
    """Widget round-trip target. The Connect widget redirects here with
    ``?result=success|error`` (and an optional connection_id) when the user
    completes the flow in their browser. It is intentionally NOT admin-gated:
    the redirect originates from the browser, which cannot carry
    ``X-Paari-Admin-Key``. It is read-only echo of query parameters — no
    secrets, no state change. If the widget does not pass connection_id,
    discover it via the admin-gated ``GET /connections`` list. In a
    production deployment, validate the widget's state token here.
    """
    return {
        "result": result,
        "customer_id": customer_id,
        "connection_id": connection_id,
        "note": "Widget callback landing point. If result=success, use "
                "GET /connections (admin) to find the connection_id, then "
                "POST /accounts + /transactions to retrieve data.",
    }


@router.get("/connections")
def list_connections(customer_id: str | None = None, per_page: int = 100,
                     x_paari_admin_key: str | None = Header(None)):
    """List connections (optionally by customer). This is how the
    connection_id created by a completed Connect widget is discovered."""
    _admin(x_paari_admin_key)
    return _call(lambda: _client().list_connections(customer_id, per_page=per_page))


@router.get("/connections/{connection_id}")
def show_connection(connection_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().show_connection(connection_id))


@router.delete("/connections/{connection_id}")
def remove_connection(connection_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().remove_connection(connection_id))


@router.put("/consents/{consent_id}/revoke")
def revoke_consent(consent_id: str, customer_id: str | None = None,
                   connection_id: str | None = None,
                   x_paari_admin_key: str | None = Header(None)):
    """Revoke a data-access consent; retrieval against it must then fail.

    The live v6 API requires ``customer_id`` or ``connection_id`` as a query
    parameter on the revoke call (verified 2026-11-28: without it the
    upstream 400s WrongRequestFormat), so at least one is mandatory here.
    """
    _admin(x_paari_admin_key)
    if not customer_id and not connection_id:
        raise HTTPException(
            400,
            "Pass customer_id and/or connection_id as query parameters: the "
            "live v6 API requires one on the revoke call.")
    return _call(lambda: _client().revoke_consent(
        consent_id, customer_id=customer_id, connection_id=connection_id))


@router.get("/consents/{consent_id}")
def show_consent(consent_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().show_consent(consent_id))


@router.post("/accounts")
def accounts(body: AccountsRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    raw = _call(lambda: _client().accounts(body.customer_id, body.connection_id))
    # Salt Edge returns {"data": [account, ...]}; normalize_accounts expects
    # the Finicity-style {"accounts": [...]} shape - adapt it here.
    data = raw.get("data") if isinstance(raw, dict) else None
    return normalize_saltedge_accounts(
        {"accounts": data} if isinstance(data, list) else {"accounts": []},
        source="salt_edge",
    )


@router.post("/transactions")
def transactions(body: TransactionsRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().transactions(
        body.customer_id, body.connection_id, body.account_id,
        from_date=body.from_date, to_date=body.to_date, limit=body.limit))
