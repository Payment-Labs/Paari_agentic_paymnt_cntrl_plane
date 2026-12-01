"""Admin-gated Yapily Open Banking sandbox endpoints. No secrets are returned."""
from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app.financial_context.normalizer import normalize_accounts
from app.integrations.yapily.client import (YapilyClient, YapilyConfigError,
                                            YapilyUpstreamError)

router = APIRouter(prefix="/integrations/yapily", tags=["Yapily Open Banking sandbox"])


def _enabled() -> bool:
    return os.getenv("YAPILY_ENABLED", "false").lower() in {"1", "true", "yes"}


def _admin(key: str | None) -> None:
    expected = os.getenv("PAARI_ADMIN_API_KEY", "")
    if not expected or not key or not hmac.compare_digest(key, expected):
        raise HTTPException(401, "Admin authentication required")


def _client() -> YapilyClient:
    if not _enabled():
        raise HTTPException(503, "Yapily integration disabled")
    try:
        return YapilyClient()
    except YapilyConfigError as exc:
        raise HTTPException(503, str(exc)) from exc


def _call(operation):
    try:
        return operation()
    except YapilyUpstreamError as exc:
        raise HTTPException(502, str(exc)) from exc


class AccountAuthorisationRequest(BaseModel):
    application_user_id: str = Field(min_length=1, max_length=128)
    institution_id: str = Field(min_length=1, max_length=64)
    callback_url: str = Field(min_length=1, max_length=512)


class ExchangeConsentRequest(BaseModel):
    auth_code: str = Field(min_length=1, max_length=512)
    auth_state: str = Field(min_length=1, max_length=512)


class AccountsRequest(BaseModel):
    consent: str = Field(min_length=1, max_length=128)
    user_uuid: str = Field(min_length=1, max_length=128)


class TransactionsRequest(BaseModel):
    consent: str = Field(min_length=1, max_length=128)
    account_id: str = Field(min_length=1, max_length=128)
    from_date: str | None = None
    before: str | None = None
    limit: int = 1000


class HostedConsentRequest(BaseModel):
    application_user_id: str = Field(min_length=1, max_length=128)
    institution_id: str = Field(min_length=1, max_length=64)
    redirect_url: str = Field(min_length=1, max_length=512)
    feature_scope: list[str] | None = None


@router.get("/status")
def status():
    return {
        "enabled": _enabled(),
        "credentials_configured": all(
            os.getenv(name) for name in ("YAPILY_APPLICATION_ID", "YAPILY_APPLICATION_SECRET")
        ),
        "api_base": os.getenv("YAPILY_API_BASE_URL", "https://api.yapily.com"),
        "mode": os.getenv("YAPILY_ENV", "sandbox"),
        "note": "Open finance data connector only; not a payment-initiation seam.",
    }


@router.get("/institutions")
def institutions(limit: int = 100, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().institutions(limit=limit))


@router.post("/account-auth-requests")
def create_account_authorisation(body: AccountAuthorisationRequest,
                                 x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().create_account_authorisation(
        body.application_user_id, body.institution_id, body.callback_url))


@router.post("/hosted/consent-requests")
def create_hosted_consent_request(body: HostedConsentRequest,
                                  x_paari_admin_key: str | None = Header(None)):
    """Hosted Pages consent flow for applications with only Hosted Pages scope
    (new Yapily apps). Returns an authorisationUrl to redirect the user to."""
    _admin(x_paari_admin_key)
    return _call(lambda: _client().create_hosted_consent_request(
        body.application_user_id, body.institution_id,
        body.redirect_url, body.feature_scope))


@router.get("/account-auth-requests/{authorisation_id}")
def get_account_authorisation(authorisation_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().get_account_authorisation(authorisation_id))


@router.post("/consents/auth-code")
def exchange_consent_auth_code(body: ExchangeConsentRequest,
                               x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().exchange_consent_auth_code(body.auth_code, body.auth_state))


@router.get("/consents/{consent_id}")
def get_consent(consent_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().get_consent(consent_id))


@router.delete("/consents/{consent_id}")
def revoke_consent(consent_id: str, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().revoke_consent(consent_id))


@router.post("/accounts")
def accounts(body: AccountsRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    raw = _call(lambda: _client().accounts(body.consent, body.user_uuid))
    return normalize_accounts(raw, source="yapily_open_banking")


@router.post("/transactions")
def transactions(body: TransactionsRequest, x_paari_admin_key: str | None = Header(None)):
    _admin(x_paari_admin_key)
    return _call(lambda: _client().account_transactions(
        body.consent, body.account_id,
        from_date=body.from_date, before=body.before, limit=body.limit))
