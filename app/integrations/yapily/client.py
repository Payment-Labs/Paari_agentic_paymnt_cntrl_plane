"""Yapily Open Banking connector. Credentials stay server-side.

Yapily exposes a single Open Banking API (https://api.yapily.com) over HTTP
Basic authentication: the Application ID and Application Secret pair downloaded
from the Yapily Console (JSON: applicationUuid + secret). Sandbox testing runs
against the preconfigured Modelo mock bank (institution id `modelo-sandbox`),
which is registered to the application in the Console.

Consented financial-data endpoints additionally carry the `consent` request
header (the consent token obtained via the account-authorisation or
consent-auth-code flow). This connector is a thin admin-gated transport for
open finance discovery/consent/data operations; it is NOT a payment-initiation
seam and must never be presented as one.
"""
from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_BASE_URL = "https://api.yapily.com"
USER_AGENT = "paari-open-finance/4.1"


class YapilyConfigError(RuntimeError):
    """Yapily credentials or configuration are unavailable."""


class YapilyUpstreamError(RuntimeError):
    """Yapily returned an error status. Carries the HTTP status and tracing id."""

    def __init__(self, status_code: int, message: str, tracing_id: str | None = None):
        super().__init__(f"Yapily returned HTTP {status_code}: {message} (tracingId={tracing_id})")
        self.status_code = status_code
        self.message = message
        self.tracing_id = tracing_id


class YapilyClient:
    def __init__(self, application_id: str = "", application_secret: str = "",
                 base_url: str | None = None):
        self.application_id = application_id or os.getenv("YAPILY_APPLICATION_ID", "")
        self.application_secret = application_secret or os.getenv("YAPILY_APPLICATION_SECRET", "")
        self.base_url = (base_url or os.getenv("YAPILY_API_BASE_URL", DEFAULT_BASE_URL)).rstrip("/")
        if not (self.application_id and self.application_secret):
            raise YapilyConfigError(
                "Set YAPILY_APPLICATION_ID and YAPILY_APPLICATION_SECRET "
                "(Application ID + Secret from the Yapily Console)"
            )

    @staticmethod
    def _error_from(response: httpx.Response) -> YapilyUpstreamError:
        tracing_id = None
        message = response.text[:200]
        try:
            body = response.json()
        except Exception:
            body = None
        if isinstance(body, dict):
            meta = body.get("meta")
            if isinstance(meta, dict):
                tracing_id = meta.get("tracingId")
            error = body.get("error")
            if isinstance(error, dict) and error.get("message"):
                message = str(error["message"])
        return YapilyUpstreamError(response.status_code, message, tracing_id)

    def request(self, method: str, path: str, *, payload: dict | None = None,
                consent: str | None = None, params: dict | None = None) -> Any:
        headers = {"User-Agent": USER_AGENT}
        if consent:
            headers["consent"] = consent
        with httpx.Client(base_url=self.base_url,
                          auth=(self.application_id, self.application_secret),
                          timeout=30.0) as client:
            response = client.request(method, path, json=payload, params=params, headers=headers)
            if response.status_code >= 400:
                raise self._error_from(response)
            return response.json() if response.content else {}

    # --- Discovery ---------------------------------------------------------
    def institutions(self, limit: int = 100) -> Any:
        """List institutions available to this application (sandbox: includes
        the registered `modelo-sandbox` mock bank when preconfigured)."""
        return self.request("GET", "/institutions", params={"limit": limit})

    # --- Authorisation & consent flows --------------------------------------
    def create_account_authorisation(self, application_user_id: str,
                                     institution_id: str,
                                     callback_url: str) -> Any:
        """Start the redirect authorisation flow: the response carries the
        `authorizationUrl` to send the user to and the authorisation/consent ids."""
        return self.request("POST", "/account-auth-requests", payload={
            "applicationUserId": application_user_id,
            "institutionId": institution_id,
            "callback": callback_url,
        })

    def create_hosted_consent_request(self, application_user_id: str,
                                      institution_id: str,
                                      redirect_url: str,
                                      feature_scope: list[str] | None = None) -> Any:
        """Hosted Pages consent flow (works with the default Hosted Pages scope
        that new Yapily applications carry).

        Direct API ``/account-auth-requests`` requires Direct API scope, which
        new applications are not granted and which returns
        ``403 "You don't have the right scope"``. The Hosted Pages endpoint is
        available to those applications and returns an ``authorisationUrl`` the
        user is redirected to; the callback then yields the consent token.

        This is the open-finance data-consent seam only. It is NOT a
        payment-initiation path and never confers payment authority.
        """
        payload: dict[str, Any] = {
            "applicationUserId": application_user_id,
            "institutionIdentifiers": [{"institutionId": institution_id}],
            "redirectUrl": redirect_url,
        }
        if feature_scope:
            payload["featureScope"] = feature_scope
        return self.request("POST", "/hosted/consent-requests", payload=payload)

    def get_account_authorisation(self, authorisation_id: str) -> Any:
        """Poll an authorisation request (status moves AWAITING_AUTHORIZATION -> AUTHORIZED)."""
        return self.request("GET", f"/account-auth-requests/{authorisation_id}")

    def exchange_consent_auth_code(self, auth_code: str, auth_state: str) -> Any:
        """Exchange the OAuth2 auth-code + state returned by the redirect
        callback for a Yapily consent (consentToken)."""
        return self.request("POST", "/consent-auth-code", payload={
            "authCode": auth_code,
            "authState": auth_state,
        })

    def get_consent(self, consent_id: str) -> Any:
        return self.request("GET", f"/consents/{consent_id}")

    def revoke_consent(self, consent_id: str) -> Any:
        return self.request("DELETE", f"/consents/{consent_id}")

    # --- Consented financial data -------------------------------------------
    def accounts(self, consent: str, user_uuid: str) -> Any:
        """Accounts shared under a consent for a Yapily user."""
        return self.request("GET", f"/users/{user_uuid}/accounts", consent=consent)

    def account_transactions(self, consent: str, account_id: str, *,
                             from_date: str | None = None, before: str | None = None,
                             limit: int = 1000) -> Any:
        params: dict[str, Any] = {"limit": min(max(limit, 1), 1000), "sort": "-date"}
        if from_date:
            params["from"] = from_date
        if before:
            params["before"] = before
        return self.request("GET", f"/accounts/{account_id}/transactions", consent=consent, params=params)
