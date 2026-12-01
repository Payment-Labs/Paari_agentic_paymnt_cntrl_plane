"""Salt Edge Open Banking Gateway (v6) connector. Credentials stay server-side.

Authentication model (per docs.saltedge.com/v6):
- Every request carries two plain headers: ``App-id`` (your application
  identifier) and ``Secret`` (your application secret). No OAuth token
  exchange is required.
- For clients in Test/Pending status signing is OPTIONAL; requests without
  signature headers are processed without validation. For Live clients every
  request must be signed with the ``Expires-at`` and ``Signature`` headers:
  the signature is the base64-encoded RSA/SHA256 signature of
  ``Expires-at|request_method|original_url|post_body`` (pipe-joined; empty
  body for GET), using the client's private key whose public half is
  registered in the Salt Edge dashboard.

Sandbox testing uses the "fake" providers available to Test/Pending clients
(e.g. ``fake_oauth_server_xf`` / ``fake_oauth_client_xf``), which simulate
bank connections without real bank credentials; connections auto-complete.

This connector is an open finance data/aggregation transport: providers,
customers, consents, accounts, transactions. It is NOT a payment-initiation
seam and must never be presented as one.
"""
from __future__ import annotations

import base64
import os
import time
from typing import Any

import httpx

DEFAULT_API_BASE = "https://www.saltedge.com/api/v6"
USER_AGENT = "paari-open-finance/4.1"
_SIGNING_SKEW_SECONDS = 60  # docs: +1 minute recommended, max 1 hour


class SaltEdgeConfigError(RuntimeError):
    """Salt Edge credentials or configuration are unavailable."""


class SaltEdgeUpstreamError(RuntimeError):
    """Salt Edge returned an error status. Carries the HTTP status."""

    def __init__(self, status_code: int, message: str):
        super().__init__(f"Salt Edge returned HTTP {status_code}: {message}")
        self.status_code = status_code
        self.message = message


def _rsa_sign(private_key_pem: bytes, message: str) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
    )

    key = load_pem_private_key(private_key_pem, password=None)
    return base64.b64encode(
        key.sign(message.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")


class SaltEdgeClient:
    def __init__(self, app_id: str = "", secret: str = "",
                 api_base: str | None = None, private_key_path: str = ""):
        self.app_id = app_id or os.getenv("SALTEDGE_APP_ID", "")
        self.secret = secret or os.getenv("SALTEDGE_SECRET", "")
        self.api_base = (api_base or os.getenv("SALTEDGE_API_BASE_URL", DEFAULT_API_BASE)).rstrip("/")
        self.private_key_path = private_key_path or os.getenv("SALTEDGE_SIGNING_KEY_PATH", "")
        if not (self.app_id and self.secret):
            raise SaltEdgeConfigError(
                "Set SALTEDGE_APP_ID and SALTEDGE_SECRET "
                "(App-id + Secret from the Salt Edge dashboard)"
            )
        self._private_key_pem: bytes | None = None
        if self.private_key_path:
            try:
                with open(self.private_key_path, "rb") as fh:
                    self._private_key_pem = fh.read()
            except OSError as exc:
                raise SaltEdgeConfigError(
                    f"Cannot read SALTEDGE_SIGNING_KEY_PATH {self.private_key_path!r}: {exc}"
                ) from exc

    def _headers(self, expires_at: int, signature: str | None) -> dict[str, str]:
        headers = {
            "App-id": self.app_id,
            "Secret": self.secret,
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if signature is not None:
            headers["Expires-at"] = str(expires_at)
            headers["Signature"] = signature
        return headers

    def request(self, method: str, path: str, *, payload: dict | None = None,
                params: dict[str, Any] | None = None, sign: bool = True) -> Any:
        """Perform one API call. When a signing key is configured (and ``sign``
        is true), the request is signed per the docs; otherwise it relies on
        the App-id/Secret header pair, which Test/Pending clients accept
        unsigned."""
        import json as _json
        from urllib.parse import urlencode

        method = method.upper()
        query = ""
        if params:
            query = "?" + urlencode({k: v for k, v in params.items() if v is not None})
        post_body = ""
        content: bytes | None = None
        if payload is not None:
            post_body = _json.dumps(payload)
            content = post_body.encode("utf-8")
        original_url = f"{self.api_base}{path}{query}"

        expires_at = int(time.time()) + _SIGNING_SKEW_SECONDS
        signature: str | None = None
        if sign and self._private_key_pem:
            # Signature string: Expires-at|request_method|original_url|post_body
            to_sign = "|".join((str(expires_at), method, original_url, post_body))
            signature = _rsa_sign(self._private_key_pem, to_sign)

        headers = self._headers(expires_at, signature)
        # Send the exact signed bytes rather than letting httpx re-serialize.
        headers.pop("Content-Type", None)
        if content is not None:
            headers["Content-Type"] = "application/json"

        with httpx.Client(timeout=30.0) as client:
            response = client.request(
                method,
                original_url,
                content=content,
                headers=headers,
            )
        if response.status_code >= 400:
            raise SaltEdgeUpstreamError(response.status_code, response.text[:300])
        return response.json() if response.content else {}

    # --- Discovery ----------------------------------------------------------
    def providers(self, *, sandbox: bool = True, limit: int = 100,
                  country: str | None = None) -> Any:
        """List providers. For Test/Pending clients this surfaces the
        ``fake_*`` sandbox providers usable for connection tests."""
        params: dict[str, Any] = {"limit": limit}
        if sandbox:
            params["sandbox"] = "true"
        if country:
            params["country"] = country
        return self.request("GET", "/providers", params=params)

    def provider(self, provider_code: str) -> Any:
        return self.request("GET", f"/providers/{provider_code}")

    def countries(self, limit: int = 100) -> Any:
        return self.request("GET", "/countries", params={"limit": limit})

    # --- Customers ----------------------------------------------------------
    def create_customer(self, identifier: str, email: str | None = None) -> Any:
        data: dict[str, Any] = {"identifier": identifier}
        if email:
            data["email"] = email
        return self.request("POST", "/customers", payload={"data": data})

    def show_customer(self, customer_id: str) -> Any:
        return self.request("GET", f"/customers/{customer_id}")

    # --- Consents (account aggregation) --------------------------------------
    def create_connect_session(self, customer_id: str,
                               scopes: list[str] | None = None,
                               from_date: str = "2024-11-10",
                               return_to: str | None = None) -> Any:
        """Start a Salt Edge Connect widget session (API v6).

        v6 replaced the v5 ``/connect_sessions/create`` and the Partners
        ``/lead_sessions/create`` with a single ``POST /connections/connect``
        that returns a ``data.connect_url`` to redirect the user to. v6 no
        longer supports Direct API; the widget is the supported consent path.

        v6 consent scopes are ``accounts`` / ``holder_info`` / ``transactions``
        (NOT the v5 ``account_details`` / ``transactions_details``), and
        ``from_date`` must be >= 2024-11-10 per the live API's current
        validation (the floor moved 2024-11-07 -> 2024-11-08 on 2026-11-28,
        -> 2024-11-10 on 2026-11-30 as Salt Edge tightens the window).

        ``return_to`` is mandatory per the current API: ``data.attempt`` must
        carry a non-empty ``return_to`` URL, otherwise the upstream rejects the
        session with ``WrongRequestFormat``. Pass a reachable HTTPS callback
        (e.g. your tunnel URL's ``/integrations/saltedge/callback``).
        """
        if not return_to:
            raise SaltEdgeConfigError(
                "create_connect_session requires return_to: the live Salt Edge v6 "
                "API rejects empty attempt objects (WrongRequestFormat); pass a "
                "reachable HTTPS callback URL.")
        consent_scopes = scopes or ["accounts", "transactions"]
        data: dict[str, Any] = {
            "customer_id": customer_id,
            "consent": {"scopes": consent_scopes, "from_date": from_date},
            "attempt": {"return_to": return_to},
        }
        return self.request("POST", "/connections/connect", payload={"data": data})

    # --- Connections (result of a completed Connect widget) -----------------
    def list_connections(self, customer_id: str | None = None, *,
                         from_id: str | None = None, per_page: int = 100) -> Any:
        """List connections, optionally filtered by customer.

        This is how the client discovers the ``connection_id`` created when a
        user completes the Connect widget at ``connect_url`` — the session
        response itself only carries the URL, not the resulting connection.
        """
        params: dict[str, Any] = {"per_page": per_page}
        if customer_id:
            params["customer_id"] = customer_id
        if from_id:
            params["from_id"] = from_id
        return self.request("GET", "/connections", params=params)

    def show_connection(self, connection_id: str) -> Any:
        return self.request("GET", f"/connections/{connection_id}")

    def remove_connection(self, connection_id: str) -> Any:
        return self.request("DELETE", f"/connections/{connection_id}")

    # --- Consent lifecycle ---------------------------------------------------
    def list_consents(self, customer_id: str | None = None,
                     connection_id: str | None = None) -> Any:
        params: dict[str, Any] = {}
        if customer_id:
            params["customer_id"] = customer_id
        if connection_id:
            params["connection_id"] = connection_id
        return self.request("GET", "/consents", params=params)

    def revoke_consent(self, consent_id: str, *,
                       customer_id: str | None = None,
                       connection_id: str | None = None) -> Any:
        """Revoke a data-access consent. After revocation the connection's
        accounts stop updating and retrieval should be rejected.

        The live v6 API requires ``customer_id`` or ``connection_id`` as a
        query parameter on the revoke call (2026-11-28 verification: without
        it the upstream returns 400 WrongRequestFormat "connection_id
        parameter or customer_id must be present"), so pass at least one.
        """
        params: dict[str, str] = {}
        if customer_id:
            params["customer_id"] = customer_id
        if connection_id:
            params["connection_id"] = connection_id
        return self.request("PUT", f"/consents/{consent_id}/revoke", params=params or None)

    def initiate_consents(self, customer_id: str, provider_code: str,
                          scopes: list[str] | None = None) -> Any:
        """Deprecated: Salt Edge v6 has no ``POST /consents`` endpoint (404).

        Retained for backward compatibility only. New code must use
        :meth:`create_connect_session`, which targets ``/connections/connect``.
        """
        data: dict[str, Any] = {
            "customer_id": customer_id,
            "provider_code": provider_code,
        }
        if scopes:
            data["scopes"] = scopes
        return self.request("POST", "/consents", payload={"data": data})

    def show_consent(self, consent_id: str) -> Any:
        return self.request("GET", f"/consents/{consent_id}")

    # --- Consented financial data -------------------------------------------
    def accounts(self, customer_id: str, connection_id: str) -> Any:
        return self.request("GET", "/accounts", params={
            "customer_id": customer_id, "connection_id": connection_id,
        })

    def transactions(self, customer_id: str, connection_id: str,
                     account_id: str | None = None, *, from_date: str | None = None,
                     to_date: str | None = None, limit: int = 100) -> Any:
        params: dict[str, Any] = {
            "customer_id": customer_id, "connection_id": connection_id, "limit": limit,
        }
        if account_id:
            params["account_id"] = account_id
        if from_date:
            params["from_date"] = from_date
        if to_date:
            params["to_date"] = to_date
        return self.request("GET", "/transactions", params=params)
