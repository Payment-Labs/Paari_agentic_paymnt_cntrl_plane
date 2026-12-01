"""Focused tests for the Salt Edge v6 Open Finance connector.

Deterministic mocked upstream: no live Salt Edge calls. Covers the
connect-session flow plus the connection read-back and consent revocation
endpoints that close out the G2 Salt Edge data-retrieval path.

The connector builds its own ``httpx.Client`` inside ``request()`` and uses
it as a context manager, so the mock here patches ``httpx.Client`` with a
factory returning a context-manager object that records the outbound call.
"""
from __future__ import annotations

import json

import httpx
import pytest

import app.integrations.saltedge.client as mod
from app.integrations.saltedge.client import SaltEdgeClient, SaltEdgeUpstreamError

APP_ID = "se-app-id"
SECRET = "se-secret"


def _default_handler(request: httpx.Request) -> httpx.Response:
    # The connector sends absolute URLs under /api/v6; match on the full path.
    path = request.url.path
    if path == "/api/v6/connections/connect" and request.method == "POST":
        return httpx.Response(200, json={
            "data": {"connect_url": "https://se.saltedge.com/connect/x",
                     "expires_at": "2026-12-01T00:00:00Z"}})
    if path == "/api/v6/connections" and request.method == "GET":
        return httpx.Response(200, json={"data": [
            {"id": "CONN-1", "customer_id": "CUST-1", "provider_code": "fakebank_simple_xf",
             "status": "active", "consent_id": "CONSENT-1"}]})
    if path == "/api/v6/connections/CONN-1" and request.method == "GET":
        return httpx.Response(200, json={"id": "CONN-1", "status": "active",
                                        "customer_id": "CUST-1"})
    if path == "/api/v6/connections/CONN-1" and request.method == "DELETE":
        return httpx.Response(200, json={"id": "CONN-1", "status": "removed"})
    if path == "/api/v6/consents/CONSENT-1/revoke" and request.method == "PUT":
        return httpx.Response(200, json={"id": "CONSENT-1", "status": "revoked"})
    if path == "/api/v6/consents" and request.method == "GET":
        return httpx.Response(200, json={"data": [{"id": "CONSENT-1", "status": "active"}]})
    if path == "/api/v6/accounts":
        return httpx.Response(200, json={"data": [
            {"id": "ACC-1", "currency": "EUR", "account_number": "42", "type": "checking"}]})
    if path == "/api/v6/transactions":
        return httpx.Response(200, json={"data": [
            {"id": "TXN-1", "amount": "10.00", "currency": "EUR", "posted_at": "2026-11-01",
             "type": "debit", "description": "Coffee"}]})
    return httpx.Response(404, json={"message": f"no mock for {request.method} {path}"})


@pytest.fixture
def recorded(monkeypatch):
    state: dict = {"last": None}

    class _MockClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def request(self, method, url, **kw):
            state["last"] = (method, url, kw.get("headers"))
            return _default_handler(httpx.Request(method, url))

    monkeypatch.setattr(mod.httpx, "Client", _MockClient)
    return state


def _make() -> SaltEdgeClient:
    return SaltEdgeClient(app_id=APP_ID, secret=SECRET,
                          api_base="https://www.saltedge.com/api/v6")


def test_create_connect_session_returns_connect_url(recorded):
    result = _make().create_connect_session("CUST-1", return_to="https://paari.test/callback")
    assert result["data"]["connect_url"].startswith("https://")
    method, url, headers = recorded["last"]
    assert method == "POST" and url.endswith("/connections/connect")
    assert headers["App-id"] == APP_ID
    assert headers["Secret"] == SECRET
    assert "Signature" not in headers  # unsigned Test/Pending client


def test_create_connect_session_requires_return_to(recorded):
    from app.integrations.saltedge.client import SaltEdgeConfigError
    with pytest.raises(SaltEdgeConfigError):
        _make().create_connect_session("CUST-1")  # no return_to -> upstream would 400


def test_list_connections_filters_by_customer(recorded):
    data = _make().list_connections("CUST-1")["data"]
    assert data[0]["id"] == "CONN-1"
    method, url, _ = recorded["last"]
    assert "customer_id=CUST-1" in url


def test_show_and_remove_connection(recorded):
    assert _make().show_connection("CONN-1")["status"] == "active"
    assert _make().remove_connection("CONN-1")["status"] == "removed"


def test_revoke_consent_calls_put(recorded):
    result = _make().revoke_consent("CONSENT-1", customer_id="CUST-1")
    assert result["status"] == "revoked"
    method, url, _ = recorded["last"]
    assert method == "PUT" and url.endswith("/consents/CONSENT-1/revoke?customer_id=CUST-1")


def test_revoke_consent_requires_a_scope_param(recorded):
    # No customer_id / connection_id -> upstream would 400; client omits the query.
    _make().revoke_consent("CONSENT-1")
    method, url, _ = recorded["last"]
    assert method == "PUT"
    assert "?" not in url


def test_normalize_saltedge_accounts_preserves_fields():
    """The Salt Edge v6 account shape (currency_code/nature/extra.*) must not
    lose the account id, currency, or type when Paari normalizes it."""
    from app.financial_context.normalizer import normalize_saltedge_accounts
    payload = {"accounts": [{
        "id": "1948999599104465435",
        "connection_id": "1948999498038516040",
        "name": "Simple account 1 MasterCard",
        "nature": "card",
        "balance": 1998.11,
        "currency_code": "EUR",
        "extra": {
            "iban": "DE11100110012612442222",
            "status": "active",
            "holder_name": "John Smith",
            "account_number": "123456",
            "balance_updated_at": "2026-11-28T15:00:33Z",
        },
        "created_at": "2026-11-28T15:00:33Z",
    }]}
    out = normalize_saltedge_accounts(payload, source="salt_edge")
    acct = out["accounts"][0]
    assert acct["provider_account_id"] == "1948999599104465435"
    assert acct["currency"] == "EUR"
    assert acct["account_type"] == "card"
    assert acct["balance"] == 1998.11
    assert acct["status"] == "active"
    assert acct["holder_name"] == "John Smith"
    assert acct["masked_account_number"] == "3456"
    assert "iban" not in json.dumps(out)  # full IBAN must not be carried forward


def test_accounts_and_transactions_normalized_shapes(recorded):
    assert _make().accounts("CUST-1", "CONN-1")["data"][0]["id"] == "ACC-1"
    assert _make().transactions("CUST-1", "CONN-1")["data"][0]["id"] == "TXN-1"


def test_upstream_404_raises_typed_error(recorded):
    with pytest.raises(SaltEdgeUpstreamError) as exc:
        _make().request("GET", "/unknown-thing")
    assert exc.value.status_code == 404
