"""Yapily Open Banking connector tests: config gate, transport, admin gate."""
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from app.integrations.yapily.client import YapilyClient


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("PAARI_ADMIN_API_KEY", "local-admin-key")
    app = FastAPI()
    from app.integrations.yapily import router as yapily_router
    app.include_router(yapily_router.router)
    return TestClient(app)


def test_status_reports_yapily_configuration_without_secrets(monkeypatch):
    monkeypatch.setenv("YAPILY_ENABLED", "true")
    monkeypatch.setenv("YAPILY_APPLICATION_ID", "app-id")
    monkeypatch.setenv("YAPILY_APPLICATION_SECRET", "app-secret")

    response = _client(monkeypatch).get("/integrations/yapily/status")

    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is True
    assert body["credentials_configured"] is True
    assert body["mode"] == "sandbox"
    # No secret material must leak through the status endpoint.
    assert "app-secret" not in response.text


def test_institutions_requires_admin_key(monkeypatch):
    monkeypatch.setenv("YAPILY_ENABLED", "true")
    monkeypatch.setenv("YAPILY_APPLICATION_ID", "app-id")
    monkeypatch.setenv("YAPILY_APPLICATION_SECRET", "app-secret")

    response = _client(monkeypatch).get("/integrations/yapily/institutions")

    assert response.status_code == 401


def test_institutions_disabled_returns_503(monkeypatch):
    monkeypatch.setenv("YAPILY_ENABLED", "false")
    monkeypatch.setenv("YAPILY_APPLICATION_ID", "app-id")
    monkeypatch.setenv("YAPILY_APPLICATION_SECRET", "app-secret")

    response = _client(monkeypatch).get(
        "/integrations/yapily/institutions", headers={"X-Paari-Admin-Key": "local-admin-key"}
    )

    assert response.status_code == 503


def test_institutions_missing_credentials_returns_503(monkeypatch):
    monkeypatch.setenv("YAPILY_ENABLED", "true")
    monkeypatch.delenv("YAPILY_APPLICATION_ID", raising=False)
    monkeypatch.delenv("YAPILY_APPLICATION_SECRET", raising=False)

    response = _client(monkeypatch).get(
        "/integrations/yapily/institutions", headers={"X-Paari-Admin-Key": "local-admin-key"}
    )

    assert response.status_code == 503


@respx.mock
def test_yapily_client_sends_basic_auth_headers(monkeypatch):
    monkeypatch.setenv("YAPILY_APPLICATION_ID", "app-id")
    monkeypatch.setenv("YAPILY_APPLICATION_SECRET", "app-secret")
    route = respx.get("https://api.yapily.com/institutions").mock(
        return_value=Response(200, json={"meta": {"tracingId": "abc"}, "data": {"content": []}})
    )

    result = YapilyClient().institutions(limit=5)

    assert route.called
    last_request = route.calls.last.request
    # Basic auth is set via httpx auth, so the Authorization header carries it.
    assert last_request.url.params["limit"] == "5"
    assert "Authorization" in last_request.headers
    assert result["data"]["content"] == []
