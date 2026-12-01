"""Salt Edge connector tests: config gate, transport, admin gate, signing."""
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from app.integrations.saltedge.client import SaltEdgeClient, SaltEdgeConfigError


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("PAARI_ADMIN_API_KEY", "local-admin-key")
    app = FastAPI()
    from app.integrations.saltedge import router as saltedge_router
    app.include_router(saltedge_router.router)
    return TestClient(app)


def test_status_reports_saltedge_configuration_without_secrets(monkeypatch):
    monkeypatch.setenv("SALTEDGE_ENABLED", "true")
    monkeypatch.setenv("SALTEDGE_APP_ID", "app-id")
    monkeypatch.setenv("SALTEDGE_SECRET", "app-secret")
    monkeypatch.delenv("SALTEDGE_SIGNING_KEY_PATH", raising=False)

    response = _client(monkeypatch).get("/integrations/saltedge/status")

    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is True
    assert body["credentials_configured"] is True
    assert body["signing_configured"] is False
    # No secret material must leak through the status endpoint.
    assert "app-secret" not in response.text


def test_providers_requires_admin_key(monkeypatch):
    monkeypatch.setenv("SALTEDGE_ENABLED", "true")
    monkeypatch.setenv("SALTEDGE_APP_ID", "app-id")
    monkeypatch.setenv("SALTEDGE_SECRET", "app-secret")

    response = _client(monkeypatch).get("/integrations/saltedge/providers")

    assert response.status_code == 401


def test_providers_disabled_returns_503(monkeypatch):
    monkeypatch.setenv("SALTEDGE_ENABLED", "false")
    monkeypatch.setenv("SALTEDGE_APP_ID", "app-id")
    monkeypatch.setenv("SALTEDGE_SECRET", "app-secret")

    response = _client(monkeypatch).get(
        "/integrations/saltedge/providers", headers={"X-Paari-Admin-Key": "local-admin-key"}
    )

    assert response.status_code == 503


def test_providers_missing_credentials_returns_503(monkeypatch):
    monkeypatch.setenv("SALTEDGE_ENABLED", "true")
    monkeypatch.delenv("SALTEDGE_APP_ID", raising=False)
    monkeypatch.delenv("SALTEDGE_SECRET", raising=False)

    response = _client(monkeypatch).get(
        "/integrations/saltedge/providers", headers={"X-Paari-Admin-Key": "local-admin-key"}
    )

    assert response.status_code == 503


def test_client_raises_config_error_without_credentials(monkeypatch):
    monkeypatch.delenv("SALTEDGE_APP_ID", raising=False)
    monkeypatch.delenv("SALTEDGE_SECRET", raising=False)
    monkeypatch.delenv("SALTEDGE_SIGNING_KEY_PATH", raising=False)

    try:
        SaltEdgeClient()
        assert False, "expected SaltEdgeConfigError"
    except SaltEdgeConfigError:
        pass


@respx.mock
def test_saltedge_client_sends_app_id_and_secret_headers(monkeypatch):
    monkeypatch.setenv("SALTEDGE_APP_ID", "app-id")
    monkeypatch.setenv("SALTEDGE_SECRET", "app-secret")
    monkeypatch.delenv("SALTEDGE_SIGNING_KEY_PATH", raising=False)
    route = respx.get("https://www.saltedge.com/api/v6/providers").mock(
        return_value=Response(200, json={"data": [], "meta": {"next_page": 0}})
    )

    result = SaltEdgeClient().providers(sandbox=True, limit=5)

    assert route.called
    request = route.calls.last.request
    assert request.headers["App-id"] == "app-id"
    assert request.headers["Secret"] == "app-secret"
    assert "Signature" not in request.headers
    assert request.url.params["sandbox"] == "true"
    assert result["data"] == []


@respx.mock
def test_saltedge_client_signs_request_when_key_configured(monkeypatch, tmp_path):
    import base64

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    # Generate an RSA keypair for the signing path.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_file = tmp_path / "saltedge_test_key.pem"
    key_file.write_bytes(private_pem)

    monkeypatch.setenv("SALTEDGE_APP_ID", "app-id")
    monkeypatch.setenv("SALTEDGE_SECRET", "app-secret")
    monkeypatch.setenv("SALTEDGE_SIGNING_KEY_PATH", str(key_file))

    route = respx.get("https://www.saltedge.com/api/v6/providers").mock(
        return_value=Response(200, json={"data": [], "meta": {}})
    )

    client = SaltEdgeClient()
    client.providers(sandbox=True, limit=5)

    request = route.calls.last.request
    assert "Signature" in request.headers
    assert "Expires-at" in request.headers
    # Verify the signature actually matches the documented string.
    signature = base64.b64decode(request.headers["Signature"])
    expires_at = request.headers["Expires-at"]
    # The client signs the absolute URL it actually called (base + path + query).
    signed_string = f"{expires_at}|GET|{request.url}|".encode("utf-8")
    public_key = private_key.public_key()
    public_key.verify(signature, signed_string, padding.PKCS1v15(), hashes.SHA256())
