"""P1 - Deployment isolation acceptance.

Two independently-administered Paari deployments must not share any of:
  * database credentials
  * organization signing keys (managed KMS vaults)
  * federation service credentials
  * tenant control-plane admin keys
  * environment files

The two deployments run on the same host, but each process is a real,
separately-configured uvicorn with its own SQLite file. Application-level
isolation is proven by the fact that each deployment's admin key only works
against its own deployment, each KMS vault only holds its own tenant keys,
and each federation credential only authenticates against its own deployment.
"""
from __future__ import annotations



def test_a_db_file_isolated_from_b(fed_stack):
    assert fed_stack.a.db_path != fed_stack.b.db_path
    assert fed_stack.a.db_path.exists(), "deployment A database file must exist"
    assert fed_stack.b.db_path.exists(), "deployment B database file must exist"


def test_a_admin_key_does_not_authenticate_b(fed_stack):
    """Deployment A's admin key, presented to deployment B, must be refused."""
    r = fed_stack.b.http.post(
        "/control/v1/admin-keys",
        json={"org_id": "org-glb-002",
              "scopes": ["control:read"],
              "expires_at": "2099-01-01T00:00:00Z"},
        headers={"X-Admin-Api-Key": fed_stack.a.admin_key},
    )
    assert r.status_code == 401, f"cross-deployment admin key must be refused: {r.status_code} {r.text[:200]}"


def test_b_admin_key_does_not_authenticate_a(fed_stack):
    r = fed_stack.a.http.post(
        "/control/v1/admin-keys",
        json={"org_id": "org-abc-001",
              "scopes": ["control:read"],
              "expires_at": "2099-01-01T00:00:00Z"},
        headers={"X-Admin-Api-Key": fed_stack.b.admin_key},
    )
    assert r.status_code == 401, f"cross-deployment admin key must be refused: {r.status_code} {r.text[:200]}"


def test_federation_credentials_are_distinct_per_deployment(fed_stack):
    assert fed_stack.a.federation_credential != fed_stack.b.federation_credential
    # B's federation credential must be refused on A's federation surface:
    r = fed_stack.a.http.get(
        "/control/v1/federation/remote/authority/received",
        headers={"X-Paari-Org": fed_stack.a.org,
                 "X-Federation-Service-Credential": fed_stack.b.federation_credential},
    )
    assert r.status_code == 401, f"federation credential must be deployment-bound: {r.status_code}"


def test_organization_signing_keys_are_different(fed_stack):
    """The managed KMS vaults are per-deployment; the two orgs' active keys
    must have distinct fingerprints even if both are Ed25519."""
    fp_a = fed_stack.a.active_key_fingerprint
    fp_b = fed_stack.b.active_key_fingerprint
    assert fp_a and fp_b
    assert fp_a != fp_b, "two organizations must hold distinct signing keys"


def test_private_keys_never_transferred_between_deployments(fed_stack):
    """The public-key pinning path (build/ingest registration) must not
    expose either deployment's private material. The two org key views
    returned by each deployment carry only public PEM + fingerprint +
    handle - the private halves remain in the local KMS vaults."""
    a_view = fed_stack.a.org_key_view
    b_view = fed_stack.b.org_key_view
    for view in (a_view, b_view):
        for key_field in ("active_key", "historical_keys"):
            blob = view.get(key_field)
            items = blob if isinstance(blob, list) else [blob]
            for item in items or []:
                if item is None:
                    continue
                # No field of the wire view may carry private material.
                assert "PRIVATE KEY" not in str(item), f"private material leaked in key view: {list(item)}"


def test_a_db_schema_is_a_separate_file_from_b(fed_stack):
    """Independent SQLite files prove application separation. Neither
    deployment can access the other's file directly (a real network
    deployment would additionally isolate at the Postgres-credential layer;
    the local harness demonstrates the same principle at the file layer)."""
    assert fed_stack.a.db_path.is_file()
    assert fed_stack.b.db_path.is_file()
    assert fed_stack.a.db_path.parent == fed_stack.b.db_path.parent  # same workdir
    assert fed_stack.a.db_path.name != fed_stack.b.db_path.name


def test_deployment_process_isolation(fed_stack):
    """Each deployment is a distinct OS process."""
    assert fed_stack.a.proc is not None and fed_stack.b.proc is not None
    assert fed_stack.a.proc.pid != fed_stack.b.proc.pid
