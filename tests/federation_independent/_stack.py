"""Two independently-deployed Paari control planes in one process space.

Each "deployment" is a real, separately-configured uvicorn subprocess with:
  * its own SQLite database file (migrated to its own alembic head),
  * its own admin API key,
  * its own managed KMS/HSM vault (simulated, per-tenant, per-process),
  * its own federation service credential,
  * its own per-org reference-autonomous provider,
  * its own beneficiary hash salt.

Deployment A = the PAYER organization (org-abc-001): owns the issuing agent,
the signed user mandate, the provider instrument binding, and the governed
payment execution path. Runs in sandbox (no receiver enforcement) so its
in-process path only checks agent/mandate/treasury/policy.
Deployment B = the RECEIVER organization (org-glb-002): owns its managed
org signing key, pins A's public key, verifies the incoming authority,
seeds its own receiver + beneficiary registry, signs its acceptance, and
ingests the signed outcome. Neither deployment ever reads the other's
database or holds the other's private key.

Onboarding uses the *existing* governed surfaces only:
  /parents/register + approve (admin key), /v1/orgs, legacy /agents/register
  + /auth challenge/verify, /v1/mandates (signed) + provider binding,
  /control/v1/admin-keys, /control/v1/receivers/*,
  /control/v1/federation/authority/* (managed org keys),
  /control/v1/federation/remote/* (cross-deployment exchange + execution).

Honesty boundary: two processes + two databases on one host prove
application-level independence (no shared DB, no shared private keys,
independent trust registries), NOT independent hosting, mTLS transport, or
certified cloud KMS.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_sdk_root = ROOT / "sdk"
if str(_sdk_root) not in sys.path:
    sys.path.insert(0, str(_sdk_root))

import httpx  # noqa: E402

from paari_agent.crypto import (  # noqa: E402
    canonical_json,
    fingerprint,
    generate_keypair,
    sign_delegation,
    sign_text,
)

# Shared, operator-visible constants so the test layer can correlate.
ORG_A = "org-abc-001"      # issuer / payer organization
ORG_B = "org-glb-002"      # receiver / supplier organization
MERCHANT = "Global Supplier"
CURRENCY = "INR"
AMOUNT = 185000           # ₹1,850.00 - the supplier invoice
DELEGATION_CAP = 2_000_000


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sha_secret(seed: str, length: int = 48) -> str:
    import hashlib
    return hashlib.sha256(seed.encode()).hexdigest()[:length]


class _Deployment:
    """One separately-administered Paari control plane."""

    def __init__(self, tag: str, org: str, workdir: Path) -> None:
        self.tag = tag
        self.org = org
        self.workdir = workdir
        self.db_path = workdir / f"paari_{tag}.db"
        self.admin_key = f"{'abc' if tag == 'a' else 'glb'}-admin-{uuid.uuid4().hex[:16]}"
        self.federation_credential = f"{tag}-fed-{uuid.uuid4().hex[:24]}"
        self.beneficiary_salt = _sha_secret(f"{tag}-beneficiary-salt-{uuid.uuid4().hex[:8]}")
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen | None = None
        self.http: httpx.Client | None = None
        # KMS outage flag file (PAARI_KMS_HSM_DOWN_FILE): while this file
        # exists on disk the deployment's managed federation vault fails
        # closed; deleting it restores service without a restart.
        self.kms_down_flag: Path | None = None
        # onboarding state (populated by TwoDeploymentStack.onboard)
        self.parent_id: str = ""
        self.parent_priv: str = ""
        self.agent_id: str = ""
        self.agent_priv: str = ""
        self.agent_pub: str = ""
        self.credential_jwt: str = ""
        self.session_token: str = ""
        self.mandate_id: str = ""
        self.user_priv: str = ""
        self.user_pub: str = ""
        self.control_key: str = ""
        self.receiver_id: str = ""
        self.beneficiary_id: str = ""
        self.org_key_view: dict = {}

    # ------------------------------------------------------------------ boot
    def _env(self, kms_unavailable: bool) -> dict:
        db_url = f"sqlite:///{self.db_path.as_posix()}"
        env = {
            **os.environ,
            "PYTHONIOENCODING": "utf-8",
            "PYTHONPATH": str(ROOT),
            # PAARI_DATABASE_URL overrides DATABASE_URL in resolve_database_url();
            # pin BOTH to this deployment's own file so an ambient test DB
            # (set by the pytest harness) can never be inherited. Both
            # "independent" deployments must physically hit their own file.
            "PAARI_DATABASE_URL": db_url,
            "DATABASE_URL": db_url,
            "ALEMBIC_URL": db_url,
            "PAARI_ADMIN_API_KEY": self.admin_key,
            "PAARI_ENV": "sandbox",
            "PAARI_MODE": "autonomous",
            "PAARI_REQUIRE_USER_MANDATE": "1",
            "PAARI_REQUIRE_SIGNED_MANDATE": "1",
            "PAARI_AGENTIC_PROVIDER": "app.providers.reference_autonomous:ReferenceAutonomousProvider",
            f"PAARI_AGENTIC_PROVIDER__{self.org.upper().replace('-', '')}":
                "app.providers.reference_autonomous:ReferenceAutonomousProvider",
            "PAARI_FEDERATION_SERVICE_CREDENTIAL": self.federation_credential,
            "PAARI_BENEFICIARY_HASH_SECRET": self.beneficiary_salt,
            "PAARI_FEDERATION_TTL_MAX_MINUTES": "30",
            "PAARI_HOME_JURISDICTION": "IN",
        }
        # Ambient vars from the host shell must never leak into a deployment.
        for k in ("PAARI_LIVE", "PAARI_FEDERATION_ENFORCEMENT",
                  "PAARI_REQUIRE_REQUEST_PROOF", "PAARI_CONTROL_PLANE_ENFORCEMENT"):
            env.pop(k, None)
        if kms_unavailable:
            env["PAARI_KMS_HSM_UNAVAILABLE"] = "1"
        else:
            env.pop("PAARI_KMS_HSM_UNAVAILABLE", None)
        # Persistent outage-flag file: the running server consults this path
        # (PAARI_KMS_HSM_DOWN_FILE) before every managed signing operation.
        if self.kms_down_flag is None:
            self.kms_down_flag = self.workdir / f"kms_down_{self.tag}.flag"
        env["PAARI_KMS_HSM_DOWN_FILE"] = self.kms_down_flag.as_posix()
        return env

    def set_kms_unavailable(self, down: bool) -> None:
        """Flip this deployment's managed KMS up/down at runtime (no restart):
        creates/removes the outage flag file the server consults per call."""
        if self.kms_down_flag is None:
            self.kms_down_flag = self.workdir / f"kms_down_{self.tag}.flag"
        if down:
            self.kms_down_flag.write_text(f"{self.tag} KMS outage\n")
        elif self.kms_down_flag.exists():
            try:
                self.kms_down_flag.unlink()
            except OSError:
                pass

    def migrate(self) -> None:
        res = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=ROOT, env=self._env(False), capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"[{self.tag}] alembic upgrade failed:\n{res.stderr[-1500:]}")

    def start(self, *, kms_unavailable: bool = False) -> None:
        kwargs: dict = dict(cwd=ROOT, env=self._env(kms_unavailable))
        if os.name == "nt":
            # Own process group -> _kill_process_tree can taskkill /T the
            # whole uvicorn tree reliably (no orphaned SQLite handles).
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(self.port)],
            **kwargs,
        )
        self.http = httpx.Client(base_url=self.base_url, timeout=60.0)
        deadline = time.time() + 90
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"[{self.tag}] server exited early (code {self.proc.returncode}); "
                    "check that the tree boots a standalone sandbox deployment")
            try:
                r = self.http.get("/health")
                if r.status_code == 200 and r.json().get("database") == "up":
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"[{self.tag}] server never became healthy at {self.base_url}")

    # ------------------------------------------------------------ onboarding
    def _create_parent(self) -> None:
        self.parent_priv, self.parent_pub = generate_keypair()
        r = self.http.post("/parents/register", json={
            "name": f"{self.tag.upper()} parent authority",
            "parent_type": "company", "contact": f"{self.tag}-ops@example.com",
            "public_key_pem": self.parent_pub,
        })
        r.raise_for_status()
        self.parent_id = r.json()["parent_id"]
        r = self.http.post(f"/parents/{self.parent_id}/approve",
                           headers={"X-Admin-Api-Key": self.admin_key})
        r.raise_for_status()

    def _create_org(self) -> None:
        r = self.http.post("/v1/orgs",
                           json={"org_id": self.org, "name": self.tag.upper(),
                                 "parent_id": self.parent_id},
                           headers={"X-Admin-Api-Key": self.admin_key})
        r.raise_for_status()

    def _register_agent(self) -> None:
        self._spawn_agent_into("self")

    def _spawn_agent_into(self, which: str) -> tuple[str, str]:
        """Register one agent under this deployment's parent + mandate +
        provider binding. Which='self' populates the deployment's primary
        agent fields; which='spawn' returns (agent_id, session_token) for a
        fresh velocity-isolated issuer agent used by the execution tests."""
        now = datetime.now(timezone.utc)
        agent_priv, agent_pub = generate_keypair()
        delegation = {
            "delegation_id": str(uuid.uuid4()),
            "parent_id": self.parent_id,
            "agent_public_key_fingerprint": fingerprint(agent_pub),
            "granted_capabilities": ["make_payment"],
            "payment_limit_minor_units": DELEGATION_CAP,
            "currency": CURRENCY,
            "issued_at": int(now.timestamp()),
            "expires_at": int((now + timedelta(days=30)).timestamp()),
        }
        r = self.http.post("/agents/register", json={
            "name": f"{self.tag.upper()} procurement agent",
            "agent_type": "procurement",
            "purpose": "federated acceptance",
            "public_key_pem": agent_pub,
            "delegation": delegation,
            "delegation_signature_b64": sign_delegation(self.parent_priv, delegation),
        })
        r.raise_for_status()
        data = r.json()
        agent_id = data["agent_card"]["agent_id"]
        credential_jwt = data["credential_jwt"]
        # session token
        r = self.http.post("/auth/challenge", json={"agent_id": agent_id})
        r.raise_for_status()
        nonce = r.json()["nonce"]
        r = self.http.post("/auth/verify", json={
            "agent_id": agent_id, "nonce": nonce,
            "signature_b64": sign_text(agent_priv, nonce),
            "credential_jwt": credential_jwt,
        })
        r.raise_for_status()
        session_token = r.json()["session_token"]
        # signed user mandate + provider binding for THIS agent
        mandate = self._new_signed_mandate_for(agent_id)
        self._bind_provider_for(mandate)
        if which == "self":
            self.agent_id = agent_id
            self.agent_priv, self.agent_pub = agent_priv, agent_pub
            self.credential_jwt = credential_jwt
            self.session_token = session_token
            self.mandate_id = mandate
        return agent_id, session_token

    def spawn_issuer_agent(self) -> str:
        """A fresh velocity-isolated agent (own mandate + provider binding)
        on this deployment, for execution-gate tests that would otherwise
        collide on the agent's per-minute intent velocity window."""
        agent_id, _ = self._spawn_agent_into("spawn")
        return agent_id

    def _new_signed_mandate_for(self, agent_id: str) -> str:
        now = datetime.now(timezone.utc)
        user_priv, user_pub = generate_keypair()
        mandate_id = f"UM-FED-{self.tag}-{uuid.uuid4().hex[:8]}"
        payload = {
            "purpose": "paari_user_payment_mandate",
            "mandate_version": 1,
            "mandate_id": mandate_id,
            "user_id": f"user-{self.tag}-{uuid.uuid4().hex[:6]}",
            "agent_id": agent_id,
            "org_id": self.org,
            "constraints": {
                "currency": CURRENCY,
                "max_per_transaction": DELEGATION_CAP,
                "max_daily_amount": DELEGATION_CAP * 2,
                "max_per_hour": DELEGATION_CAP,
                "max_per_merchant_per_day": DELEGATION_CAP,
                "max_category_per_day": None,
                "allowed_merchants": sorted([MERCHANT]),
                "allowed_categories": sorted([]),
                "require_review_above": None,
            },
            "issued_at": int(now.timestamp()),
            "expires_at": int((now + timedelta(days=30)).timestamp()),
        }
        signature = sign_text(user_priv, canonical_json(payload))
        r = self.http.post("/v1/mandates", json={
            "mandate_id": mandate_id,
            "user_id": payload["user_id"],
            "agent_id": agent_id,
            "max_per_transaction": DELEGATION_CAP,
            "max_daily_amount": DELEGATION_CAP * 2,
            "max_per_hour": DELEGATION_CAP,
            "max_per_merchant_per_day": DELEGATION_CAP,
            "currency": CURRENCY,
            "allowed_merchants": [MERCHANT],
            "allowed_categories": [],
            "valid_from": now.isoformat(),
            "expires_at": (now + timedelta(days=30)).isoformat(),
            "approval_reference": f"federation-consent-{self.tag}",
            "user_public_key_pem": user_pub,
            "mandate_signature_b64": signature,
            "signing_key_id": f"user-key-{self.tag}",
        }, headers={"X-Admin-Api-Key": self.admin_key})
        r.raise_for_status()
        assert r.json().get("signature_valid") is True, r.text
        return mandate_id

    def _bind_provider_for(self, mandate_id: str) -> None:
        r = self.http.post(f"/v1/mandates/{mandate_id}/provider-binding", json={
            "provider": "reference-autonomous",
            "provider_mandate_ref": f"provider-mandate-{mandate_id}",
            "currency": CURRENCY,
            "max_amount_minor_units": DELEGATION_CAP,
        }, headers={"X-Admin-Api-Key": self.admin_key})
        r.raise_for_status()

    def _register_control_key(self) -> None:
        exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        r = self.http.post("/control/v1/admin-keys", json={
            "org_id": self.org, "scopes": ["control:read", "control:write"],
            "expires_at": exp,
        }, headers={"X-Admin-Api-Key": self.admin_key})
        r.raise_for_status()
        self.control_key = r.json()["secret"]

    def _register_receiver(self) -> None:
        """This deployment's own receiver institution + beneficiary registry."""
        _, rec_pub = generate_keypair()
        r = self.http.post("/control/v1/receivers/institutions", json={
            "external_id": f"{self.tag.upper()}-RECV-1",
            "name": f"{self.tag.upper()} receiving institution",
            "rail": "SANDBOX",
            "public_key_pem": rec_pub,
        }, headers=self._ctl())
        r.raise_for_status()
        self.receiver_id = r.json()["receiver_id"]
        r = self.http.post(
            f"/control/v1/receivers/institutions/{self.receiver_id}/approve",
            json={"verification_reference": f"locally-approved-{self.tag}"},
            headers={"X-Admin-Api-Key": self.admin_key, "X-Paari-Org": self.org})
        r.raise_for_status()
        r = self.http.post("/control/v1/receivers/beneficiaries", json={
            "receiver_id": self.receiver_id,
            "alias": MERCHANT,
            "account_reference": f"{self.tag.upper()}-ACCT-1",
            "currency": CURRENCY,
            "max_payment_minor_units": DELEGATION_CAP,
        }, headers=self._ctl())
        r.raise_for_status()
        self.beneficiary_id = r.json()["beneficiary_id"]

    def _register_org_key(self) -> None:
        r = self.http.post("/control/v1/federation/authority/org-keys",
                           json={"note": f"{self.tag} federation signing key v1"},
                           headers=self._ctl())
        r.raise_for_status()
        self._refresh_org_key_view()

    def _refresh_org_key_view(self) -> dict:
        r = self.http.get("/control/v1/federation/authority/org-keys",
                          headers=self._ctl())
        r.raise_for_status()
        self.org_key_view = r.json()
        return self.org_key_view

    def rotate_org_key(self, note: str = "") -> dict:
        r = self.http.post("/control/v1/federation/authority/org-keys/rotate",
                           json={"note": note}, headers=self._ctl())
        r.raise_for_status()
        self._refresh_org_key_view()
        return r.json()

    def list_trust_anchors(self) -> list[dict]:
        r = self.http.get("/control/v1/federation/authority/trust", headers=self._ctl())
        r.raise_for_status()
        return r.json()

    def revoke_trust_anchor(self, anchor_id: str, reason: str = "compromised-key") -> dict:
        r = self.http.post(f"/control/v1/federation/authority/trust/{anchor_id}/revoke",
                           json={"reason": reason}, headers=self._ctl())
        r.raise_for_status()
        return r.json()

    def pin_trust(self, issuer_org: str, public_key_pem: str) -> dict:
        r = self.http.post("/control/v1/federation/authority/trust/pin", json={
            "issuer_org": issuer_org, "public_key_pem": public_key_pem,
            "public_key_algorithm": "ed25519"}, headers=self._ctl())
        r.raise_for_status()
        return r.json()

    # ------------------------------------------------------- federation APIs
    def _fed(self) -> dict:
        return {"X-Paari-Org": self.org,
                "X-Federation-Service-Credential": self.federation_credential}

    def _ctl(self) -> dict:
        return {"X-Paari-Control-Key": self.control_key, "X-Paari-Org": self.org}

    @property
    def active_key_fingerprint(self) -> str:
        return self.org_key_view["active_key"]["fingerprint"]

    @property
    def active_key_pem(self) -> str:
        return self.org_key_view["active_key"]["public_key_pem"]

    def build_registration(self, target_org: str, attested_fp: str,
                           channel: str = "offline-scratchpad") -> dict:
        r = self.http.post("/control/v1/federation/remote/registration/build", json={
            "target_org": target_org, "attestation_channel": channel,
            "attested_fingerprint": attested_fp,
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def ingest_registration(self, pkg: dict, attested_fp: str) -> httpx.Response:
        """Returns the raw response - callers inspect status_code for both the
        success (201) and rejection (403/422) paths without raise_for_status."""
        return self.http.post("/control/v1/federation/remote/registration/ingest", json={
            "payload": pkg["payload"], "signature_b64": pkg["signature_b64"],
            "signature_algorithm": pkg.get("signature_algorithm", "ed25519"),
            "attested_fingerprint": attested_fp,
        }, headers=self._fed())

    def issue_authority(self, receiver_org: str, beneficiary_id: str, ref: str, *,
                        amount: int = AMOUNT, ttl_minutes: int = 20,
                        max_authority: int = DELEGATION_CAP,
                        agent_id: str | None = None) -> dict:
        r = self.http.post("/control/v1/federation/remote/authority/issue", json={
            "agent_id": agent_id or self.agent_id, "receiver_org": receiver_org,
            "beneficiary_id": beneficiary_id, "amount_minor_units": amount,
            "currency": CURRENCY, "max_authority_minor_units": max_authority,
            "action": "make_payment", "purpose": f"invoice {ref}",
            "transaction_reference": ref, "mandate_id": self.mandate_id,
            "ttl_minutes": ttl_minutes,
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def receive_authority(self, wire: dict) -> dict:
        r = self.http.post("/control/v1/federation/remote/authority/receive", json={
            "payload": wire["payload"], "payload_digest": wire.get("payload_digest"),
            "signature_b64": wire["signature_b64"],
            "signature_algorithm": wire.get("signature_algorithm", "ed25519"),
            "issuer_org": wire["issuer_org"],
            "issuer_key_fingerprint": wire["issuer_key_fingerprint"],
            "jti": wire["jti"],
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def sign_ack(self, jti: str, issuer_org: str, result: str, *,
                 reason: str = "", amount: int = AMOUNT,
                 token_digest: str = "",
                 verify_reason: str = "AUTHORITY_VERIFIED") -> dict:
        r = self.http.post("/control/v1/federation/remote/acknowledge/sign", json={
            "jti": jti, "result": result, "reason": reason, "issuer_org": issuer_org,
            "amount_minor_units": amount, "currency": CURRENCY,
            "token_payload_digest": token_digest, "verify_reason": verify_reason,
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def receive_ack(self, ack: dict) -> dict:
        r = self.http.post("/control/v1/federation/remote/acknowledge/receive", json={
            "payload": ack["payload"], "signature_b64": ack["signature_b64"],
            "signature_algorithm": ack.get("signature_algorithm", "ed25519"),
            "issuer_key_fingerprint": ack["issuer_key_fingerprint"],
            "sender_org": ack["sender_org"], "jti": ack["jti"],
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def reauth(self) -> None:
        """Refresh the agent's session token (the 15-min TTL can elapse
        between session-stack creation and a later test)."""
        r = self.http.post("/auth/challenge", json={"agent_id": self.agent_id})
        r.raise_for_status()
        nonce = r.json()["nonce"]
        r = self.http.post("/auth/verify", json={
            "agent_id": self.agent_id, "nonce": nonce,
            "signature_b64": sign_text(self.agent_priv, nonce),
            "credential_jwt": self.credential_jwt,
        })
        r.raise_for_status()
        self.session_token = r.json()["session_token"]

    def get_health(self) -> dict:
        r = self.http.get("/health")
        r.raise_for_status()
        return r.json()

    def execute_payment(self, jti: str, *, merchant: str = MERCHANT,
                        idempotency_key: str = "") -> tuple[int, dict]:
        """The P5 gate on the issuer side. Returns (status_code, body)."""
        r = self.http.post(
            f"/control/v1/federation/remote/authority/{jti}/execute-payment",
            json={"merchant": merchant, "idempotency_key": idempotency_key},
            headers=self._fed())
        try:
            body = r.json()
        except (ValueError, json.JSONDecodeError):
            body = {"detail": r.text}
        return r.status_code, body

    def sign_outcome(self, jti: str, final_state: str, provider_payment_id: str,
                     amount: int = AMOUNT) -> dict:
        r = self.http.post("/control/v1/federation/remote/outcome/sign", json={
            "jti": jti, "final_state": final_state,
            "provider_payment_id": provider_payment_id,
            "amount_minor_units": amount, "currency": CURRENCY,
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def receive_outcome(self, outcome: dict) -> dict:
        r = self.http.post("/control/v1/federation/remote/outcome/receive", json={
            "payload": outcome["payload"], "signature_b64": outcome["signature_b64"],
            "signature_algorithm": outcome.get("signature_algorithm", "ed25519"),
            "issuer_key_fingerprint": outcome["issuer_key_fingerprint"],
            "sender_org": outcome["sender_org"], "jti": outcome["jti"],
        }, headers=self._fed())
        r.raise_for_status()
        return r.json()

    def list_received_authorities(self) -> list[dict]:
        r = self.http.get("/control/v1/federation/remote/authority/received",
                          headers=self._fed())
        r.raise_for_status()
        return r.json()

    def list_issued_authorities(self) -> list[dict]:
        """Issuer's own issued-authority records (independent audit side)."""
        r = self.http.get("/control/v1/federation/authority/list", headers=self._ctl())
        r.raise_for_status()
        return r.json()

    def sign_reject(self, jti: str, issuer_org: str, *, reason: str,
                     amount: int = AMOUNT, token_digest: str = "",
                     verify_reason: str = "AUTHORITY_VERIFIED") -> dict:
        return self.sign_ack(jti, issuer_org, "REJECT", reason=reason,
                             amount=amount, token_digest=token_digest,
                             verify_reason=verify_reason)

    def anchor_for(self, issuer_org: str) -> dict | None:
        for a in self.list_trust_anchors():
            if a["pinned_org_id"] == issuer_org and a["status"] == "ACTIVE":
                return a
        return None

    def list_outcomes(self) -> list[dict]:
        r = self.http.get("/control/v1/federation/remote/outcomes/received",
                          headers=self._fed())
        r.raise_for_status()
        return r.json()

    # --------------------------------------------------------------- teardown
    def stop(self) -> None:
        if self.http is not None:
            try:
                self.http.close()
            except Exception:
                pass
            self.http = None
        if self.proc is not None:
            self._kill_process_tree(self.proc)
            self.proc = None

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen) -> None:
        """Terminate the deployment reliably. On Windows, uvicorn's parent
        process can leave its worker child (and its SQLite file handle)
        alive after a bare terminate/kill, which then orphans the DB and
        leaks the port. Kill the whole process tree instead."""
        pid = proc.pid
        if os.name == "nt":
            # /T kills the child tree, /F force. Ignore failures: the process
            # may already be dead.
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                           capture_output=True)
        else:
            try:
                import signal
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


class TwoDeploymentStack:
    """Both deployments booted + onboarded; tests talk to each by HTTP."""

    def __init__(self, workdir: Path | None = None) -> None:
        if workdir is None:
            workdir = (ROOT / ".agnes" / "work" / "federation_independent"
                       / uuid.uuid4().hex[:8])
        self.workdir = workdir
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.a = _Deployment("a", ORG_A, self.workdir)
        self.b = _Deployment("b", ORG_B, self.workdir)

    def boot(self, *, kms_a_down: bool = False, kms_b_down: bool = False) -> None:
        for dep in (self.a, self.b):
            dep.migrate()
        self.a.start(kms_unavailable=kms_a_down)
        self.b.start(kms_unavailable=kms_b_down)

    def onboard(self) -> None:
        pa, pb = self.a, self.b
        # --- Deployment A (issuer / payer) ---
        # A skips the local receiver check (sandbox default), so it needs no
        # local receiver/beneficiary; it just needs its agent, mandate,
        # provider binding, and a managed org signing key.
        pa._create_parent()
        pa._create_org()
        pa._register_control_key()
        pa._register_agent()   # registers + auths + mandate + provider binding
        pa._register_org_key()
        # --- Deployment B (receiver / supplier) ---
        # B owns the receiver + beneficiary that the authority binds to; its
        # verify_remote_claims checks that beneficiary in B's own registry.
        pb._create_parent()
        pb._create_org()
        pb._register_control_key()
        pb._register_receiver()
        pb._register_org_key()

    # Out-of-band operator channel: both operators exchange the two active
    # key fingerprints on a verified offline channel (the whole point of
    # attestation). The harness models that channel with a shared dict.
    def out_of_band_fingerprints(self) -> dict:
        return {"a": self.a.active_key_fingerprint, "b": self.b.active_key_fingerprint}

    # The authority token binds to B's beneficiary; A's path skips its own
    # receiver check so the same id flows through B's verification.
    @property
    def authority_beneficiary_id(self) -> str:
        return self.b.beneficiary_id

    def establish_trust(self) -> dict:
        """Model the out-of-band operator channel: both deployments attest the
        counterparty's active-key fingerprint on a verified offline channel,
        build a signed registration package, and pin it as a trust anchor.
        Returns the pinned fingerprints for evidence."""
        oob = self.out_of_band_fingerprints()
        a_pkg = self.a.build_registration(target_org=ORG_B, attested_fp=oob["a"])
        ra = self.b.ingest_registration(a_pkg, oob["a"])
        ra.raise_for_status()
        b_pkg = self.b.build_registration(target_org=ORG_A, attested_fp=oob["b"])
        rb = self.a.ingest_registration(b_pkg, oob["b"])
        rb.raise_for_status()
        return {
            "a_pinned_on_b": ra.json(),
            "b_pinned_on_a": rb.json(),
            "a_fingerprint": oob["a"],
            "b_fingerprint": oob["b"],
        }

    def close(self) -> None:
        self.a.stop()
        self.b.stop()
        for f in list(self.workdir.glob("paari_*.db")):
            for suffix in ("", "-wal", "-shm"):
                p = self.workdir / f"{f.name}{suffix}"
                try:
                    p.unlink()
                except OSError:
                    pass


__all__ = ["TwoDeploymentStack", "_Deployment", "ORG_A", "ORG_B", "MERCHANT",
           "CURRENCY", "AMOUNT", "DELEGATION_CAP"]
