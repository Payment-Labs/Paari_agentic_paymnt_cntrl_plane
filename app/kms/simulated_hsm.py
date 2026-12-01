"""Process-local simulated managed HSM implementing the KmsHsmClient contract.

This is the *non-vendor* adapter that lets the full managed-signing
acceptance programme run hermetically: key creation, rotated signing,
tamper detection, revocation, historical public-key verification,
cross-tenant (workload-identity) isolation, and fail-closed unavailability.

Honesty boundary: this vault lives in process memory. It proves Paari's
managed-signing *workflow* end-to-end (every code path a cloud KMS would
take), but it is NOT provider certification and NOT production key
protection. A real deployment wires AWS KMS/CloudHSM, Azure Managed HSM,
or GCP KMS as a ``KmsHsmClient`` implementation with the same contract.

A deployment can additionally declare, via the operator knob
``PAARI_KMS_HSM_UNAVAILABLE=1``, that its managed key service is down. The
vault then fails closed on every operation, modelling a real KMS outage
that a two-deployment federation test must not fall open on.
"""
from __future__ import annotations

import os
import threading
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.signing_backends import KmsHsmSigningBackend, SigningBackendError


class KmsHsmError(SigningBackendError):
    """A managed-signing operation was refused by the vault (policy, tenant
    isolation, revocation, or unavailability)."""


class _VaultKey:
    __slots__ = ("key_id", "tenant", "version", "status", "private_key",
                 "public_pem", "fingerprint", "created_at", "note")

    def __init__(self, key_id: str, tenant: str, version: int,
                 private_key: Ed25519PrivateKey, public_pem: str,
                 fingerprint: str, note: str = "") -> None:
        self.key_id = key_id
        self.tenant = tenant
        self.version = version
        self.status = "ACTIVE"
        self.private_key = private_key
        self.public_pem = public_pem
        self.fingerprint = fingerprint
        self.created_at = datetime.now(timezone.utc)
        self.note = note

    def to_public_view(self) -> dict:
        """Non-secret descriptor (never exposes key material)."""
        return {
            "key_id": self.key_id,
            "tenant": self.tenant,
            "version": self.version,
            "status": self.status,
            "algorithm": "ed25519",
            "fingerprint": self.fingerprint,
            "created_at": self.created_at.isoformat(),
        }


class SimulatedHsmVault:
    """An in-memory HSM with tenant-scoped Ed25519 signing keys.

    Tenant model: every key belongs to exactly one tenant. All operations
    are checked against the caller's tenant scope, which models workload
    identity + least privilege: an application authenticated as tenant A
    cannot sign with, read, or probe tenant B's keys.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, _VaultKey] = {}
        self.available = True
        self.audit: list[dict] = []

    # -- lifecycle -------------------------------------------------------

    def _audit(self, event: str, key_id: str, detail: dict | None = None) -> None:
        self.audit.append({
            "event": event,
            "key_id": key_id,
            "detail": detail or {},
            "at": datetime.now(timezone.utc).isoformat(),
        })

    @staticmethod
    def _fingerprint(public_pem: str) -> str:
        import hashlib
        return hashlib.sha256(public_pem.encode("ascii")).hexdigest()

    def create_signing_key(self, key_id: str, tenant: str, version: int = 1,
                           note: str = "") -> _VaultKey:
        key_id = (key_id or "").strip()
        tenant = (tenant or "default").strip() or "default"
        if not key_id:
            raise KmsHsmError("a signing key id is required")
        with self._lock:
            self._require_available()
            if key_id in self._keys:
                raise KmsHsmError(f"signing key {key_id!r} already exists; rotate or revoke it first")
            private_key = Ed25519PrivateKey.generate()
            public_pem = private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode("ascii")
            row = _VaultKey(key_id, tenant, version, private_key, public_pem,
                            self._fingerprint(public_pem), note)
            self._keys[key_id] = row
            self._audit("key_created", key_id, {"tenant": tenant, "version": version, "note": note})
            return row

    def has_key(self, key_id: str, tenant: str | None = None) -> bool:
        with self._lock:
            row = self._keys.get(key_id)
            if row is None:
                return False
            if tenant is not None and row.tenant != tenant:
                return False
            return True

    def rotate_signing_key(self, old_key_id: str, new_key_id: str, tenant: str,
                           new_version: int | None = None, note: str = "") -> _VaultKey:
        """Retire ``old_key_id`` (public key retained for verification) and
        create ``new_key_id`` as the active version."""
        with self._lock:
            self._require_available()
            old = self._check_tenant(old_key_id, tenant)
            if old.status != "ACTIVE":
                raise KmsHsmError(f"only an ACTIVE key can be rotated out; {old_key_id!r} is {old.status}")
            self.retire_signing_key(old_key_id, tenant)
            new_version = new_version if new_version is not None else old.version + 1
            new = self.create_signing_key(new_key_id, tenant, version=new_version,
                                           note=note or f"rotation of {old_key_id}")
            self._audit("key_rotated", new_key_id, {
                "tenant": tenant, "retired_key_id": old_key_id, "new_version": new.version})
            return new

    def revoke_signing_key(self, key_id: str, tenant: str, reason: str = "") -> _VaultKey:
        """Mark a key REVOKED: it can no longer produce signatures. Its
        public key stays resolvable so previously-issued signatures remain
        verifiable (revocation is not key deletion)."""
        with self._lock:
            self._require_available()
            row = self._check_tenant(key_id, tenant)
            if row.status == "REVOKED":
                raise KmsHsmError(f"key {key_id!r} is already revoked")
            row.status = "REVOKED"
            row.note = reason or row.note
            self._audit("key_revoked", key_id, {"tenant": tenant, "reason": reason})
            return row

    # -- operations --------------------------------------------------------

    def env_unavailable(self) -> bool:
        """Operator-declared outage. Two seams (read per call, so tests can
        flip the outage on a running deployment to model KMS recovery):

        * ``PAARI_KMS_HSM_UNAVAILABLE=1`` - the KMS service is down;
        * ``PAARI_KMS_HSM_DOWN_FILE=<path>`` - outage while the flag file
          exists, restored when the file is removed (no restart needed).
        """
        if os.environ.get("PAARI_KMS_HSM_UNAVAILABLE", "").strip() == "1":
            return True
        flag = os.environ.get("PAARI_KMS_HSM_DOWN_FILE", "").strip()
        return bool(flag and os.path.isfile(flag))

    def _require_available(self) -> None:
        if not self.available or self.env_unavailable():
            raise KmsHsmError("HSM vault is unavailable (fail-closed)")

    def _check_tenant(self, key_id: str, tenant: str) -> _VaultKey:
        row = self._keys.get(key_id)
        if row is None:
            raise KmsHsmError(f"unknown signing key id: {key_id!r}")
        if row.tenant != tenant:
            # Cross-tenant denial is a policy refusal, not a not-found: the
            # key exists but this workload identity has no right to it.
            raise KmsHsmError(f"signing key {key_id!r} is not accessible under tenant {tenant!r} (cross-tenant access denied)")
        return row

    def sign(self, key_id: str, message: bytes, tenant: str) -> bytes:
        with self._lock:
            self._require_available()
            row = self._check_tenant(key_id, tenant)
            if row.status != "ACTIVE":
                raise KmsHsmError(
                    f"signing with key {key_id!r} denied: key is {row.status}; issue a rotated key instead")
            signature = row.private_key.sign(message)
            self._audit("key_sign", key_id, {"tenant": tenant, "message_bytes": len(message)})
            return signature

    def public_key_pem(self, key_id: str, tenant: str) -> str:
        with self._lock:
            self._require_available()
            row = self._check_tenant(key_id, tenant)
            # RETIRED/REVOKED keys keep their public material resolvable so
            # historical signatures verify during the rotation grace window.
            self._audit("public_key_fetched", key_id, {"tenant": tenant, "status": row.status})
            return row.public_pem

    def healthcheck(self, tenant: str, active_key_id: str) -> bool:
        with self._lock:
            if not self.available or self.env_unavailable():
                return False
            row = self._keys.get(active_key_id)
            if row is None or row.tenant != tenant or row.status != "ACTIVE":
                return False
            try:
                challenge = b"paari-simulated-hsm-healthcheck-v1"
                row.private_key.sign(challenge)
                return True
            except Exception:
                return False

    def set_available(self, available: bool) -> None:
        with self._lock:
            self.available = bool(available)
            self._audit("availability_changed", "", {"available": self.available})

    def retire_signing_key(self, key_id: str, tenant: str) -> _VaultKey:
        """Retire a key: it can no longer produce new signatures, but its
        public key stays resolvable so historical signatures verify during
        the rotation grace window (distinct from REVOKED, which the operator
        uses for a compromised key)."""
        with self._lock:
            self._require_available()
            row = self._check_tenant(key_id, tenant)
            if row.status in {"REVOKED"}:
                raise KmsHsmError(f"key {key_id!r} is already revoked")
            row.status = "RETIRED"
            self._audit("key_retired", key_id, {"tenant": tenant})
            return row

    def keys_for(self, tenant: str) -> list[dict]:
        with self._lock:
            return [row.to_public_view() for row in self._keys.values() if row.tenant == tenant]


# ---------------------------------------------------------------------------
# The KmsHsmClient implementation
# ---------------------------------------------------------------------------

class SimulatedKmsHsmClient:
    """One workload identity: a tenant-scoped handle onto the vault.

    The client is constructed per application/tenant; it cannot reach keys
    outside its own tenant scope, mirroring a KMS grant policy.
    """

    provider_id = "simulated-hsm"
    managed = True

    def __init__(self, vault: SimulatedHsmVault, tenant: str, active_key_id: str) -> None:
        self.vault = vault
        self.tenant = (tenant or "default").strip() or "default"
        self.active_key_id = (active_key_id or "").strip()
        if not self.active_key_id:
            raise KmsHsmError("a simulated HSM client must be bound to an active key id")

    def _active(self) -> str:
        """Prefer the live PAARI_SIGNING_KEY_ID env value so that a rotation
        (which is expected to update that variable) is picked up on the next
        signing operation; historical keys remain resolvable for verification
        via `get_public_key_pem`. Fall back to the key id the client was
        constructed with when the env var is not set."""
        import os
        return os.environ.get("PAARI_SIGNING_KEY_ID", self.active_key_id).strip() or self.active_key_id

    def sign_ed25519(self, key_id: str, message: bytes) -> bytes:
        return self.vault.sign(key_id, message, self.tenant)

    def get_public_key_pem(self, key_id: str) -> str:
        return self.vault.public_key_pem(key_id, self.tenant)

    def healthcheck(self) -> bool:
        return self.vault.healthcheck(self.tenant, self._active())

    def rotate(self, new_key_id: str, new_version: int | None = None, note: str = "") -> _VaultKey:
        return self.vault.rotate_signing_key(self._active(), new_key_id, self.tenant,
                                              new_version=new_version, note=note)

    def revoke(self, reason: str = "") -> _VaultKey:
        return self.vault.revoke_signing_key(self._active(), self.tenant, reason)


# ---------------------------------------------------------------------------
# Process-wide default vault + factory (PAARI_SIGNING_ADAPTER entry point)
# ---------------------------------------------------------------------------

_default_vault: SimulatedHsmVault | None = None
_vault_lock = threading.Lock()


def get_default_vault() -> SimulatedHsmVault:
    """Process-local vault. A real deployment replaces this with the cloud
    KMS state; the vault only models where the key material lives."""
    global _default_vault
    with _vault_lock:
        if _default_vault is None:
            _default_vault = SimulatedHsmVault()
        return _default_vault


def reset_default_vault() -> None:
    """Test hook: replace the process vault with a fresh one."""
    global _default_vault
    with _vault_lock:
        _default_vault = SimulatedHsmVault()


def build_simulated_backend() -> KmsHsmSigningBackend:
    """Factory entry point for ``PAARI_SIGNING_ADAPTER``.

    Reads PAARI_SIGNING_KEY_ID (active key) and PAARI_SIGNING_TENANT
    (workload scope) from the environment. If the active key does not exist
    yet it is auto-created: that is a sandbox convenience equivalent to the
    local_pem auto-generation, and real KMS adapters must never auto-create
    production keys.
    """
    import os
    key_id = os.environ.get("PAARI_SIGNING_KEY_ID", "paari-1").strip() or "paari-1"
    tenant = os.environ.get("PAARI_SIGNING_TENANT", "default").strip() or "default"
    vault = get_default_vault()
    if not vault.has_key(key_id, tenant):
        vault.create_signing_key(key_id, tenant, note="auto_seeded_sandbox_convenience")
    client = SimulatedKmsHsmClient(vault, tenant, key_id)
    return KmsHsmSigningBackend(client, key_id)
