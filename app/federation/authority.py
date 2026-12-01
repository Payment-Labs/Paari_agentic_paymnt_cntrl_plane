"""v4.2 federated financial authority exchange between two organizations.

Issuer organization A signs a transaction-specific authority token with its
own organization signing key (which lives in the managed-key boundary - the
simulated HSM vault in this tree, a real KMS/HSM in production). Receiver
organization B verifies it against the public key snapshot B pinned when the
trust link was opened. No private key material, internal database access, or
blind trust between the organizations is required at any point.

Claim discipline (kept identical to the rest of the control plane): a
verified authority token is a *governance evidence object*, NOT a guarantee
that funds exist, that a receiver has accepted, or that a provider has
settled anything. Settlement evidence stays on the bounded-authorization /
provider-transaction / reconciliation path.
"""
from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import crypto_utils, models
from app.audit import record_audit
from app.federation import policy
import os

from app.kms.simulated_hsm import KmsHsmError, get_default_vault

TOKEN_TTL_MAX_DAYS = 30
CLOCK_SKEW_LEEWAY_SECONDS = 60

# Federation wire contract version carried on every authority token. Both
# deployments must understand it before an exchange is trusted. v1 is the
# v4.2 shape; a bump is a new contract generation.
CONTRACT_VERSION = "v1"

# v4.3 Phase 0: transaction-specific authority expirations are best kept short.
# The 30-day maximum stays as a hard ceiling; this operator knob (minutes) can
# tighten the routinely-issued TTL so a stale authority cannot linger for days.
# Unset -> the 30-day ceiling governs.
FED_TTL_MAX_MINUTES_ENV = "PAARI_FEDERATION_TTL_MAX_MINUTES"


def now() -> datetime:
    return datetime.now(timezone.utc)


def _ttl_cap_seconds() -> int:
    """Effective maximum authority lifetime in seconds: the 30-day ceiling
    tightened by PAARI_FEDERATION_TTL_MAX_MINUTES when that knob is set."""
    cap_days = timedelta(days=TOKEN_TTL_MAX_DAYS).total_seconds()
    raw = os.environ.get(FED_TTL_MAX_MINUTES_ENV, "").strip()
    if raw:
        try:
            cap_min = int(raw)
        except ValueError:
            cap_min = 0
        if cap_min > 0:
            cap_days = min(cap_days, cap_min * 60)
    return int(cap_days)


def _ttl_cap_days_for_error() -> int:
    return round(_ttl_cap_seconds() / 86400) or 1


# ---------------------------------------------------------------------------
# wire contracts
# ---------------------------------------------------------------------------

class AuthorityTokenClaims(BaseModel):
    """The exact document the issuer's key signs (canonical JSON).

    Every field is transaction-specific: one agent, one receiver, one
    beneficiary, one amount/currency, one expiry. The receiver can never
    reuse a token for another supplier, another transaction, or a higher
    amount.
    """
    model_config = ConfigDict(extra="forbid")

    typ: str = Field(default="paari.federated-authority.v1")
    contract_version: str = Field(default="v1", min_length=1, max_length=8)
    jti: str = Field(min_length=8, max_length=64)
    iss: str = Field(min_length=1, max_length=64)          # issuing org
    aud: str = Field(min_length=1, max_length=64)          # intended receiver org
    sub: str = Field(min_length=1, max_length=64)          # agent id
    beneficiary_id: str = Field(min_length=1, max_length=64)
    transaction_reference: str = Field(min_length=1, max_length=128)
    amount_minor_units: int = Field(gt=0)
    currency: str = Field(pattern=r"^[A-Z]{3,10}$")
    action: str = Field(min_length=1, max_length=40)
    purpose: str = Field(max_length=500)
    max_authority_minor_units: int = Field(gt=0)
    mandate_id: str | None = Field(default=None, max_length=64)
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    iat: int
    exp: int
    kid: str = Field(min_length=1, max_length=128)
    key_fingerprint: str = Field(min_length=8, max_length=128)


class PinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    issuer_org: str = Field(min_length=1, max_length=64)
    public_key_pem: str = Field(min_length=80, max_length=4000)
    public_key_algorithm: str = "ed25519"


class AcknowledgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    result: Literal["ACCEPT", "REJECT"]
    reason: str = Field(default="", max_length=400)
    token_id: str = Field(min_length=8, max_length=64)


class RevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=8, max_length=240)


def _audit(db: Session, org_id: str, token_id: str, kind: str, detail: dict,
           agent_id: str = "") -> None:
    record_audit(db, transaction_id=f"federation:{token_id}", agent_id=agent_id,
                 parent_id=None, kind=kind, detail=detail, org_id=org_id)


# ---------------------------------------------------------------------------
# organization signing keys (the managed-key boundary)
# ---------------------------------------------------------------------------

def _fingerprint(public_pem: str, algorithm: str = "ed25519") -> str:
    return crypto_utils.public_key_fingerprint(public_pem, algorithm=algorithm)


def _org_signing_context(db: Session, org_id: str) -> tuple:
    """Resolve (vault, active_key_row, vault_key_handle) for an org.

    Raises KmsHsmError when no ACTIVE key row exists (the router maps that
    to a 409 so the operator knows to register the key first)."""
    vault = get_default_vault()
    row = db.query(models.FederationOrgKey).filter_by(org_id=org_id, status="ACTIVE") \
            .order_by(models.FederationOrgKey.version.desc()).first()
    if row is None:
        raise KmsHsmError(f"org {org_id!r} has no active signing key; register one first")
    if not vault.has_key(row.key_handle, tenant=org_id):
        raise KmsHsmError(
            f"org {org_id!r} active key handle {row.key_handle!r} is missing from the key "
            "boundary; re-create the key (fail-closed)")
    return vault, row


def register_org_key(db: Session, org_id: str, *, note: str = "") -> models.FederationOrgKey:
    """Mint the org's first managed signing key (v1).

    In the simulated boundary this creates an Ed25519 key inside the vault
    tenant-scoped to the org. A real KMS/HSM adapter would call
    ``CreateKey``/``ImportKey`` and store the key ARN here instead of a
    process handle.
    """
    vault = get_default_vault()
    version = db.query(models.FederationOrgKey).filter_by(org_id=org_id).count() + 1
    key_handle = f"{org_id}-org-key-v{version}"
    if vault.has_key(key_handle, tenant=org_id):
        raise KmsHsmError(f"key handle {key_handle!r} already exists in the key boundary")
    row = models.FederationOrgKey(
        key_id=f"orgkey-{uuid.uuid4().hex}", org_id=org_id, version=version,
        key_handle=key_handle, algorithm="ed25519",
        fingerprint="", status="ACTIVE", note=note)
    db.add(row)
    db.flush()
    created = vault.create_signing_key(key_handle, tenant=org_id, version=version, note=note)
    row.fingerprint = created.fingerprint
    _audit(db, org_id, row.key_id, "federation_org_key_created",
           {"version": version, "key_handle": key_handle, "fingerprint": created.fingerprint,
            "managed_boundary": "simulated_hsm"})
    db.commit()
    return row


def rotate_org_key(db: Session, org_id: str, *, note: str = "") -> models.FederationOrgKey:
    """Retire the active key (public key retained) and create the next version.

    The vault key is RETIRED - it can no longer produce signatures - but its
    public material stays resolvable so previously issued tokens keep
    verifying (key rotation acceptance row 7)."""
    vault, active = _org_signing_context(db, org_id)
    new_version = active.version + 1
    new_handle = f"{org_id}-org-key-v{new_version}"
    new_row = models.FederationOrgKey(
        key_id=f"orgkey-{uuid.uuid4().hex}", org_id=org_id, version=new_version,
        key_handle=new_handle, algorithm="ed25519",
        fingerprint="", status="ACTIVE", note=note)
    active.status = "RETIRED"
    active.retired_at = now()
    db.add(new_row)
    db.flush()
    created = vault.create_signing_key(new_handle, tenant=org_id, version=new_version,
                                        note=note or f"rotation of {active.key_handle}")
    vault.retire_signing_key(active.key_handle, tenant=org_id)
    new_row.fingerprint = created.fingerprint
    _audit(db, org_id, new_row.key_id, "federation_org_key_rotated",
           {"retired_key_handle": active.key_handle, "retired_version": active.version,
            "new_version": new_version, "key_handle": new_handle,
            "fingerprint": created.fingerprint, "managed_boundary": "simulated_hsm"})
    db.commit()
    return new_row


def org_key_public_view(db: Session, org_id: str) -> dict:
    """Non-secret descriptor + public key material, for pinning by a receiver."""
    vault, active = _org_signing_context(db, org_id)
    pem = vault.public_key_pem(active.key_handle, org_id)
    historical = db.query(models.FederationOrgKey).filter_by(
        org_id=org_id, status="RETIRED").order_by(models.FederationOrgKey.version.desc()).all()
    return {
        "org_id": org_id,
        "active_key": {
            "key_handle": active.key_handle, "version": active.version,
            "algorithm": active.algorithm, "public_key_pem": pem,
            "fingerprint": active.fingerprint, "status": "ACTIVE"},
        "historical_keys": [
            {"key_handle": h.key_handle, "version": h.version, "status": h.status}
            for h in historical],
    }


# ---------------------------------------------------------------------------
# trust anchors (the receiver pins the issuer's public key out-of-band)
# ---------------------------------------------------------------------------

def pin_trust_anchor(db: Session, receiver_org: str, req: PinRequest) -> models.FederationTrustAnchor:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    algorithm = (req.public_key_algorithm or "ed25519").strip().lower()
    try:
        key_obj = serialization.load_pem_public_key(req.public_key_pem.encode())
        if algorithm == "ed25519" and not isinstance(key_obj, Ed25519PublicKey):
            raise ValueError
    except (ValueError, TypeError) as exc:
        raise KmsHsmError("pinned key material is not a valid Ed25519 public key") from exc
    fingerprint = _fingerprint(req.public_key_pem, algorithm)
    row = models.FederationTrustAnchor(
        org_id=receiver_org, pinned_org_id=req.issuer_org,
        pinned_key_pem=req.public_key_pem, pinned_key_algorithm=algorithm,
        pinned_key_fingerprint=fingerprint, pinned_key_id="", status="ACTIVE")
    db.add(row)
    db.flush()
    # Dual-organization audit: the pinning is recorded on the receiver's
    # tenant AND announced to the issuer's tenant, so both sides hold an
    # independent audit record of the trust link without sharing databases.
    _audit(db, receiver_org, row.anchor_id, "federation_trust_pinned",
           {"issuer_org": req.issuer_org, "fingerprint": fingerprint,
            "algorithm": algorithm})
    _audit(db, req.issuer_org, row.anchor_id, "federation_trust_pinned_by_receiver",
           {"receiver_org": receiver_org, "fingerprint": fingerprint})
    db.commit()
    return row


def revoke_trust_anchor(db: Session, org_id: str, anchor_id: str,
                        reason: str) -> models.FederationTrustAnchor:
    row = db.query(models.FederationTrustAnchor).filter_by(org_id=org_id, anchor_id=anchor_id) \
            .with_for_update().first()
    if row is None:
        raise KmsHsmError("trust anchor not found")
    if row.status != "ACTIVE":
        raise KmsHsmError("trust anchor already inactive")
    row.status = "REVOKED"
    row.revoked_at = now()
    row.revocation_reason = reason[:240]
    _audit(db, org_id, anchor_id, "federation_trust_anchor_revoked", {"reason": reason})
    db.commit()
    return row


def _active_anchor(db: Session, receiver_org: str, issuer_org: str,
                   fingerprint: str | None = None) -> models.FederationTrustAnchor | None:
    rows = db.query(models.FederationTrustAnchor).filter_by(
        org_id=receiver_org, pinned_org_id=issuer_org, status="ACTIVE").all()
    if not rows:
        return None
    if fingerprint:
        match = [r for r in rows if r.pinned_key_fingerprint == fingerprint]
        return match[0] if match else None
    return rows[0]


# ---------------------------------------------------------------------------
# authority token lifecycle: issue / verify / acknowledge / revoke
# ---------------------------------------------------------------------------

def issue_authority(db: Session, *, issuer_org: str, agent_id: str, receiver_org: str,
                    beneficiary_id: str, amount_minor_units: int, currency: str,
                    action: str, purpose: str, transaction_reference: str,
                    max_authority_minor_units: int, expires_at: datetime,
                    mandate_id: str | None = None,
                    jti: str | None = None,
                    ttl_minutes: int | None = None) -> models.FederationAuthorityToken:
    agent = db.query(models.Agent).filter_by(org_id=issuer_org, agent_id=agent_id).first()
    if agent is None or agent.status != models.AgentStatus.ACTIVE:
        raise KmsHsmError("agent does not belong to the issuing organization or is not active")
    if amount_minor_units <= 0 or amount_minor_units > max_authority_minor_units:
        raise KmsHsmError("amount must be positive and within the maximum authority")
    if expires_at <= now():
        raise KmsHsmError("authority expiry must be in the future")
    # v4.3 Phase 0: a minutes-scale expiry can be requested (ttl_minutes), and
    # the lifetime is always clamped to the operator-configured ceiling.
    if ttl_minutes is not None:
        if ttl_minutes <= 0:
            raise KmsHsmError("authority ttl_minutes must be positive")
        cap_minutes = _ttl_cap_seconds() // 60
        ttl_minutes = min(ttl_minutes, cap_minutes)
        expires_at = now() + timedelta(minutes=ttl_minutes)
    if expires_at - now() > timedelta(seconds=_ttl_cap_seconds()):
        raise KmsHsmError(f"authority lifetime exceeds the {FED_TTL_MAX_MINUTES_ENV or TOKEN_TTL_MAX_DAYS}-day maximum")

    vault, key_row = _org_signing_context(db, issuer_org)
    if not vault.healthcheck(tenant=issuer_org, active_key_id=key_row.key_handle):
        raise KmsHsmError("managed signing boundary is unavailable (fail-closed)")

    claims = AuthorityTokenClaims(
        jti=jti or uuid.uuid4().hex,
        iss=issuer_org, aud=receiver_org, sub=agent_id,
        beneficiary_id=beneficiary_id, transaction_reference=transaction_reference,
        amount_minor_units=amount_minor_units, currency=currency,
        action=action, purpose=purpose[:500],
        max_authority_minor_units=max_authority_minor_units,
        mandate_id=mandate_id, policy_digest=policy.policy_digest(db, issuer_org),
        iat=int(now().timestamp()), exp=int(expires_at.timestamp()),
        kid=key_row.key_handle, key_fingerprint=key_row.fingerprint,
        contract_version=CONTRACT_VERSION,
    )
    payload = claims.model_dump()
    signature = vault.sign(key_row.key_handle, crypto_utils.canonical_json(payload).encode("utf-8"),
                          tenant=issuer_org)
    token = models.FederationAuthorityToken(
        jti=claims.jti, issuer_org_id=issuer_org, receiver_org_id=receiver_org,
        agent_id=agent_id, beneficiary_id=beneficiary_id, mandate_id=mandate_id,
        transaction_reference=transaction_reference,
        amount_minor_units=amount_minor_units, currency=currency,
        action=action, purpose=purpose[:500],
        max_authority_minor_units=max_authority_minor_units,
        issued_at=now(), expires_at=expires_at,
        payload=payload, payload_digest=policy.digest_json(payload),
        signature_b64=base64.b64encode(signature).decode("ascii"),
        signature_algorithm=key_row.algorithm,
        issuer_key_id=key_row.key_handle, issuer_key_fingerprint=key_row.fingerprint,
        status="ISSUED")
    db.add(token)
    db.flush()
    _audit(db, issuer_org, token.token_id, "federation_authority_issued",
           {"agent_id": agent_id, "receiver_org": receiver_org,
            "beneficiary_id": beneficiary_id, "amount_minor_units": amount_minor_units,
            "currency": currency, "transaction_reference": transaction_reference,
            "expires_at": expires_at.isoformat(), "issuer_key_id": key_row.key_handle,
            "managed_boundary": "simulated_hsm"},
           agent_id=agent_id)
    db.commit()
    return token


def verify_authority(db: Session, *, receiver_org: str,
                     token: models.FederationAuthorityToken) -> tuple[bool, str]:
    """Receiver-side independent verification against the pinned issuer key.

    Returns (ok, reason_code). Every failure is a specific, recorded reason;
    nothing here mints payment authority.
    """
    claims = AuthorityTokenClaims.model_validate(token.payload)
    moment = now()
    if claims.contract_version not in {"v1"}:
        return False, "UNSUPPORTED_CONTRACT_VERSION"
    if token.status == "REVOKED":
        return False, "AUTHORITY_REVOKED"
    if token.status == "ACKNOWLEDGED":
        return False, "AUTHORITY_REPLAYED"
    if claims.aud != receiver_org:
        return False, "WRONG_RECEIVER_ORG"
    if moment.timestamp() > claims.exp + CLOCK_SKEW_LEEWAY_SECONDS:
        return False, "AUTHORITY_EXPIRED"
    if moment.timestamp() < claims.iat - CLOCK_SKEW_LEEWAY_SECONDS:
        return False, "AUTHORITY_ISSUED_IN_FUTURE"
    anchor = _active_anchor(db, receiver_org, claims.iss, claims.key_fingerprint)
    if anchor is None:
        # Covers unregistered issuer AND a rotated/revoked key the receiver
        # never pinned: without an ACTIVE pin for this exact fingerprint,
        # the receiver cannot trust the signature.
        return False, "UNREGISTERED_ISSUER_OR_REVOKED_KEY"
    sig_ok = crypto_utils.verify_signature(
        anchor.pinned_key_pem, crypto_utils.canonical_json(claims.model_dump()),
        token.signature_b64, algorithm=anchor.pinned_key_algorithm)
    if not sig_ok:
        return False, "SIGNATURE_MISMATCH"
    if not policy.digest_json(claims.model_dump()) == token.payload_digest:
        return False, "PAYLOAD_TAMPERED"
    if claims.amount_minor_units > claims.max_authority_minor_units:
        return False, "AMOUNT_EXCEEDS_MAXIMUM_AUTHORITY"
    beneficiary = db.query(models.ReceiverBeneficiary).filter_by(
        org_id=receiver_org, beneficiary_id=claims.beneficiary_id, status="ACTIVE").first()
    if beneficiary is None:
        return False, "UNAUTHORIZED_BENEFICIARY"
    return True, "AUTHORITY_VERIFIED"


def acknowledge(db: Session, *, receiver_org: str, token: models.FederationAuthorityToken,
                result: str, reason: str, verified: bool,
                verify_reason: str) -> models.FederationAcknowledgement:
    if result not in {"ACCEPT", "REJECT"}:
        raise KmsHsmError("acknowledgement result must be ACCEPT or REJECT")
    # The receiver signs its acknowledgement with ITS OWN organization key -
    # a key distinct from the issuer's, so both sides hold independent,
    # verifiable evidence of the exchange.
    vault, key_row = _org_signing_context(db, receiver_org)
    ack_payload = {
        "type": "paari.federated-acknowledgement.v1",
        "token_jti": token.jti, "token_id": token.token_id,
        "issuer_org": token.issuer_org_id, "receiver_org": receiver_org,
        "result": result, "reason": reason,
        "token_signature_verified": bool(verified), "verify_reason": verify_reason,
        "amount_minor_units": token.amount_minor_units, "currency": token.currency,
        "acknowledged_at": now().isoformat(),
    }
    signature = vault.sign(key_row.key_handle, crypto_utils.canonical_json(ack_payload).encode("utf-8"),
                          tenant=receiver_org)
    ack = models.FederationAcknowledgement(
        token_id=token.token_id, receiver_org_id=receiver_org,
        issuer_org_id=token.issuer_org_id, result=result, reason=reason,
        token_signature_verified=bool(verified),
        token_payload_digest=token.payload_digest, token_jti=token.jti,
        receiver_key_id=key_row.key_handle, receiver_key_fingerprint=key_row.fingerprint,
        signature_b64=base64.b64encode(signature).decode("ascii"),
        signature_algorithm=key_row.algorithm,
        payload_digest=policy.digest_json(ack_payload))
    db.add(ack)
    token.status = "ACKNOWLEDGED"
    db.flush()
    _audit(db, receiver_org, token.token_id, "federation_authority_acknowledged",
           {"result": result, "reason": reason, "token_signature_verified": bool(verified),
            "verify_reason": verify_reason, "receiver_key_id": key_row.key_handle},
           agent_id=token.agent_id)
    # Independent record on the issuer's tenant: both organizations hold an
    # audit event for this exchange without sharing private state.
    _audit(db, token.issuer_org_id, token.token_id, "federation_authority_ack_by_receiver",
           {"receiver_org": receiver_org, "result": result, "reason": reason,
            "token_signature_verified": bool(verified)},
           agent_id=token.agent_id)
    db.commit()
    return ack


def revoke_authority(db: Session, *, issuer_org: str, token: models.FederationAuthorityToken,
                     reason: str) -> models.FederationAuthorityToken:
    if token.status != "ISSUED":
        raise KmsHsmError(f"only an ISSUED authority can be revoked (status={token.status})")
    token.status = "REVOKED"
    token.revoked_at = now()
    token.revocation_reason = reason[:240]
    db.flush()
    _audit(db, issuer_org, token.token_id, "federation_authority_revoked",
           {"reason": reason, "receiver_org": token.receiver_org_id},
           agent_id=token.agent_id)
    db.commit()
    return token
