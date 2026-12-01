"""v4.2 operator-facing federated authority exchange between two organizations.

This is the *organization-to-organization* surface: issuer org A issues a
signed, transaction-specific authority token; receiver org B independently
verifies it against a pinned issuer public-key snapshot and returns its own
signed acknowledgement. Neither organization shares private keys, internal
databases, or blindly trusts the other.

Auth model (identical to the rest of the control plane): tenant-scoped
``X-Paari-Control-Key`` + ``X-Paari-Org``. The issuer acts under its own org
key; the receiver acts under its own org key. A receiver using the wrong org
key gets 401 - cross-tenant isolation is preserved.

Claim boundary: issuing/verifying an authority token is governance evidence,
never a settlement. A verified token is recorded in the audit chain and a
signed acknowledgement is produced; it does not move funds and does not
replace the bounded-authorization / provider / reconciliation path.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import models
from app.database import get_db
from app.control_plane.router import _tenant
from app.federation import authority
from app.kms.simulated_hsm import KmsHsmError


router = APIRouter(prefix="/control/v1/federation/authority", tags=["federated-authority-exchange"])


# ---------------------------------------------------------------------------
# request/response contracts (additive; extra="forbid" catches typos)
# ---------------------------------------------------------------------------

class AuthorityIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1, max_length=64)
    receiver_org: str = Field(min_length=1, max_length=64)
    beneficiary_id: str = Field(min_length=1, max_length=64)
    amount_minor_units: int = Field(gt=0, le=2_000_000_000)
    currency: str = Field(pattern=r"^[A-Z]{3,10}$")
    max_authority_minor_units: int = Field(gt=0, le=2_000_000_000)
    action: str = Field(default="make_payment", min_length=1, max_length=40)
    purpose: str = Field(default="", max_length=500)
    transaction_reference: str = Field(min_length=1, max_length=128)
    mandate_id: str | None = Field(default=None, max_length=64)
    # v4.3 Phase 0: minutes-scale expiry, configurable per policy. When set,
    # expiry = now + ttl_minutes (clamped to the operator ceiling set by
    # PAARI_FEDERATION_TTL_MAX_MINUTES). When omitted, ttl_hours applies.
    ttl_minutes: int | None = Field(default=None, ge=1, le=43200)
    ttl_hours: int = Field(default=24, ge=1, le=720)  # up to 30 days


class AuthorityVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token_id: str = Field(min_length=8, max_length=64)
    # Optional: a receiver may re-run verification explicitly even after an
    # acknowledgement (read-only evidence refresh).
    recheck: bool = Field(default=False)


class AcknowledgeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    result: str = Field(pattern=r"^(ACCEPT|REJECT)$")
    reason: str = Field(default="", max_length=400)
    token_id: str = Field(min_length=8, max_length=64)


class RegisterOrgKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=240)


class RotateOrgKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=240)


class PinKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    issuer_org: str = Field(min_length=1, max_length=64)
    public_key_pem: str = Field(min_length=80, max_length=4000)
    public_key_algorithm: str = "ed25519"


class RevokeReason(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=8, max_length=240)


def _authorize(db: Session, key: str, org: str, scope="control:write") -> str:
    return _tenant(db, key, org, required_scope=scope)


def _get_token(db: Session, org_id: str, token_id: str, *, for_receiver: bool = False):
    row = db.query(models.FederationAuthorityToken).filter_by(token_id=token_id).first()
    if row is None:
        raise HTTPException(404, "Authority token not found")
    # Issuer acts on tokens it issued; receiver acts on tokens addressed to it.
    if for_receiver and row.receiver_org_id != org_id:
        raise HTTPException(403, "Authority token is not addressed to this organization")
    if not for_receiver and row.issuer_org_id != org_id:
        raise HTTPException(403, "Authority token was not issued by this organization")
    return row


def _hsm_error(err: KmsHsmError) -> HTTPException:
    """Map managed-key-boundary policy errors to stable HTTP codes."""
    msg = str(err)
    if "no active signing key" in msg or "missing from the key" in msg \
            or "unavailable" in msg or "health" in msg.lower():
        return HTTPException(409, msg)
    if "cross-tenant" in msg:
        return HTTPException(403, msg)
    return HTTPException(422, msg)


# ---------------------------------------------------------------------------
# organization signing key lifecycle (managed boundary)
# ---------------------------------------------------------------------------

@router.post("/org-keys", status_code=201)
def register_org_key(req: RegisterOrgKeyRequest,
                     x_paari_control_key: str = Header(default=""),
                     x_paari_org: str = Header(default=""),
                     db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    try:
        row = authority.register_org_key(db, org, note=req.note)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"org_id": org, "key_id": row.key_id, "version": row.version,
            "key_handle": row.key_handle, "fingerprint": row.fingerprint,
            "algorithm": row.algorithm, "managed_boundary": "simulated_hsm"}


@router.post("/org-keys/rotate")
def rotate_org_key(req: RotateOrgKeyRequest,
                   x_paari_control_key: str = Header(default=""),
                   x_paari_org: str = Header(default=""),
                   db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    try:
        row = authority.rotate_org_key(db, org, note=req.note)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"org_id": org, "key_id": row.key_id, "version": row.version,
            "key_handle": row.key_handle, "fingerprint": row.fingerprint,
            "historical_keys_retained": True}


@router.get("/org-keys")
def list_org_keys(x_paari_control_key: str = Header(default=""),
                  x_paari_org: str = Header(default=""),
                  db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:read")
    try:
        return authority.org_key_public_view(db, org)
    except KmsHsmError:
        return {"org_id": org, "active_key": None, "historical_keys": []}


# ---------------------------------------------------------------------------
# trust anchors (receiver pins the issuer's public key)
# ---------------------------------------------------------------------------

@router.post("/trust/pin", status_code=201)
def pin_trust_anchor(req: PinKeyRequest,
                    x_paari_control_key: str = Header(default=""),
                    x_paari_org: str = Header(default=""),
                    db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    try:
        row = authority.pin_trust_anchor(db, org, authority.PinRequest(
            issuer_org=req.issuer_org, public_key_pem=req.public_key_pem,
            public_key_algorithm=req.public_key_algorithm))
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"org_id": org, "anchor_id": row.anchor_id, "pinned_org_id": row.pinned_org_id,
            "fingerprint": row.pinned_key_fingerprint, "status": row.status,
            "assurance": "pinned_public_key_snapshot_not_private_key_access"}


@router.get("/trust")
def list_trust_anchors(x_paari_control_key: str = Header(default=""),
                       x_paari_org: str = Header(default=""),
                       db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:read")
    rows = db.query(models.FederationTrustAnchor).filter_by(org_id=org).all()
    return [{"anchor_id": r.anchor_id, "pinned_org_id": r.pinned_org_id,
             "fingerprint": r.pinned_key_fingerprint, "algorithm": r.pinned_key_algorithm,
             "status": r.status, "pinned_at": r.pinned_at}
            for r in rows]


@router.post("/trust/{anchor_id}/revoke")
def revoke_trust_anchor(anchor_id: str, req: RevokeReason,
                        x_paari_control_key: str = Header(default=""),
                        x_paari_org: str = Header(default=""),
                        db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    try:
        authority.revoke_trust_anchor(db, org, anchor_id, req.reason)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"anchor_id": anchor_id, "org_id": org, "status": "REVOKED", "reason": req.reason}


# ---------------------------------------------------------------------------
# authority exchange: issue (issuer) / verify + acknowledge (receiver)
# ---------------------------------------------------------------------------

@router.post("/issue", status_code=201)
def issue_authority(req: AuthorityIssueRequest,
                    x_paari_control_key: str = Header(default=""),
                    x_paari_org: str = Header(default=""),
                    db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    if req.receiver_org == org:
        raise HTTPException(422, "A federation authority token must be addressed to a different organization")
    if req.ttl_minutes is not None:
        # Minutes-scale expiry (v4.3 Phase 0): expiry = now + ttl_minutes,
        # clamped to the operator ceiling. ttl_hours is ignored in this case.
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=req.ttl_minutes)
    else:
        expires_at = datetime.now(timezone.utc) + timedelta(hours=req.ttl_hours)
    try:
        token = authority.issue_authority(
            db, issuer_org=org, agent_id=req.agent_id, receiver_org=req.receiver_org,
            beneficiary_id=req.beneficiary_id, amount_minor_units=req.amount_minor_units,
            currency=req.currency, action=req.action, purpose=req.purpose,
            transaction_reference=req.transaction_reference,
            max_authority_minor_units=req.max_authority_minor_units,
            expires_at=expires_at, mandate_id=req.mandate_id,
            ttl_minutes=req.ttl_minutes)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {
        "token_id": token.token_id, "jti": token.jti, "issuer_org_id": token.issuer_org_id,
        "receiver_org_id": token.receiver_org_id, "agent_id": token.agent_id,
        "beneficiary_id": token.beneficiary_id, "amount_minor_units": token.amount_minor_units,
        "currency": token.currency, "transaction_reference": token.transaction_reference,
        "max_authority_minor_units": token.max_authority_minor_units,
        "issued_at": token.issued_at.isoformat(), "expires_at": token.expires_at.isoformat(),
        "issuer_key_id": token.issuer_key_id, "issuer_key_fingerprint": token.issuer_key_fingerprint,
        "signature_b64": token.signature_b64, "signature_algorithm": token.signature_algorithm,
        "status": token.status,
        "claim_boundary": "governance evidence only; not a settlement and not payment execution",
    }


@router.get("/list")
def list_authority(x_paari_control_key: str = Header(default=""),
                   x_paari_org: str = Header(default=""),
                   db: Session = Depends(get_db)):
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:read")
    rows = db.query(models.FederationAuthorityToken).filter_by(
        issuer_org_id=org).order_by(models.FederationAuthorityToken.id.desc()).limit(200).all()
    return [{"token_id": r.token_id, "jti": r.jti, "receiver_org_id": r.receiver_org_id,
             "agent_id": r.agent_id, "amount_minor_units": r.amount_minor_units,
             "currency": r.currency, "status": r.status, "expires_at": r.expires_at}
            for r in rows]


@router.post("/verify")
def verify_authority(req: AuthorityVerifyRequest,
                     x_paari_control_key: str = Header(default=""),
                     x_paari_org: str = Header(default=""),
                     db: Session = Depends(get_db)):
    """Receiver-side verification. The receiver acts under its OWN org key;
    the token must be addressed to it. Returns the verdict + reason; on a
    replayed/ACKNOWLEDGED token with recheck=False it is a no-op read."""
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:read")
    token = _get_token(db, org, req.token_id, for_receiver=True)
    ok, reason = authority.verify_authority(db, receiver_org=org, token=token)
    return {"token_id": token.token_id, "result": "ACCEPT" if ok else "REJECT",
            "verified": ok, "reason": reason,
            "note": "verification is independent evidence; it does not execute or settle a payment"}


@router.post("/acknowledge", status_code=201)
def acknowledge_authority(req: AcknowledgeBody,
                          x_paari_control_key: str = Header(default=""),
                          x_paari_org: str = Header(default=""),
                          db: Session = Depends(get_db)):
    """Receiver returns its own signed ACCEPT/REJECT. The receiver's org key
    signs the acknowledgement (distinct from the issuer's key), producing
    independent evidence on both tenants' audit chains."""
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    token = _get_token(db, org, req.token_id, for_receiver=True)
    if token.status == "ACKNOWLEDGED":
        raise HTTPException(409, "Authority token was already acknowledged; replay refused")
    if token.status == "REVOKED":
        raise HTTPException(409, "Authority token was revoked by the issuer")
    if req.result == "ACCEPT":
        ok, reason = authority.verify_authority(db, receiver_org=org, token=token)
        if not ok:
            raise HTTPException(403, f"Cannot ACCEPT: {reason}")
        verified, verify_reason = True, "AUTHORITY_VERIFIED"
    else:
        verified, verify_reason = False, "REJECTED_BY_RECEIVER_POLICY"
    try:
        ack = authority.acknowledge(db, receiver_org=org, token=token,
                                     result=req.result, reason=req.reason,
                                     verified=verified, verify_reason=verify_reason)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"acknowledgement_id": ack.acknowledgement_id, "token_id": ack.token_id,
            "receiver_org_id": ack.receiver_org_id, "issuer_org_id": ack.issuer_org_id,
            "result": ack.result, "token_signature_verified": ack.token_signature_verified,
            "receiver_key_id": ack.receiver_key_id, "receiver_key_fingerprint": ack.receiver_key_fingerprint,
            "signature_b64": ack.signature_b64, "status": ack.status,
            "note": "signed policy response, not a settlement receipt"}


@router.post("/revoke/{token_id}")
def revoke_authority_by_id(token_id: str, req: RevokeReason,
                           x_paari_control_key: str = Header(default=""),
                           x_paari_org: str = Header(default=""),
                           db: Session = Depends(get_db)):
    """Issuer revokes an outstanding authority token before the receiver
    acknowledges. Subsequent verify/acknowledge on it fail closed."""
    org = _authorize(db, x_paari_control_key, x_paari_org, "control:write")
    token = _get_token(db, org, token_id, for_receiver=False)
    try:
        token = authority.revoke_authority(db, issuer_org=org, token=token, reason=req.reason)
    except KmsHsmError as err:
        raise _hsm_error(err)
    return {"token_id": token_id, "status": "REVOKED", "reason": req.reason}
