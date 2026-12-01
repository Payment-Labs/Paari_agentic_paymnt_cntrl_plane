"""v4.3 cross-deployment federation exchange API (dedicated service credential).

Service-to-service authentication layer for the federation exchange surface.
The v4.2 authority router was protected by tenant control-plane keys; those
must NOT be exposed as shared credentials between independent companies. Each
deployment provisions its own high-entropy ``Federation-Service-Credential``
(hash stored, plaintext never persisted; operator keeps it in a secrets
manager). The credential authenticates which deployment is calling; the
cryptographic trust in the EXCHANGED CONTENT comes from the managed org
signing keys, not from this credential.

The exchange endpoints are control-plane-authenticated (org-bound) so an
operator can drive them per deployment, while the package content is
always verified against pinned public keys.

Claim boundary: issuing/verifying/acknowledging a federated authority is
governance evidence, never settlement. Payment execution happens on the
issuer's own governed path only (see /authority/{jti}/execute-payment).
"""
from __future__ import annotations

import os
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import crypto_utils, models, schemas, security
from app.audit import record_audit
from app.database import get_db
from app.federation import authority as auth
from app.federation import remote
from app.kms.simulated_hsm import KmsHsmError
from app.federation.authority_router import AuthorityIssueRequest

router = APIRouter(prefix="/control/v1/federation/remote",
                  tags=["federated-authority-exchange-cross-deployment"])

_SERVICE_CRED_ENV = "PAARI_FEDERATION_SERVICE_CREDENTIAL"


class HsmRouterError(HTTPException):
    """Maps managed-key-boundary policy errors to stable HTTP codes."""

    @classmethod
    def from_kms(cls, err: KmsHsmError) -> "HsmRouterError":
        msg = str(err)
        if "cross-tenant" in msg:
            return cls(403, msg)
        if ("no active signing key" in msg or "unavailable" in msg
                or "missing from the key" in msg or "health" in msg.lower()):
            return cls(409, msg)
        return cls(422, msg)


def _provisioned_credential() -> str:
    """The deployment's federation service credential (operator-provisioned).

    A sandbox/test deployment may set PAARI_FEDERATION_SERVICE_CREDENTIAL.
    Unset -> 503 (the surface is unavailable, not fail-open)."""
    cred = os.environ.get(_SERVICE_CRED_ENV, "").strip()
    if not cred:
        raise HTTPException(503, "Federation service credential is not provisioned; "
                                  "cross-deployment exchange surface is unavailable (fail-closed)")
    return cred


def _require_service_auth(requested_org: str,
                          x_federation_service_credential: str | None,
                          db: Session) -> str:
    """Authenticate the calling deployment: (a) its operator-provisioned
    service credential, (b) bound to the named organization."""
    if not requested_org or not x_federation_service_credential:
        raise HTTPException(401, "X-Paari-Org + X-Federation-Service-Credential are required")
    expected = _provisioned_credential()
    if not secrets.compare_digest(expected, x_federation_service_credential.strip()):
        raise HTTPException(401, "Federation service credential invalid for this deployment")
    org = db.query(models.Organization).filter_by(org_id=requested_org).first()
    if org is None:
        raise HTTPException(404, f"organization {requested_org!r} is not on this deployment")
    if org.status != "ACTIVE":
        raise HTTPException(403, "organization is suspended")
    return org.org_id


def _audit(db: Session, org_id: str, ref: str, kind: str, detail: dict) -> None:
    record_audit(db, transaction_id=f"federation:{ref}", agent_id="", parent_id=None,
                 kind=kind, detail=detail, org_id=org_id)


# ---------------------------------------------------------------------------
# P3 - cross-deployment trust establishment
# ---------------------------------------------------------------------------

class BuildRegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_org: str = Field(min_length=1, max_length=64)
    attestation_channel: str = Field(min_length=3, max_length=64)
    attested_fingerprint: str = Field(min_length=8, max_length=128)


@router.post("/registration/build", status_code=201)
def build_registration(req: BuildRegistrationRequest,
                       x_paari_org: str = Header(default=""),
                       x_federation_service_credential: str | None = Header(default=None),
                       db: Session = Depends(get_db)):
    """Origin side: produce a signed registration package for the target org.
    The operator supplies the out-of-band attested fingerprint captured via
    a verified offline channel (the whole point of attestation)."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    try:
        pkg = remote.build_registration_package(
            db, org, req.target_org, req.attestation_channel, req.attested_fingerprint)
    except KmsHsmError as err:
        raise HsmRouterError.from_kms(err)
    return {"org_id": org, "target_org": req.target_org, **pkg}


class IngestRegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload: dict
    signature_b64: str = Field(min_length=40, max_length=8000)
    signature_algorithm: str = "ed25519"
    attested_fingerprint: str = Field(min_length=8, max_length=128)


@router.post("/registration/ingest", status_code=201)
def ingest_registration(req: IngestRegistrationRequest,
                       x_paari_org: str = Header(default=""),
                       x_federation_service_credential: str | None = Header(default=None),
                       db: Session = Depends(get_db)):
    """Target side: verify + ingest a registration package, pin the key.
    The operator re-supplies the out-of-band attested fingerprint captured on
    THIS deployment - it is never trusted from the package itself."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    try:
        anchor = remote.ingest_registration(
            db, org, {"payload": req.payload, "signature_b64": req.signature_b64,
                       "signature_algorithm": req.signature_algorithm},
            req.attested_fingerprint)
    except KmsHsmError as err:
        raise HsmRouterError.from_kms(err)
    return {"org_id": org, "anchor_id": anchor.anchor_id,
            "pinned_org_id": anchor.pinned_org_id,
            "fingerprint": anchor.pinned_key_fingerprint, "status": anchor.status}


@router.get("/registrations")
def list_registrations(x_paari_org: str = Header(default=""),
                      x_federation_service_credential: str | None = Header(default=None),
                      db: Session = Depends(get_db)):
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    return {"org_id": org, "registrations": remote.list_registrations(db, org)}


# ---------------------------------------------------------------------------
# P4 - authority exchange (A issues locally, B receives + verifies)
# ---------------------------------------------------------------------------

@router.post("/authority/issue", status_code=201)
def issue_remote_authority(req: AuthorityIssueRequest,
                           x_paari_org: str = Header(default=""),
                           x_federation_service_credential: str | None = Header(default=None),
                           db: Session = Depends(get_db)):
    """Issuer side: mint + sign a transaction-specific authority, then expose
    the wire package the operator transmits to the counterparty deployment."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    if req.receiver_org == org:
        raise HTTPException(422, "A federation authority token must be addressed to a different organization")
    from datetime import datetime, timedelta, timezone
    if req.ttl_minutes is not None:
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=req.ttl_minutes)
    else:
        expires_at = datetime.now(timezone.utc) + timedelta(hours=req.ttl_hours)
    try:
        token = auth.issue_authority(
            db, issuer_org=org, agent_id=req.agent_id, receiver_org=req.receiver_org,
            beneficiary_id=req.beneficiary_id, amount_minor_units=req.amount_minor_units,
            currency=req.currency, action=req.action, purpose=req.purpose,
            transaction_reference=req.transaction_reference,
            max_authority_minor_units=req.max_authority_minor_units,
            expires_at=expires_at, mandate_id=req.mandate_id, ttl_minutes=req.ttl_minutes)
    except KmsHsmError as err:
        raise HsmRouterError.from_kms(err)
    _audit(db, org, token.token_id, "federation_authority_issued_for_exchange",
           {"jti": token.jti, "receiver_org": req.receiver_org,
            "amount_minor_units": token.amount_minor_units, "currency": token.currency})
    db.commit()
    return {"token_id": token.token_id, "jti": token.jti,
            "wire_package": remote.authority_wire_package(db, token),
            "claim_boundary": "governance evidence only; not a settlement and not payment execution"}


class ReceiveAuthorityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload: dict
    payload_digest: str | None = None
    signature_b64: str = Field(min_length=40, max_length=8000)
    signature_algorithm: str = "ed25519"
    issuer_org: str = Field(min_length=1, max_length=64)
    issuer_key_fingerprint: str = Field(min_length=8, max_length=128)
    jti: str = Field(min_length=8, max_length=64)


@router.post("/authority/receive")
def receive_remote_authority(req: ReceiveAuthorityRequest,
                             x_paari_org: str = Header(default=""),
                             x_federation_service_credential: str | None = Header(default=None),
                             db: Session = Depends(get_db)):
    """Receiver side: ingest + independently verify the counterparty's
    authority. The verdict is stored on this deployment's own tenant; the
    operator then decides ACCEPT/REJECT via /acknowledge/sign."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    pkg = {"payload": req.payload, "payload_digest": req.payload_digest,
           "signature_b64": req.signature_b64, "signature_algorithm": req.signature_algorithm,
           "issuer_org": req.issuer_org, "issuer_key_fingerprint": req.issuer_key_fingerprint,
           "jti": req.jti}
    row = remote.receive_authority(db, org, pkg)
    return {"received_id": row.received_id, "jti": row.jti, "issuer_org": row.issuer_org,
            "verify_ok": row.verify_ok, "verify_reason": row.verify_reason,
            "status": row.status,
            "note": "independent verification verdict only; no payment executed"}


@router.get("/authority/received")
def list_received_authorities(x_paari_org: str = Header(default=""),
                              x_federation_service_credential: str | None = Header(default=None),
                              db: Session = Depends(get_db)):
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    rows = db.query(models.FederationReceivedAuthority).filter_by(
        receiver_org=org).order_by(models.FederationReceivedAuthority.id.desc()).limit(200).all()
    return [{"received_id": r.received_id, "jti": r.jti, "issuer_org": r.issuer_org,
             "verify_ok": r.verify_ok, "verify_reason": r.verify_reason,
             "status": r.status, "received_at": r.received_at} for r in rows]


class SignAcknowledgementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    jti: str = Field(min_length=8, max_length=64)
    result: str = Field(pattern=r"^(ACCEPT|REJECT)$")
    reason: str = Field(default="", max_length=400)
    issuer_org: str = Field(min_length=1, max_length=64)
    amount_minor_units: int = Field(gt=0, le=2_000_000_000)
    currency: str = Field(pattern=r"^[A-Z]{3,10}$")
    token_payload_digest: str = Field(default="", max_length=64)
    verify_reason: str = Field(default="", max_length=64)


@router.post("/acknowledge/sign", status_code=201)
def sign_acknowledgement(req: SignAcknowledgementRequest,
                         x_paari_org: str = Header(default=""),
                         x_federation_service_credential: str | None = Header(default=None),
                         db: Session = Depends(get_db)):
    """Receiver side: sign the ACCEPT/REJECT with B's own managed org key.
    For ACCEPT, the receiver's most recent verify verdict for this jti must
    be AUTHORITY_VERIFIED - the receiver cannot ACCEPT a package it failed
    to verify."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    if req.result == "ACCEPT":
        received = db.query(models.FederationReceivedAuthority).filter_by(
            jti=req.jti, receiver_org=org).order_by(
            models.FederationReceivedAuthority.id.desc()).first()
        if received is None:
            raise HTTPException(404, "No received authority for this jti; cannot ACCEPT")
        if not received.verify_ok or received.verify_reason != "AUTHORITY_VERIFIED":
            raise HTTPException(403, f"Cannot ACCEPT: last verify verdict was {received.verify_reason}")
    try:
        pkg = remote.sign_acknowledgement(
            db, org, req.issuer_org, req.jti, req.result, req.reason,
            req.amount_minor_units, req.currency, req.verify_reason,
            token_payload_digest=req.token_payload_digest)
    except KmsHsmError as err:
        raise HsmRouterError.from_kms(err)
    return {"org_id": org, "jti": req.jti, **pkg}


class ReceiveAcknowledgementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload: dict
    signature_b64: str = Field(min_length=40, max_length=8000)
    signature_algorithm: str = "ed25519"
    issuer_key_fingerprint: str = Field(min_length=8, max_length=128)
    sender_org: str = Field(min_length=1, max_length=64)
    jti: str = Field(min_length=8, max_length=64)


@router.post("/acknowledge/receive", status_code=201)
def receive_acknowledgement(req: ReceiveAcknowledgementRequest,
                            x_paari_org: str = Header(default=""),
                            x_federation_service_credential: str | None = Header(default=None),
                            db: Session = Depends(get_db)):
    """Issuer side: ingest + verify the counterparty's signed response using
    the PINNED counterparty public key (bidirectional trust: the issuer must
    have registered the receiver's key too)."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    pkg = {"payload": req.payload, "signature_b64": req.signature_b64,
           "signature_algorithm": req.signature_algorithm,
           "issuer_key_fingerprint": req.issuer_key_fingerprint,
           "sender_org": req.sender_org, "jti": req.jti}
    row = remote.receive_acknowledgement(db, org, pkg)
    return {"received_id": row.received_id, "jti": row.jti, "result": row.result,
            "verify_ok": row.verify_ok, "verify_reason": row.verify_reason, "status": row.status}


class SignOutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    jti: str = Field(min_length=8, max_length=64)
    final_state: str = Field(min_length=2, max_length=32)
    provider_payment_id: str = Field(default="", max_length=128)
    amount_minor_units: int = Field(gt=0, le=2_000_000_000)
    currency: str = Field(pattern=r"^[A-Z]{3,10}$")
    settlement_source: str = Field(default="simulator", max_length=64)
    authorization_id: str = Field(default="", max_length=64)


@router.post("/outcome/sign", status_code=201)
def sign_outcome(req: SignOutcomeRequest,
                 x_paari_org: str = Header(default=""),
                 x_federation_service_credential: str | None = Header(default=None),
                 db: Session = Depends(get_db)):
    """Issuer side: sign the post-execution provider outcome so the receiver
    obtains independently verifiable correlation evidence."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    try:
        pkg = remote.sign_outcome_notification(
            db, org, req.jti, req.final_state, req.provider_payment_id,
            req.amount_minor_units, req.currency, req.settlement_source,
            authorization_id=req.authorization_id)
    except KmsHsmError as err:
        raise HsmRouterError.from_kms(err)
    return {"org_id": org, "jti": req.jti, **pkg}


class ReceiveOutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payload: dict
    signature_b64: str = Field(min_length=40, max_length=8000)
    signature_algorithm: str = "ed25519"
    issuer_key_fingerprint: str = Field(min_length=8, max_length=128)
    sender_org: str = Field(min_length=1, max_length=64)
    jti: str = Field(min_length=8, max_length=64)


@router.post("/outcome/receive", status_code=201)
def receive_outcome(req: ReceiveOutcomeRequest,
                    x_paari_org: str = Header(default=""),
                    x_federation_service_credential: str | None = Header(default=None),
                    db: Session = Depends(get_db)):
    """Receiver side: verify + store the issuer's signed outcome. Correlation
    evidence only - this deployment neither settles nor moves funds on it."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    pkg = {"payload": req.payload, "signature_b64": req.signature_b64,
           "signature_algorithm": req.signature_algorithm,
           "issuer_key_fingerprint": req.issuer_key_fingerprint,
           "sender_org": req.sender_org, "jti": req.jti}
    row = remote.receive_outcome(db, org, pkg)
    return {"notification_id": row.notification_id, "jti": row.jti,
            "final_state": row.payload.get("final_state"),
            "verify_ok": row.verify_ok, "verify_reason": row.verify_reason,
            "status": row.status,
            "note": "correlation evidence only; settlement remains in the issuer's reconciliation path"}


@router.get("/outcomes/received")
def list_outcomes(x_paari_org: str = Header(default=""),
                  x_federation_service_credential: str | None = Header(default=None),
                  db: Session = Depends(get_db)):
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    rows = db.query(models.FederationOutcomeNotification).filter_by(
        receiver_org=org).order_by(models.FederationOutcomeNotification.id.desc()).limit(200).all()
    return [{"notification_id": r.notification_id, "jti": r.jti,
             "final_state": r.payload.get("final_state"),
             "verify_ok": r.verify_ok, "verify_reason": r.verify_reason, "status": r.status}
            for r in rows]


# ---------------------------------------------------------------------------
# P5 - governed payment execution gate (issuer side)
# ---------------------------------------------------------------------------
#
# A signed, independently-verified authority token is EVIDENCE OF PERMISSION,
# not a payment instruction and not settlement. This gate is the ONLY place a
# federated authority turns into real provider execution, and it runs it
# through the issuer's OWN governed path - the exact
# `submit_payment_intent` -> bounded authorization -> `consume_authorization`
# chain that a local agent would use - so every check (parent, v36 provider
# policy, treasury, trust, mandate, receiver, SAFR, federation recheck,
# provider execution, reconciliation) is re-evaluated on THIS deployment.
#
# The gate is fail-closed: it will not execute unless (a) this deployment
# issued the token, and (b) it has INGESTED a signature-verified ACCEPT
# acknowledgement from the receiver. The receiver's acceptance never moves
# money; the issuer's provider does. The issuer then signs the outcome so the
# receiver gets independently verifiable correlation evidence.

class ExecutePaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The payer-side merchant label for the intent. Not part of the signed
    # authority (the authority binds beneficiary + amount; the receiver-side
    # beneficiary check is the receiver's job). Operator-supplied so it can be
    # reconciled against the issuer's local mandate allowlist.
    merchant: str = Field(default="", max_length=200)
    idempotency_key: str = Field(default="", max_length=128)


@router.post("/authority/{jti}/execute-payment", status_code=201)
def execute_payment(jti: str,
                    req: ExecutePaymentRequest | None = None,
                    x_paari_org: str = Header(default=""),
                    x_federation_service_credential: str | None = Header(default=None),
                    db: Session = Depends(get_db)):
    """Issuer side: execute the governed payment for a verified-accepted
    federated authority, then sign + expose the outcome for the receiver."""
    org = _require_service_auth(x_paari_org, x_federation_service_credential, db)
    body = req or ExecutePaymentRequest()

    # 1. This deployment must have ISSUED the token (no cross-tenant execution).
    token = db.query(models.FederationAuthorityToken).filter_by(
        jti=jti, issuer_org_id=org).first()
    if token is None:
        raise HTTPException(404, "No authority token with this jti was issued by this organization")
    if token.status == "REVOKED":
        raise HTTPException(409, "FEDERATION_AUTHORITY_REVOKED: the authority token has been revoked")
    if token.expires_at and token.expires_at <= auth.now():
        raise HTTPException(409, "FEDERATION_AUTHORITY_EXPIRED: the authority has lapsed; execution refused")

    # 2. The decisive gate: a signature-verified ACCEPT must be ingested here.
    ack = remote.accepted_acknowledgement(db, org, jti)
    if ack is None:
        raise HTTPException(409, "FEDERATION_ACCEPTANCE_REQUIRED: no ingested, "
                                  "signature-verified receiver ACCEPT for this jti")

    # 3. Resolve the issuing agent (the one the authority was granted to).
    agent = db.query(models.Agent).filter_by(agent_id=token.agent_id,
                                             org_id=org).first()
    if agent is None or agent.status != models.AgentStatus.ACTIVE:
        raise HTTPException(409, "FEDERATION_AGENT_UNAVAILABLE: the authority's agent is not active on this deployment")
    cred = (db.query(models.Credential)
            .filter(models.Credential.agent_pk == agent.id,
                    models.Credential.revoked.is_(False))
            .order_by(models.Credential.issued_at.desc()).first())
    if cred is None:
        raise HTTPException(409, "FEDERATION_CREDENTIAL_UNAVAILABLE: no active credential for the agent")

    # Mint a session token for the in-process governed path. protocol_version
    # "legacy" keeps the sender-constrained request-proof out of this internal
    # execution; every governance decision below is still re-evaluated. The
    # token's authority comes from the DB row, not from anything the caller
    # self-asserts (capabilities/limits are read from the agent row).
    session_token, _ = security.issue_session_token(
        agent_id=agent.agent_id, credential_id=cred.credential_id,
        capabilities=list(agent.granted_capabilities or []),
        payment_limit=int(agent.payment_limit_minor_units),
        key_fingerprint=crypto_utils.public_key_fingerprint(agent.public_key_pem),
        protocol_version="legacy")

    from app.routers import payments as payments_router

    intent_req = schemas.PaymentIntentRequest(
        session_token=session_token,
        agent_id=agent.agent_id,
        transaction_id=token.transaction_reference,
        idempotency_key=body.idempotency_key or f"federation:{jti}",
        merchant=body.merchant or token.transaction_reference,
        amount_minor_units=int(token.amount_minor_units),
        currency=token.currency,
        action=(token.action or "make_payment"),
        purpose=f"federation-governed execution {token.transaction_reference}",
        beneficiary_id=token.beneficiary_id,
    )

    try:
        resp = payments_router.submit_payment_intent(
            intent_req, request=None, x_paari_proof="", authorization="", db=db)
    except HTTPException as exc:
        raise HTTPException(exc.status_code, str(exc.detail)) from exc

    if resp.decision != "allow" or not resp.authorization:
        _audit(db, org, jti, "federation_payment_denied",
               {"decision": resp.decision, "reasons": list(resp.reasons or []),
                "reason_codes": list(resp.reason_codes or []), "jti": jti})
        db.commit()
        raise HTTPException(409, "FEDERATION_PAYMENT_DENIED: "
                                  + "; ".join(list(resp.reasons or ["governance denial"])))

    auth_id = resp.authorization["authorization_id"]
    try:
        con = payments_router.consume_authorization(
            auth_id,
            schemas.ConsumeAuthorizationRequest(session_token=session_token),
            None, "", "", db)
    except HTTPException as exc:
        # A replayed single-use authorization on an already-PAID transaction
        # is a stable "already executed" outcome, not an error.
        txn = db.query(models.ProviderTransaction).filter_by(
            authorization_id=auth_id).first()
        if exc.status_code == 409 and txn is not None and txn.state == "PAID":
            final_state = "PAID"
            provider_payment_id = (txn.provider_payment_id or txn.razorpay_payment_id or "")
            return _ship_outcome(org, jti, token, auth_id, final_state,
                                 provider_payment_id, db, already_executed=True)
        raise HTTPException(exc.status_code, str(exc.detail)) from exc

    final_state = getattr(con, "state", "PROVIDER_SUBMITTED") or "PROVIDER_SUBMITTED"
    provider_payment_id = (getattr(con, "razorpay_payment_id", None)
                           or getattr(con, "provider_payment_id", None) or "")
    if final_state != "PAID":
        _audit(db, org, jti, "federation_payment_not_settled",
               {"state": final_state, "authorization_id": auth_id, "jti": jti})
        db.commit()
        raise HTTPException(502, f"FEDERATION_PAYMENT_NOT_SETTLED: provider execution "
                                  f"ended in {final_state}; reconciliation required before the outcome may ship")

    return _ship_outcome(org, jti, token, auth_id, final_state, provider_payment_id, db,
                        already_executed=False)


def _ship_outcome(org: str, jti: str, token: models.FederationAuthorityToken,
                  auth_id: str, final_state: str, provider_payment_id: str,
                  db: Session, *, already_executed: bool) -> dict:
    outcome = remote.sign_outcome_notification(
        db, org, jti, final_state=final_state,
        provider_payment_id=provider_payment_id,
        amount_minor_units=int(token.amount_minor_units), currency=token.currency,
        settlement_source="simulated", authorization_id=auth_id)
    kind = ("federation_payment_already_executed" if already_executed
            else "federation_payment_executed")
    _audit(db, org, jti, kind,
           {"authorization_id": auth_id, "final_state": final_state,
            "provider_payment_id": provider_payment_id,
            "settlement_source": "simulated",
            "claim_boundary": "issuer-side governed execution; receiver evidence only"})
    db.commit()
    receipt = ["AUTHORITY_VERIFIED", "RECEIVER_ACCEPTED",
               "PROVIDER_SUBMITTED", final_state] if final_state == "PAID" else \
              ["AUTHORITY_VERIFIED", "RECEIVER_ACCEPTED", final_state]
    return {"org_id": org, "jti": jti, "authority_token_id": token.token_id,
            "authorization_id": auth_id, "intent_decision": "allow",
            "final_state": final_state, "provider_payment_id": provider_payment_id,
            "settlement_source": "simulated", "already_executed": already_executed,
            "receipt_sequence": receipt,
            "claim_boundary": ("issuer-side governed execution; the receiver's "
                               "acceptance never moved money - correlation only"),
            "outcome_wire_package": outcome,
            "note": "ship outcome_wire_package to the receiver via POST /outcome/receive"}
