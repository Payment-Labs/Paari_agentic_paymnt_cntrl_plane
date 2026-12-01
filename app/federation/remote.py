"""v4.3 cross-deployment federation engine.

Where v4.2 exchanged authority between two orgs *inside one shared
deployment* (dual-org audit rows in one database), v4.3 moves the exchange
across the network between two independently deployed Paari control planes.
Each deployment:

  * owns its own trust registry (pinned public keys of the counterparty),
  * stores its own issued AND its own received records,
  * correlates with the counterparty ONLY via token jti + payload digest +
    public-key fingerprint,
  * never writes into the other's database and never holds the other's
    private key.

Signed package flow (all packages are canonical-JSON payloads signed by the
sender's managed organization key; the receiver verifies with its pinned
public-key snapshot - no private material crosses the boundary):

    registration  A -> B   (public key + fingerprint, self-signed, with an
                                    out-of-band attested fingerprint; B pins it)
    authority     A -> B   (transaction-specific AuthorityTokenClaims, signed)
    acknowledgement B -> A  (B's own signed ACCEPT/REJECT, pinned to jti + digest)
    outcome       A -> B   (post-execution provider outcome, signed by A)

Claim discipline (unchanged from v4.2/v4.1): a verified authority package and
a signed acknowledgement are *governance evidence objects*. Only the issuer's
own governed payment path (bounded authorization -> provider execution ->
corroborating reconciliation -> PAID) is settlement.
"""
from __future__ import annotations

import base64
import uuid

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import crypto_utils, models
from app.audit import record_audit
from app.federation import authority as auth
from app.federation import policy
from app.kms.simulated_hsm import KmsHsmError

REGISTRATION_TTL_MAX_SECONDS = 15 * 60  # registration packages are short-lived


class RegistrationClaims(BaseModel):
    """The document the ORIGIN org signs to register its public key with the
    TARGET org. The target must have captured the fingerprint out-of-band
    (attested_fingerprint) before pinning - pinning is not trust, the
    attestation is."""
    model_config = ConfigDict(extra="forbid")

    typ: str = Field(default="paari.federation-registration.v1")
    contract_version: str = Field(default=auth.CONTRACT_VERSION)
    jti: str = Field(min_length=8, max_length=64)
    origin_org: str = Field(min_length=1, max_length=64)
    target_org: str = Field(min_length=1, max_length=64)
    public_key_pem: str = Field(min_length=80, max_length=4000)
    public_key_algorithm: str = "ed25519"
    key_fingerprint: str = Field(min_length=8, max_length=128)
    key_handle: str = Field(min_length=1, max_length=128)
    attestation_channel: str = Field(min_length=3, max_length=64)
    attested_fingerprint: str = Field(min_length=8, max_length=128)
    iat: int
    exp: int


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _audit(db: Session, org_id: str, ref: str, kind: str, detail: dict,
           agent_id: str = "") -> None:
    record_audit(db, transaction_id=f"federation:{ref}", agent_id=agent_id,
                 parent_id=None, kind=kind, detail=detail, org_id=org_id)


# ---------------------------------------------------------------------------
# P3 - cross-deployment trust establishment (signed registration packages)
# ---------------------------------------------------------------------------

def build_registration_package(db: Session, origin_org: str, target_org: str,
                               attestation_channel: str,
                               attested_fingerprint: str,
                               jti: str | None = None) -> dict:
    """Origin side: sign a registration package for the target org.

    ``attested_fingerprint`` is the fingerprint the origin org claims the
    target org captured out-of-band. The target independently re-checks this
    against ITS OWN out-of-band record before pinning - a tampered package
    (public key swapped, fingerprint intact) fails the signature or the
    fingerprint check, and an unattested fingerprint fails the attestation
    check.
    """
    from datetime import timedelta
    vault, key_row = auth._org_signing_context(db, origin_org)
    if not vault.healthcheck(tenant=origin_org, active_key_id=key_row.key_handle):
        raise KmsHsmError("managed signing boundary is unavailable (fail-closed)")
    claims = RegistrationClaims(
        jti=jti or uuid.uuid4().hex,
        origin_org=origin_org, target_org=target_org,
        public_key_pem=vault.public_key_pem(key_row.key_handle, origin_org),
        public_key_algorithm=key_row.algorithm,
        key_fingerprint=key_row.fingerprint, key_handle=key_row.key_handle,
        attestation_channel=attestation_channel,
        attested_fingerprint=attested_fingerprint,
        iat=int(auth.now().timestamp()),
        exp=int((auth.now() + timedelta(seconds=REGISTRATION_TTL_MAX_SECONDS)).timestamp()),
    )
    payload = claims.model_dump()
    signature = vault.sign(key_row.key_handle,
                           crypto_utils.canonical_json(payload).encode("utf-8"),
                           tenant=origin_org)
    _audit(db, origin_org, claims.jti, "federation_registration_sent",
           {"target_org": target_org, "key_handle": key_row.key_handle,
            "fingerprint": key_row.fingerprint, "attestation_channel": attestation_channel,
            "managed_boundary": "simulated_hsm"})
    db.commit()
    return {"payload": payload, "signature_b64": _b64(signature),
            "signature_algorithm": key_row.algorithm,
            "issuer_key_fingerprint": key_row.fingerprint,
            "issuer_key_handle": key_row.key_handle}


def ingest_registration(db: Session, target_org: str, package: dict,
                        attested_fingerprint: str) -> models.FederationTrustAnchor:
    """Target side: verify + ingest a registration package, then pin the key.

    Verification ladder (fail-closed, specific reasons):
      1. signature valid under the EMBEDDED public key;
      2. embedded fingerprint matches the target's out-of-band attested
         fingerprint (the one the target captured via a verified offline
         channel - NOT the value the package itself claims);
      3. jti not replayed;
      4. package not expired.
    On success the key is pinned as a trust anchor and audited on the
    target's own tenant.
    """
    claims = RegistrationClaims.model_validate(package["payload"])
    if claims.target_org != target_org:
        raise KmsHsmError("registration is not addressed to this deployment's organization")
    if claims.origin_org == target_org:
        raise KmsHsmError("a deployment cannot register itself")
    if not crypto_utils.verify_signature(
            claims.public_key_pem, crypto_utils.canonical_json(claims.model_dump()),
            package["signature_b64"], algorithm=claims.public_key_algorithm):
        raise KmsHsmError("registration signature failed under the embedded public key")
    if not (claims.key_fingerprint and crypto_utils.public_key_fingerprint(
            claims.public_key_pem, algorithm=claims.public_key_algorithm) == claims.key_fingerprint):
        raise KmsHsmError("embedded public key does not match the claimed fingerprint")
    # The decisive check: the TARGET's own out-of-band attestation must match.
    # `attested_fingerprint` is supplied by the operator of THIS deployment
    # (recorded via a verified offline channel), not trusted from the package.
    if attested_fingerprint != claims.key_fingerprint:
        raise KmsHsmError("out-of-band attested fingerprint does not match the registered key")
    now_ts = auth.now().timestamp()
    if now_ts > claims.exp:
        raise KmsHsmError("registration package expired")
    replay = db.query(models.FederationRegistration).filter_by(jti=claims.jti).first()
    if replay is not None:
        raise KmsHsmError("registration jti already ingested (replay refused)")
    row = models.FederationRegistration(
        jti=claims.jti, origin_org=claims.origin_org, target_org=target_org,
        contract_version=claims.contract_version,
        public_key_pem=claims.public_key_pem,
        public_key_algorithm=claims.public_key_algorithm,
        key_fingerprint=claims.key_fingerprint, key_handle=claims.key_handle,
        attestation_channel=claims.attestation_channel,
        attested_fingerprint=attested_fingerprint, attested_at=auth.now(),
        signature_b64=package["signature_b64"],
        signature_algorithm=package.get("signature_algorithm", "ed25519"),
        status="PENDING_PIN")
    db.add(row)
    db.flush()
    anchor = auth.pin_trust_anchor(db, target_org, auth.PinRequest(
        issuer_org=claims.origin_org, public_key_pem=claims.public_key_pem,
        public_key_algorithm=claims.public_key_algorithm))
    row.status = "PINNED"
    _audit(db, target_org, claims.jti, "federation_registration_ingested",
           {"origin_org": claims.origin_org, "fingerprint": claims.key_fingerprint,
            "attestation_channel": claims.attestation_channel,
            "anchor_id": anchor.anchor_id})
    db.commit()
    return anchor


def list_registrations(db: Session, org_id: str) -> list[dict]:
    rows = db.query(models.FederationRegistration).filter(
        (models.FederationRegistration.origin_org == org_id)
        | (models.FederationRegistration.target_org == org_id)
    ).order_by(models.FederationRegistration.id.desc()).limit(200).all()
    return [{"registration_id": r.registration_id, "jti": r.jti,
             "origin_org": r.origin_org, "target_org": r.target_org,
             "key_handle": r.key_handle, "fingerprint": r.key_fingerprint,
             "status": r.status, "created_at": r.created_at} for r in rows]


# ---------------------------------------------------------------------------
# P4 - financial authority exchange across the network
# ---------------------------------------------------------------------------

def authority_wire_package(db: Session, token: models.FederationAuthorityToken) -> dict:
    """Issuer side: serialize a locally-issued token for network transfer.

    The package carries exactly what the receiver needs to verify
    independently: the signed claims, the signature, and the issuer key
    fingerprint the receiver's trust registry pins."""
    return {
        "payload": token.payload,
        "payload_digest": token.payload_digest,
        "signature_b64": token.signature_b64,
        "signature_algorithm": token.signature_algorithm,
        "issuer_org": token.issuer_org_id,
        "issuer_key_fingerprint": token.issuer_key_fingerprint,
        "jti": token.jti,
        "token_id": token.token_id,
    }


def receive_authority(db: Session, receiver_org: str, package: dict) -> models.FederationReceivedAuthority:
    """Receiver side: ingest + independently verify a remote authority.

    No issuer-database access: verification is entirely local - pinned
    public key + signature + canonical digest + policy checks. The received
    package is stored on the receiver's own tenant with its verdict so the
    receiver keeps an independent audit of everything it was presented.
    """
    claims = _claims_from_package(package)
    row = models.FederationReceivedAuthority(
        jti=claims.jti, issuer_org=claims.iss, receiver_org=receiver_org,
        contract_version=claims.contract_version,
        payload=claims.model_dump(),
        payload_digest=policy.digest_json(claims.model_dump()),
        signature_b64=package["signature_b64"],
        signature_algorithm=package.get("signature_algorithm", "ed25519"),
        issuer_key_fingerprint=package.get("issuer_key_fingerprint", claims.key_fingerprint),
        status="RECEIVED")
    replay = db.query(models.FederationReceivedAuthority).filter_by(jti=claims.jti).first()
    if replay is not None:
        replay.status = "REPLAYED"
        replay.verify_ok = False
        replay.verify_reason = "AUTHORITY_REPLAYED"
        _audit(db, receiver_org, claims.jti, "federation_authority_replayed",
                {"issuer_org": claims.iss})
        db.commit()
        return replay
    ok, reason = _verify_remote_claims(db, receiver_org, claims, package)
    row.verify_ok = ok
    row.verify_reason = reason
    row.status = "VERIFIED" if ok else "REJECTED"
    db.add(row)
    db.flush()
    _audit(db, receiver_org, claims.jti, "federation_authority_received",
           {"issuer_org": claims.iss, "amount_minor_units": claims.amount_minor_units,
            "currency": claims.currency, "transaction_reference": claims.transaction_reference,
            "verified": ok, "reason": reason},
           agent_id=claims.sub)
    db.commit()
    return row


def _verify_remote_claims(db: Session, receiver_org: str, claims, package: dict):
    moment = auth.now()
    if claims.contract_version not in {"v1"}:
        return False, "UNSUPPORTED_CONTRACT_VERSION"
    if claims.aud != receiver_org:
        return False, "WRONG_RECEIVER_ORG"
    if moment.timestamp() > claims.exp + auth.CLOCK_SKEW_LEEWAY_SECONDS:
        return False, "AUTHORITY_EXPIRED"
    if moment.timestamp() < claims.iat - auth.CLOCK_SKEW_LEEWAY_SECONDS:
        return False, "AUTHORITY_ISSUED_IN_FUTURE"
    anchor = auth._active_anchor(db, receiver_org, claims.iss, claims.key_fingerprint)
    if anchor is None:
        return False, "UNREGISTERED_ISSUER_OR_REVOKED_KEY"
    sig_ok = crypto_utils.verify_signature(
        anchor.pinned_key_pem, crypto_utils.canonical_json(claims.model_dump()),
        package["signature_b64"], algorithm=anchor.pinned_key_algorithm)
    if not sig_ok:
        return False, "SIGNATURE_MISMATCH"
    # Tamper detection: the package's claimed payload digest must equal the
    # canonical digest of what the package actually carries.
    if package.get("payload_digest") and \
            policy.digest_json(claims.model_dump()) != package["payload_digest"]:
        return False, "PAYLOAD_TAMPERED"
    if claims.amount_minor_units > claims.max_authority_minor_units:
        return False, "AMOUNT_EXCEEDS_MAXIMUM_AUTHORITY"
    beneficiary = db.query(models.ReceiverBeneficiary).filter_by(
        org_id=receiver_org, beneficiary_id=claims.beneficiary_id, status="ACTIVE").first()
    if beneficiary is None:
        return False, "UNAUTHORIZED_BENEFICIARY"
    return True, "AUTHORITY_VERIFIED"


def _claims_from_package(package: dict):
    from app.federation.authority import AuthorityTokenClaims
    return AuthorityTokenClaims.model_validate(package["payload"])


def sign_acknowledgement(db: Session, receiver_org: str, issuer_org: str, jti: str,
                         result: str, reason: str, amount_minor_units: int, currency: str,
                         verify_reason: str, token_payload_digest: str = "") -> dict:
    """Receiver side: sign the ACCEPT/REJECT response with B's OWN org key
    (distinct from the issuer's key), then ship the signed package back.
    Also stores B's local acknowledgement record (independent audit)."""
    if result not in {"ACCEPT", "REJECT"}:
        raise KmsHsmError("acknowledgement result must be ACCEPT or REJECT")
    vault, key_row = auth._org_signing_context(db, receiver_org)
    ack_payload = {
        "type": "paari.federated-acknowledgement.v1",
        "contract_version": auth.CONTRACT_VERSION,
        "token_jti": jti,
        "issuer_org": issuer_org,
        "receiver_org": receiver_org,
        "result": result, "reason": reason[:400],
        "verify_reason": verify_reason,
        "amount_minor_units": int(amount_minor_units), "currency": currency,
        "acknowledged_at": auth.now().isoformat(),
    }
    signature = vault.sign(key_row.key_handle,
                           crypto_utils.canonical_json(ack_payload).encode("utf-8"),
                           tenant=receiver_org)
    ack = models.FederationAcknowledgement(
        token_id=jti, receiver_org_id=receiver_org, issuer_org_id=issuer_org,
        result=result, reason=reason[:400],
        token_signature_verified=(verify_reason == "AUTHORITY_VERIFIED"),
        token_payload_digest=token_payload_digest, token_jti=jti,
        receiver_key_id=key_row.key_handle, receiver_key_fingerprint=key_row.fingerprint,
        signature_b64=_b64(signature), signature_algorithm=key_row.algorithm,
        payload_digest=policy.digest_json(ack_payload))
    db.add(ack)
    db.flush()
    _audit(db, receiver_org, jti, "federation_authority_acknowledged",
           {"result": result, "reason": reason[:400],
            "verify_reason": verify_reason, "receiver_key_id": key_row.key_handle,
            "managed_boundary": "simulated_hsm"},
           agent_id="")
    db.commit()
    return {"payload": ack_payload, "signature_b64": _b64(signature),
            "signature_algorithm": key_row.algorithm,
            "issuer_key_fingerprint": key_row.fingerprint,
            "sender_org": receiver_org, "jti": jti}


def receive_acknowledgement(db: Session, issuer_org: str, package: dict) -> models.FederationReceivedAcknowledgement:
    """Issuer side: ingest + verify the counterparty's signed response using
    the PINNED counterparty public key. jti single-use; the verified ACCEPT
    is what later gates payment execution."""
    payload = package["payload"]
    jti = str(payload.get("token_jti", ""))
    sender_org = package.get("sender_org", "")
    row = models.FederationReceivedAcknowledgement(
        jti=jti, issuer_org=issuer_org, receiver_org=sender_org,
        contract_version=str(payload.get("contract_version", "v1")),
        payload=payload, payload_digest=policy.digest_json(payload),
        signature_b64=package["signature_b64"],
        signature_algorithm=package.get("signature_algorithm", "ed25519"),
        peer_key_fingerprint=package.get("issuer_key_fingerprint", ""),
        result=str(payload.get("result", "")),
        status="RECEIVED")
    replay = db.query(models.FederationReceivedAcknowledgement).filter_by(jti=jti).first()
    if replay is not None:
        replay.status = "REPLAYED"
        replay.verify_ok = False
        replay.verify_reason = "ACKNOWLEDGEMENT_REPLAYED"
        _audit(db, issuer_org, jti, "federation_acknowledgement_replayed",
                {"receiver_org": sender_org})
        db.commit()
        return replay
    # Verify against the pinned PUBLIC key of the sending organization -
    # the issuer must have a trust anchor for the receiver (bidirectional
    # trust: B pinned A, and A must have pinned B to verify B's ack).
    anchor = auth._active_anchor(db, issuer_org, sender_org,
                                 package.get("issuer_key_fingerprint"))
    if anchor is None:
        row.verify_ok = False
        row.verify_reason = "RECEIVER_NOT_PINNED"
    else:
        ok = crypto_utils.verify_signature(
            anchor.pinned_key_pem, crypto_utils.canonical_json(payload),
            package["signature_b64"], algorithm=anchor.pinned_key_algorithm)
        row.verify_ok = ok
        row.verify_reason = "ACKNOWLEDGEMENT_VERIFIED" if ok else "SIGNATURE_MISMATCH"
    row.status = "VERIFIED" if row.verify_ok else "REJECTED"
    db.add(row)
    db.flush()
    # If this issuer deployment holds the local token row, mark it
    # acknowledged (the shared-instance v4.2 table is used for local
    # correlation; deployments that never issued the token simply skip).
    token = db.query(models.FederationAuthorityToken).filter_by(jti=jti,
                                                                issuer_org_id=issuer_org).first()
    if token is not None and row.verify_ok:
        token.status = "ACKNOWLEDGED"
    _audit(db, issuer_org, jti, "federation_acknowledgement_received",
           {"receiver_org": sender_org, "result": str(payload.get("result", "")),
            "verified": row.verify_ok, "reason": row.verify_reason},
           agent_id="")
    db.commit()
    return row


# ---------------------------------------------------------------------------
# P5 - execution gating + signed outcome notification
# ---------------------------------------------------------------------------

def accepted_acknowledgement(db: Session, issuer_org: str, jti: str) -> models.FederationReceivedAcknowledgement | None:
    """The execution gate: a VERIFIED + ACCEPT acknowledgement from the
    receiver, ingested on the issuer side."""
    row = db.query(models.FederationReceivedAcknowledgement).filter_by(
        jti=jti, issuer_org=issuer_org).order_by(
        models.FederationReceivedAcknowledgement.id.desc()).first()
    if row is None or not row.verify_ok or row.result != "ACCEPT":
        return None
    return row


def sign_outcome_notification(db: Session, issuer_org: str, jti: str,
                              final_state: str, provider_payment_id: str,
                              amount_minor_units: int, currency: str,
                              settlement_source: str,
                              authorization_id: str = "") -> dict:
    """Issuer side: sign the post-execution provider outcome so the receiver
    gets independently verifiable evidence. This is correlation evidence -
    the receiver still relies on its own acceptance record; the outcome does
    not move funds on the receiver side."""
    vault, key_row = auth._org_signing_context(db, issuer_org)
    payload = {
        "type": "paari.federated-outcome.v1",
        "contract_version": auth.CONTRACT_VERSION,
        "token_jti": jti,
        "issuer_org": issuer_org,
        "final_state": final_state,
        "provider_payment_id": provider_payment_id,
        "amount_minor_units": int(amount_minor_units), "currency": currency,
        "settlement_source": settlement_source,
        "authorization_id": authorization_id,
        "occurred_at": auth.now().isoformat(),
    }
    signature = vault.sign(key_row.key_handle,
                           crypto_utils.canonical_json(payload).encode("utf-8"),
                           tenant=issuer_org)
    _audit(db, issuer_org, jti, "federation_outcome_sent",
           {"final_state": final_state, "provider_payment_id": provider_payment_id,
            "settlement_source": settlement_source,
            "issuer_key_id": key_row.key_handle, "managed_boundary": "simulated_hsm"},
           agent_id="")
    db.commit()
    return {"payload": payload, "signature_b64": _b64(signature),
            "signature_algorithm": key_row.algorithm,
            "issuer_key_fingerprint": key_row.fingerprint,
            "sender_org": issuer_org, "jti": jti}


def receive_outcome(db: Session, receiver_org: str, package: dict) -> models.FederationOutcomeNotification:
    """Receiver side: verify + store the issuer's signed outcome.
    Correlation evidence only - it does NOT settle anything on this
    deployment and does NOT replace the issuer's reconciliation."""
    payload = package["payload"]
    jti = str(payload.get("token_jti", ""))
    sender_org = package.get("sender_org", "")
    row = models.FederationOutcomeNotification(
        jti=jti, issuer_org=sender_org, receiver_org=receiver_org,
        contract_version=str(payload.get("contract_version", "v1")),
        payload=payload, payload_digest=policy.digest_json(payload),
        signature_b64=package["signature_b64"],
        signature_algorithm=package.get("signature_algorithm", "ed25519"),
        issuer_key_fingerprint=package.get("issuer_key_fingerprint", ""),
        status="RECEIVED")
    replay = db.query(models.FederationOutcomeNotification).filter_by(jti=jti).first()
    if replay is not None:
        replay.status = "REPLAYED"
        replay.verify_ok = False
        replay.verify_reason = "OUTCOME_REPLAYED"
        _audit(db, receiver_org, jti, "federation_outcome_replayed",
                {"issuer_org": sender_org})
        db.commit()
        return replay
    anchor = auth._active_anchor(db, receiver_org, sender_org,
                                 package.get("issuer_key_fingerprint"))
    if anchor is None:
        row.verify_ok = False
        row.verify_reason = "UNREGISTERED_ISSUER_OR_REVOKED_KEY"
    else:
        ok = crypto_utils.verify_signature(
            anchor.pinned_key_pem, crypto_utils.canonical_json(payload),
            package["signature_b64"], algorithm=anchor.pinned_key_algorithm)
        row.verify_ok = ok
        row.verify_reason = "OUTCOME_VERIFIED" if ok else "SIGNATURE_MISMATCH"
    row.status = "VERIFIED" if row.verify_ok else "REJECTED"
    db.add(row)
    db.flush()
    _audit(db, receiver_org, jti, "federation_outcome_received",
           {"issuer_org": sender_org, "final_state": str(payload.get("final_state", "")),
            "provider_payment_id": str(payload.get("provider_payment_id", "")),
            "verified": row.verify_ok, "reason": row.verify_reason})
    db.commit()
    return row
