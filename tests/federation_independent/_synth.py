"""Synthetic federated-authority wire packages for the negative-verify rows.

To deterministically exercise the receiver's fail-closed verdicts
(AUTHORITY_EXPIRED, SIGNATURE_MISMATCH, UNREGISTERED_ISSUER, WRONG_RECEIVER,
UNAUTHORIZED_BENEFICIARY) we build a locally-signed package with our OWN
Ed25519 key, pin that key on the receiver under a chosen issuer org, and hand
the receiver the wire package. No issuer KMS is involved - the test process
holds the private key it signs with, which is exactly what an external
attacker (or a fresh trusted issuer) would present.

``policy_digest`` is a 64-hex placeholder: it is part of the signed document
so the signature still verifies, but it is never cross-checked against a
live policy on the receiver side (the receiver checks the cryptographic +
policy *boundaries*, not the issuer's local policy digest).
"""
from __future__ import annotations

import time
import uuid

from app import crypto_utils
from paari_agent.crypto import fingerprint, generate_keypair, sign_text


def synth_package(*,
                  issuer_org: str,
                  receiver_org: str,
                  beneficiary_id: str,
                  jti: str | None = None,
                  amount: int = 185000,
                  max_amount: int = 2_000_000,
                  currency: str = "INR",
                  aud_override: str | None = None,
                  exp_delta_s: int = 120,
                  iat_offset_s: int = -10,
                  key: tuple[str, str] | None = None,
                  ref: str = "SYN-REF") -> dict:
    """Build + sign a synthetic authority wire package.

    Returns the wire dict (payload/signature_b64/issuer_org/
    issuer_key_fingerprint/jti) plus the signing public key under
    ``_signing_public_pem`` so the caller can pin it on the receiver first.
    """
    priv, pub = key or generate_keypair()
    now = int(time.time())
    payload = {
        "typ": "paari.federated-authority.v1",
        "contract_version": "v1",
        "jti": jti or uuid.uuid4().hex,
        "iss": issuer_org,
        "aud": aud_override or receiver_org,
        "sub": "agent-synthetic",
        "beneficiary_id": beneficiary_id,
        "transaction_reference": ref,
        "amount_minor_units": int(amount),
        "currency": currency,
        "action": "make_payment",
        "purpose": "synthetic federated verification",
        "max_authority_minor_units": int(max_amount),
        "mandate_id": None,
        "policy_digest": "0" * 64,
        "iat": now + iat_offset_s,
        "exp": now + exp_delta_s,
        "kid": "synthetic-key",
        "key_fingerprint": fingerprint(pub),
    }
    signature = sign_text(priv, crypto_utils.canonical_json(payload))
    wire = {
        "payload": payload,
        "signature_b64": signature,
        "signature_algorithm": "ed25519",
        "issuer_org": issuer_org,
        "issuer_key_fingerprint": fingerprint(pub),
        "jti": payload["jti"],
        "_signing_public_pem": pub,
    }
    return wire
