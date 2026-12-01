"""Paari v4.2: federated financial authority exchange between organizations.

Revision ID: f9a0b1c2d3e4
Revises: f7a8b9c0d1e2

Creates the three tables that back the two-organization federation flow:

  * federation_trust_anchors    - a public key snapshot one org has pinned
                                   for another org (out-of-band trust).
  * federation_authority_tokens - issuer-org-signed, transaction-specific
                                   financial authority (the "envelope").
  * federation_acknowledgements - receiver-org's signed ACCEPT/REJECT of a
                                   token.

Id-uniqueness follows the confirmed-0-drift ``tenant_usage_events``
convention (migration d1e2f3a4b5c6): the model declares ``unique=True,
index=True`` on the id column, and this migration creates a plain column
plus a standalone unique index (NOT an inline UNIQUE constraint). On
PostgreSQL an inline constraint would surface as ``remove_constraint``
drift under ``alembic check`` (the e8f901234567 / f7a8b9c0d1e2 class of
bug); a standalone unique index matches the reflected metadata exactly on
both dialects.

No private key material is stored in these tables. The only key bytes
present are PUBLISHED public keys (PEM / raw) that a receiver pinned when
it opened a trust link. The issuer's private key - which may live in a
managed KMS/HSM - never leaves that boundary.
"""
from alembic import op
import sqlalchemy as sa
from app.database import UTCDateTime

revision = "f9a0b1c2d3e4"
down_revision = "f7a8b9c0d1e2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "federation_trust_anchors",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("anchor_id", sa.String(64), nullable=False),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("pinned_org_id", sa.String(64), nullable=False),
        sa.Column("pinned_key_pem", sa.Text(), nullable=False),
        sa.Column("pinned_key_algorithm", sa.String(20), nullable=False),
        sa.Column("pinned_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("pinned_key_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("pinned_at", UTCDateTime(), nullable=False),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
        sa.Column("revocation_reason", sa.String(240), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    # Note: no unique constraint on (org_id, pinned_org_id). Multiple ACTIVE
    # pins per pair are allowed so a rotated issuer key can be pinned while
    # the old snapshot remains for historical-token verification.
    op.create_index("ix_federation_trust_anchors_anchor_id", "federation_trust_anchors", ["anchor_id"], unique=True)
    op.create_index("ix_federation_trust_anchors_org_id", "federation_trust_anchors", ["org_id"])
    op.create_index("ix_federation_trust_anchors_pinned_org_id", "federation_trust_anchors", ["pinned_org_id"])

    op.create_table(
        "federation_org_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("key_handle", sa.String(128), nullable=False),
        sa.Column("algorithm", sa.String(20), nullable=False),
        sa.Column("fingerprint", sa.String(128), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("note", sa.String(240), nullable=False),
        sa.Column("retired_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_org_keys_key_id", "federation_org_keys", ["key_id"], unique=True)
    op.create_index("ix_federation_org_keys_org_id", "federation_org_keys", ["org_id"])

    op.create_table(
        "federation_authority_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_id", sa.String(64), nullable=False),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column("issuer_org_id", sa.String(64), nullable=False),
        sa.Column("receiver_org_id", sa.String(64), nullable=False),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("beneficiary_id", sa.String(64), nullable=False),
        sa.Column("mandate_id", sa.String(64), nullable=True),
        sa.Column("transaction_reference", sa.String(128), nullable=False),
        sa.Column("amount_minor_units", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(10), nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("purpose", sa.String(500), nullable=False),
        sa.Column("max_authority_minor_units", sa.Integer(), nullable=False),
        sa.Column("issued_at", UTCDateTime(), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("payload_digest", sa.String(64), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("issuer_key_id", sa.String(128), nullable=False),
        sa.Column("issuer_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
        sa.Column("revocation_reason", sa.String(240), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_authority_tokens_token_id", "federation_authority_tokens", ["token_id"], unique=True)
    op.create_index("ix_federation_authority_tokens_jti", "federation_authority_tokens", ["jti"], unique=True)
    op.create_index("ix_federation_authority_tokens_issuer_org_id", "federation_authority_tokens", ["issuer_org_id"])
    op.create_index("ix_federation_authority_tokens_receiver_org_id", "federation_authority_tokens", ["receiver_org_id"])
    op.create_index("ix_federation_authority_tokens_agent_id", "federation_authority_tokens", ["agent_id"])
    op.create_index("ix_federation_authority_tokens_mandate_id", "federation_authority_tokens", ["mandate_id"])

    op.create_table(
        "federation_acknowledgements",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("acknowledgement_id", sa.String(64), nullable=False),
        sa.Column("token_id", sa.String(64), nullable=False),
        sa.Column("receiver_org_id", sa.String(64), nullable=False),
        sa.Column("issuer_org_id", sa.String(64), nullable=False),
        sa.Column("result", sa.String(10), nullable=False),
        sa.Column("reason", sa.String(400), nullable=False),
        sa.Column("token_signature_verified", sa.Boolean(), nullable=False),
        sa.Column("token_payload_digest", sa.String(64), nullable=False),
        sa.Column("token_jti", sa.String(64), nullable=False),
        sa.Column("receiver_key_id", sa.String(128), nullable=False),
        sa.Column("receiver_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("payload_digest", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("acknowledged_at", UTCDateTime(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_acknowledgements_acknowledgement_id", "federation_acknowledgements", ["acknowledgement_id"], unique=True)
    op.create_index("ix_federation_acknowledgements_token_id", "federation_acknowledgements", ["token_id"])
    op.create_index("ix_federation_acknowledgements_receiver_org_id", "federation_acknowledgements", ["receiver_org_id"])
    op.create_index("ix_federation_acknowledgements_issuer_org_id", "federation_acknowledgements", ["issuer_org_id"])


def downgrade():
    op.drop_index("ix_federation_org_keys_org_id", table_name="federation_org_keys")
    op.drop_index("ix_federation_org_keys_key_id", table_name="federation_org_keys")
    op.drop_table("federation_org_keys")

    op.drop_index("ix_federation_acknowledgements_issuer_org_id", table_name="federation_acknowledgements")
    op.drop_index("ix_federation_acknowledgements_receiver_org_id", table_name="federation_acknowledgements")
    op.drop_index("ix_federation_acknowledgements_token_id", table_name="federation_acknowledgements")
    op.drop_index("ix_federation_acknowledgements_acknowledgement_id", table_name="federation_acknowledgements")
    op.drop_table("federation_acknowledgements")

    op.drop_index("ix_federation_authority_tokens_mandate_id", table_name="federation_authority_tokens")
    op.drop_index("ix_federation_authority_tokens_agent_id", table_name="federation_authority_tokens")
    op.drop_index("ix_federation_authority_tokens_receiver_org_id", table_name="federation_authority_tokens")
    op.drop_index("ix_federation_authority_tokens_issuer_org_id", table_name="federation_authority_tokens")
    op.drop_index("ix_federation_authority_tokens_jti", table_name="federation_authority_tokens")
    op.drop_index("ix_federation_authority_tokens_token_id", table_name="federation_authority_tokens")
    op.drop_table("federation_authority_tokens")

    op.drop_index("ix_federation_trust_anchors_pinned_org_id", table_name="federation_trust_anchors")
    op.drop_index("ix_federation_trust_anchors_org_id", table_name="federation_trust_anchors")
    op.drop_index("ix_federation_trust_anchors_anchor_id", table_name="federation_trust_anchors")
    op.drop_table("federation_trust_anchors")
