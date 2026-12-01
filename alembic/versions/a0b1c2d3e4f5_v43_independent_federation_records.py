"""Paari v4.3: independent institutional federation records.

Revision ID: a0b1c2d3e4f5
Revises: f9a0b1c2d3e4

Creates the four tables that back the two-deployment federation flow on top
of the v4.2 shared-instance tables:

  * federation_registrations          - signed, out-of-band attested
                                         federation identity packages
                                         (public key + fingerprint, self-signed
                                         by the origin org's managed key).
  * federation_received_authorities   - counterparty authority packages THIS
                                         deployment received (receiver-side
                                         independent audit).
  * federation_received_acknowledgements - counterparty signed acknowledgements
                                         THIS deployment received (issuer-side
                                         independent audit).
  * federation_outcome_notifications  - signed post-execution outcome
                                         notifications between deployments.

Independence principle: the two Paari deployments never share a database.
Each stores its OWN issued + received records; cross-deployment correlation
is by token jti + payload digest + public-key fingerprint only. No private
key material moves between deployments; the only key bytes persisted are
published public keys and their fingerprints.

Id-uniqueness follows the confirmed-0-drift ``tenant_usage_events``
convention (migration d1e2f3a4b5c6): the model declares ``unique=True,
index=True`` on the id column and this migration creates a plain column
plus a standalone unique index (NOT an inline UNIQUE constraint), so
``alembic check`` reports 0 drift on both SQLite and PostgreSQL.
"""
from alembic import op
import sqlalchemy as sa
from app.database import UTCDateTime

revision = "a0b1c2d3e4f5"
down_revision = "f9a0b1c2d3e4"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "federation_registrations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("registration_id", sa.String(64), nullable=False),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column("origin_org", sa.String(64), nullable=False),
        sa.Column("target_org", sa.String(64), nullable=False),
        sa.Column("contract_version", sa.String(8), nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("public_key_algorithm", sa.String(20), nullable=False),
        sa.Column("key_fingerprint", sa.String(128), nullable=False),
        sa.Column("key_handle", sa.String(128), nullable=False),
        sa.Column("attestation_channel", sa.String(64), nullable=False),
        sa.Column("attested_fingerprint", sa.String(128), nullable=False),
        sa.Column("attested_at", UTCDateTime(), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_registrations_registration_id", "federation_registrations", ["registration_id"], unique=True)
    op.create_index("ix_federation_registrations_jti", "federation_registrations", ["jti"], unique=True)
    op.create_index("ix_federation_registrations_origin_org", "federation_registrations", ["origin_org"])
    op.create_index("ix_federation_registrations_target_org", "federation_registrations", ["target_org"])

    op.create_table(
        "federation_received_authorities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("received_id", sa.String(64), nullable=False),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column("issuer_org", sa.String(64), nullable=False),
        sa.Column("receiver_org", sa.String(64), nullable=False),
        sa.Column("contract_version", sa.String(8), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("payload_digest", sa.String(64), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("issuer_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("verify_ok", sa.Boolean(), nullable=False),
        sa.Column("verify_reason", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("received_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_received_authorities_received_id", "federation_received_authorities", ["received_id"], unique=True)
    op.create_index("ix_federation_received_authorities_jti", "federation_received_authorities", ["jti"], unique=True)
    op.create_index("ix_federation_received_authorities_issuer_org", "federation_received_authorities", ["issuer_org"])
    op.create_index("ix_federation_received_authorities_receiver_org", "federation_received_authorities", ["receiver_org"])

    op.create_table(
        "federation_received_acknowledgements",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("received_id", sa.String(64), nullable=False),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column("issuer_org", sa.String(64), nullable=False),
        sa.Column("receiver_org", sa.String(64), nullable=False),
        sa.Column("contract_version", sa.String(8), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("payload_digest", sa.String(64), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("peer_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("result", sa.String(10), nullable=False),
        sa.Column("verify_ok", sa.Boolean(), nullable=False),
        sa.Column("verify_reason", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("received_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_received_acknowledgements_received_id", "federation_received_acknowledgements", ["received_id"], unique=True)
    op.create_index("ix_federation_received_acknowledgements_jti", "federation_received_acknowledgements", ["jti"], unique=True)
    op.create_index("ix_federation_received_acknowledgements_issuer_org", "federation_received_acknowledgements", ["issuer_org"])
    op.create_index("ix_federation_received_acknowledgements_receiver_org", "federation_received_acknowledgements", ["receiver_org"])

    op.create_table(
        "federation_outcome_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("notification_id", sa.String(64), nullable=False),
        sa.Column("jti", sa.String(64), nullable=False),
        sa.Column("issuer_org", sa.String(64), nullable=False),
        sa.Column("receiver_org", sa.String(64), nullable=False),
        sa.Column("contract_version", sa.String(8), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("payload_digest", sa.String(64), nullable=False),
        sa.Column("signature_b64", sa.String(8000), nullable=False),
        sa.Column("signature_algorithm", sa.String(20), nullable=False),
        sa.Column("issuer_key_fingerprint", sa.String(128), nullable=False),
        sa.Column("verify_ok", sa.Boolean(), nullable=False),
        sa.Column("verify_reason", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("received_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_outcome_notifications_notification_id", "federation_outcome_notifications", ["notification_id"], unique=True)
    op.create_index("ix_federation_outcome_notifications_jti", "federation_outcome_notifications", ["jti"], unique=True)
    op.create_index("ix_federation_outcome_notifications_issuer_org", "federation_outcome_notifications", ["issuer_org"])
    op.create_index("ix_federation_outcome_notifications_receiver_org", "federation_outcome_notifications", ["receiver_org"])

    op.create_table(
        "federation_service_credentials",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("credential_id", sa.String(64), nullable=False),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=True),
        sa.Column("last_used_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_federation_service_credentials_credential_id", "federation_service_credentials", ["credential_id"], unique=True)
    op.create_index("ix_federation_service_credentials_org_id", "federation_service_credentials", ["org_id"])


def downgrade():
    op.drop_index("ix_federation_service_credentials_org_id", table_name="federation_service_credentials")
    op.drop_index("ix_federation_service_credentials_credential_id", table_name="federation_service_credentials")
    op.drop_table("federation_service_credentials")

    op.drop_index("ix_federation_outcome_notifications_receiver_org", table_name="federation_outcome_notifications")
    op.drop_index("ix_federation_outcome_notifications_issuer_org", table_name="federation_outcome_notifications")
    op.drop_index("ix_federation_outcome_notifications_jti", table_name="federation_outcome_notifications")
    op.drop_index("ix_federation_outcome_notifications_notification_id", table_name="federation_outcome_notifications")
    op.drop_table("federation_outcome_notifications")

    op.drop_index("ix_federation_received_acknowledgements_receiver_org", table_name="federation_received_acknowledgements")
    op.drop_index("ix_federation_received_acknowledgements_issuer_org", table_name="federation_received_acknowledgements")
    op.drop_index("ix_federation_received_acknowledgements_jti", table_name="federation_received_acknowledgements")
    op.drop_index("ix_federation_received_acknowledgements_received_id", table_name="federation_received_acknowledgements")
    op.drop_table("federation_received_acknowledgements")

    op.drop_index("ix_federation_received_authorities_receiver_org", table_name="federation_received_authorities")
    op.drop_index("ix_federation_received_authorities_issuer_org", table_name="federation_received_authorities")
    op.drop_index("ix_federation_received_authorities_jti", table_name="federation_received_authorities")
    op.drop_index("ix_federation_received_authorities_received_id", table_name="federation_received_authorities")
    op.drop_table("federation_received_authorities")

    op.drop_index("ix_federation_registrations_target_org", table_name="federation_registrations")
    op.drop_index("ix_federation_registrations_origin_org", table_name="federation_registrations")
    op.drop_index("ix_federation_registrations_jti", table_name="federation_registrations")
    op.drop_index("ix_federation_registrations_registration_id", table_name="federation_registrations")
    op.drop_table("federation_registrations")
