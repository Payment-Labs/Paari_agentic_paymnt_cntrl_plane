"""Paari v4.1 privacy-minimized tenant usage metering foundation."""
from alembic import op
import sqlalchemy as sa
from app.database import UTCDateTime

revision = "d1e2f3a4b5c6"
down_revision = "c7d8e9f0a1b2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "tenant_usage_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("usage_event_id", sa.String(64), nullable=False),
        sa.Column("org_id", sa.String(64), nullable=False),
        sa.Column("metric", sa.String(80), nullable=False),
        sa.Column("event_key", sa.String(160), nullable=False),
        sa.Column("quantity", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("unit", sa.String(32), nullable=False, server_default="event"),
        sa.Column("source_ref", sa.String(64), nullable=True),
        sa.Column("period_key", sa.String(7), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("org_id", "event_key", name="uq_tenant_usage_org_event_key"),
        sa.CheckConstraint("quantity > 0", name="ck_tenant_usage_quantity_positive"),
    )
    op.create_index("ix_tenant_usage_events_usage_event_id", "tenant_usage_events", ["usage_event_id"], unique=True)
    op.create_index("ix_tenant_usage_events_org_id", "tenant_usage_events", ["org_id"])
    op.create_index("ix_tenant_usage_events_metric", "tenant_usage_events", ["metric"])
    op.create_index("ix_tenant_usage_events_period_key", "tenant_usage_events", ["period_key"])
    op.create_index("ix_tenant_usage_org_period_metric", "tenant_usage_events", ["org_id", "period_key", "metric"])


def downgrade():
    op.drop_index("ix_tenant_usage_org_period_metric", table_name="tenant_usage_events")
    op.drop_index("ix_tenant_usage_events_period_key", table_name="tenant_usage_events")
    op.drop_index("ix_tenant_usage_events_metric", table_name="tenant_usage_events")
    op.drop_index("ix_tenant_usage_events_org_id", table_name="tenant_usage_events")
    op.drop_index("ix_tenant_usage_events_usage_event_id", table_name="tenant_usage_events")
    op.drop_table("tenant_usage_events")
