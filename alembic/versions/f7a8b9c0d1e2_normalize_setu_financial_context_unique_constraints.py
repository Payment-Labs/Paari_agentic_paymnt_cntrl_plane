"""Normalize redundant UNIQUE constraints on the Setu / financial-context tables.

Revision ID: f7a8b9c0d1e2
Revises: d1e2f3a4b5c6

``e8f901234567`` (v3.7) removed redundant single-column UNIQUE constraints from
the *receiver/federation* tables that were created as both an inline UNIQUE
constraint and a separate named unique index. It ran before the Setu
(a5b6c7d8e9f0 / b6c7d8e9f0a1) and financial-context tables were created, so
those tables still carry the same duplicate on PostgreSQL and ``alembic check``
reports four ``remove_constraint`` operations against the current SQLAlchemy
metadata (which models ``snapshot_id`` / ``binding_id`` / ``setu_consent_id`` /
``data_session_id`` as ``unique=True, index=True`` = a unique index, not a
named constraint).

This migration drops each redundant single-column UNIQUE constraint on the four
target tables **only** when an independent, non-partial unique index on the same
column already exists (so no uniqueness guarantee is lost). Inbound foreign keys
that depend on a constraint are dropped and re-created against the surviving
index. SQLite already treats these columns as unique indexes, so it is a no-op
there.

Downgrade is intentionally a no-op: recreating the redundant constraints would
reinstate the metadata drift without restoring any lost guarantee.
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f7a8b9c0d1e2"
down_revision: Union[str, None] = "d1e2f3a4b5c6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Tables that were created AFTER e8f901234567 and therefore were never
# normalized by it. Each column is declared in the model as
# ``unique=True, index=True`` so Postgres ends up with BOTH a named UNIQUE
# constraint and an independent unique index; the metadata wants the index.
_TARGETS: dict[str, set[str]] = {
    "financial_context_snapshots": {"snapshot_id"},
    "setu_consent_mandate_bindings": {"binding_id"},
    "setu_consents": {"setu_consent_id"},
    "setu_data_sessions": {"data_session_id"},
}


def _independent_unique_index_columns(inspector, table: str) -> set[tuple[str, ...]]:
    """Column tuples protected by a standalone (non-partial, non-constraint)
    unique index. The implicit index that backs a UNIQUE constraint is tagged
    ``duplicates_constraint`` and is excluded: dropping that constraint would
    remove that very index."""
    result: set[tuple[str, ...]] = set()
    for index in inspector.get_indexes(table):
        if not index.get("unique") or index.get("duplicates_constraint"):
            continue
        columns = tuple(index.get("column_names") or ())
        if not columns or any(col is None for col in columns):
            continue
        dialect_options = index.get("dialect_options") or {}
        if dialect_options.get("postgresql_where"):
            continue
        result.add(columns)
    return result


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        # SQLite metadata already treats these as unique indexes and its
        # reflection does not surface the extra constraints. No DDL needed.
        return

    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    drop_constraints: list[tuple[str, str, str]] = []

    for table, columns in _TARGETS.items():
        if table not in tables:
            continue
        independent_indexes = _independent_unique_index_columns(inspector, table)
        for constraint in inspector.get_unique_constraints(table):
            column_names = tuple(constraint.get("column_names") or ())
            name = constraint.get("name")
            if (name and len(column_names) == 1 and column_names[0] in columns
                    and column_names in independent_indexes):
                drop_constraints.append((table, name, column_names[0]))

    if not drop_constraints:
        return

    # An inbound FK may be attached to the UNIQUE constraint being removed.
    # Preserve every inbound FK and re-create it once the surviving standalone
    # unique index is available to back the referenced key. (For these four
    # columns there are currently no inbound FKs, but keep the logic so the
    # migration stays correct if a later revision adds one.)
    target_columns = {(table, col) for table, _name, col in drop_constraints}
    inbound: list[dict] = []
    for source_table in sorted(tables):
        for fk in inspector.get_foreign_keys(source_table):
            target_table = fk.get("referred_table")
            referred_columns = tuple(fk.get("referred_columns") or ())
            constrained_columns = tuple(fk.get("constrained_columns") or ())
            if (not fk.get("name") or not target_table or len(referred_columns) != 1
                    or len(constrained_columns) != 1):
                continue
            if (target_table, referred_columns[0]) in target_columns:
                inbound.append({"source_table": source_table, **fk})

    for fk in inbound:
        op.drop_constraint(fk["name"], fk["source_table"], type_="foreignkey")

    for table, constraint_name, _column in drop_constraints:
        op.drop_constraint(constraint_name, table, type_="unique")

    for fk in inbound:
        options = fk.get("options") or {}
        kwargs: dict = {}
        for option in ("onupdate", "ondelete", "deferrable", "initially", "match"):
            if options.get(option) is not None:
                kwargs[option] = options[option]
        op.create_foreign_key(
            fk["name"], fk["source_table"], fk["referred_table"],
            fk.get("constrained_columns") or [], fk.get("referred_columns") or [],
            **kwargs,
        )


def downgrade() -> None:
    # No-op: re-adding the redundant constraints would reinstate the drift
    # without restoring any uniqueness guarantee that was actually lost.
    pass
