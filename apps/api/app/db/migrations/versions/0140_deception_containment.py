"""Hawk AI Deceive, phase 1b (HK-00.03.84): containment actions after a decoy touch, and a tenant's Deceive settings
(app/db/models/deception.py). Context canaries need no new table: they are decoys of the kind ``context_canary``.

Idempotent: each table is made only when missing. ``uq_decoy_containment_open`` is a partial unique index (one open
request per action and target in a tenant), written with plain columns and a string literal so it means the same on
PostgreSQL and SQLite.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0140_deception_containment"
down_revision = "0139_deception"
branch_labels = None
depends_on = None


#: The rows the partial unique index covers (app/db/models/deception.py has the same).
OPEN_CONTAINMENT = "status = 'pending_approval'"


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("decoy_containment_actions"):
        op.create_table(
            "decoy_containment_actions",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("hit_id", sa.String(length=36), sa.ForeignKey("decoy_hits.id", ondelete="SET NULL"), nullable=True),
            sa.Column("decoy_id", sa.String(length=36), sa.ForeignKey("decoy_assets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("action", sa.String(length=32), nullable=False),
            sa.Column("target", sa.String(length=256), nullable=False),
            sa.Column("target_user_id", sa.String(length=36), nullable=True),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="pending_approval"),
            sa.Column("reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("requested_by_user_id", sa.String(length=36), nullable=True),
            sa.Column("decided_by_user_id", sa.String(length=36), nullable=True),
            sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("evidence_node_id", sa.String(length=36), nullable=True),
            *_timestamps(),
        )
        op.create_index("idx_decoy_containment_tenant_status", "decoy_containment_actions", ["tenant_id", "status"])
    if not any(index.get("name") == "uq_decoy_containment_open" for index in sa.inspect(op.get_bind()).get_indexes("decoy_containment_actions")):
        op.create_index(
            "uq_decoy_containment_open",
            "decoy_containment_actions",
            ["tenant_id", "action", "target"],
            unique=True,
            postgresql_where=sa.text(OPEN_CONTAINMENT),
            sqlite_where=sa.text(OPEN_CONTAINMENT),
        )
    if not inspector.has_table("deception_settings"):
        op.create_table(
            "deception_settings",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("allow_self_approval", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
            *_timestamps(),
        )
        op.create_index("uq_deception_settings_tenant", "deception_settings", ["tenant_id"], unique=True)


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table, indexes in (
        ("deception_settings", ("uq_deception_settings_tenant",)),
        ("decoy_containment_actions", ("uq_decoy_containment_open", "idx_decoy_containment_tenant_status")),
    ):
        if inspector.has_table(table):
            for index in indexes:
                op.drop_index(index, table_name=table)
            op.drop_table(table)
