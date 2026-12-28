"""Hawk AI Deceive (HK-00.03.82): decoy assets, where they were placed, their hits and the allowlist
(app/db/models/deception.py).

Idempotent: each table is made only when missing. The downgrade drops them (decoy credentials were never usable).

``uq_decoy_assets_active_tool`` is a partial unique index: one active decoy tool per name in a tenant, while retired
decoys keep their names. PostgreSQL and SQLite both support ``CREATE UNIQUE INDEX ... WHERE``; NULLs never collide in
either, and the WHERE clause names only plain columns and string literals, so it means the same on both.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0139_deception"
down_revision = "0138_provider_console"
branch_labels = None
depends_on = None


#: The rows the partial unique index covers (app/db/models/deception.py has the same).
ACTIVE_TOOL = "kind = 'mcp_tool' AND status = 'active'"


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("decoy_assets"):
        op.create_table(
            "decoy_assets",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(length=32), nullable=False),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
            sa.Column("mode", sa.String(length=16), nullable=False, server_default="monitor"),
            sa.Column("secret_hash", sa.String(length=64), nullable=True),
            sa.Column("secret_prefix", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("created_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("retired_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("rotation_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("hit_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
            *_timestamps(),
        )
        op.create_index("idx_decoy_assets_tenant_kind_status", "decoy_assets", ["tenant_id", "kind", "status"])
        op.create_index("uq_decoy_assets_secret_hash", "decoy_assets", ["secret_hash"], unique=True)
    if not any(index.get("name") == "uq_decoy_assets_active_tool" for index in sa.inspect(op.get_bind()).get_indexes("decoy_assets")):
        op.create_index(
            "uq_decoy_assets_active_tool",
            "decoy_assets",
            ["tenant_id", "name"],
            unique=True,
            postgresql_where=sa.text(ACTIVE_TOOL),
            sqlite_where=sa.text(ACTIVE_TOOL),
        )
    if not inspector.has_table("decoy_placements"):
        op.create_table(
            "decoy_placements",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("decoy_id", sa.String(length=36), sa.ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("location", sa.String(length=255), nullable=False),
            sa.Column("note", sa.Text(), nullable=False, server_default=""),
            sa.Column("placed_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            *_timestamps(),
        )
        op.create_index("idx_decoy_placements_tenant_decoy", "decoy_placements", ["tenant_id", "decoy_id"])
    if not inspector.has_table("decoy_hits"):
        op.create_table(
            "decoy_hits",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("decoy_id", sa.String(length=36), sa.ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("decoy_kind", sa.String(length=32), nullable=False),
            sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("channel", sa.String(length=48), nullable=False, server_default=""),
            sa.Column("session_id", sa.String(length=256), nullable=True),
            sa.Column("agent_identity_id", sa.String(length=64), nullable=True),
            sa.Column("user_id", sa.String(length=36), nullable=True),
            sa.Column("machine_id", sa.String(length=128), nullable=True),
            sa.Column("ai_system_id", sa.String(length=36), nullable=True),
            sa.Column("app_key_prefix", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("mcp_server_id", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("client_app", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("ip", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("user_agent", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("route", sa.String(length=256), nullable=False, server_default=""),
            sa.Column("args_digest", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("args_keys", sa.JSON(), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=False, server_default="0"),
            sa.Column("allowlisted", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("alerted", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("finding_id", sa.String(length=36), nullable=True),
            sa.Column("evidence_node_id", sa.String(length=36), nullable=True),
            *_timestamps(),
        )
        op.create_index("idx_decoy_hits_tenant_observed", "decoy_hits", ["tenant_id", "observed_at"])
        op.create_index("idx_decoy_hits_tenant_decoy", "decoy_hits", ["tenant_id", "decoy_id"])
    if not inspector.has_table("decoy_allowlist"):
        op.create_table(
            "decoy_allowlist",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(length=32), nullable=False),
            sa.Column("value", sa.String(length=128), nullable=False),
            sa.Column("note", sa.Text(), nullable=False, server_default=""),
            sa.Column("decoy_id", sa.String(length=36), sa.ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            *_timestamps(),
        )
        op.create_index("idx_decoy_allowlist_tenant_kind", "decoy_allowlist", ["tenant_id", "kind"])


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table, indexes in (
        ("decoy_allowlist", ("idx_decoy_allowlist_tenant_kind",)),
        ("decoy_hits", ("idx_decoy_hits_tenant_decoy", "idx_decoy_hits_tenant_observed")),
        ("decoy_placements", ("idx_decoy_placements_tenant_decoy",)),
        ("decoy_assets", ("uq_decoy_assets_active_tool", "uq_decoy_assets_secret_hash", "idx_decoy_assets_tenant_kind_status")),
    ):
        if inspector.has_table(table):
            for index in indexes:
                op.drop_index(index, table_name=table)
            op.drop_table(table)
