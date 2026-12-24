"""Decisions Hawk AI pushes to security tools, and Defender response actions (app/db/models/connector_push.py).

- connector_push_items: one row per connector, kind and value (Defender for Cloud Apps app tags, CrowdStrike IOCs);
  Hawk AI only changes or removes its own.
- defender_response_actions: Defender for Endpoint machine actions requested from Hawk AI findings, with who asked,
  who approved and Defender's status; one open request per connector, device and action (a partial unique index).

Idempotent: tables and indexes are made only when missing.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0136_connector_push_and_response"
down_revision = "0135_prompt_text_privacy"
branch_labels = None
depends_on = None

OPEN_STATES_SQL = "state IN ('pending_approval', 'approving', 'submitted', 'in_progress')"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("connector_push_items"):
        op.create_table(
            "connector_push_items",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("connector_id", sa.String(length=36), sa.ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(length=32), nullable=False),
            sa.Column("item_value", sa.String(length=512), nullable=False),
            sa.Column("action", sa.String(length=32), nullable=False),
            sa.Column("app_key", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("app_label", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("reason", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("external_id", sa.String(length=128), nullable=True),
            sa.Column("state", sa.String(length=16), nullable=False, server_default="active"),
            sa.Column("failure_reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        inspector = sa.inspect(op.get_bind())
    existing = {item["name"] for item in inspector.get_indexes("connector_push_items")}
    if "uq_connector_push_item" not in existing:
        op.create_index("uq_connector_push_item", "connector_push_items", ["connector_id", "kind", "item_value"], unique=True)
    if "idx_connector_push_items_tenant" not in existing:
        op.create_index("idx_connector_push_items_tenant", "connector_push_items", ["tenant_id", "connector_id", "kind"])

    if not inspector.has_table("defender_response_actions"):
        op.create_table(
            "defender_response_actions",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("connector_id", sa.String(length=36), sa.ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("machine_id", sa.String(length=64), nullable=False),
            sa.Column("device_name", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("action", sa.String(length=48), nullable=False),
            sa.Column("params", sa.JSON(), nullable=False),
            sa.Column("comment", sa.Text(), nullable=False, server_default=""),
            sa.Column("finding_id", sa.String(length=64), nullable=True),
            sa.Column("requested_by", sa.String(length=36), nullable=True),
            sa.Column("requested_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("allow_self_approval", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("parameter_hash", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("approved_by", sa.String(length=36), nullable=True),
            sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("state", sa.String(length=24), nullable=False, server_default="pending_approval"),
            sa.Column("mde_action_id", sa.String(length=64), nullable=True),
            sa.Column("mde_status", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("error", sa.Text(), nullable=False, server_default=""),
            sa.Column("evidence_node_id", sa.String(length=64), nullable=True),
            sa.Column("last_polled_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        )
        inspector = sa.inspect(op.get_bind())
    existing = {item["name"] for item in inspector.get_indexes("defender_response_actions")}
    if "idx_defender_response_actions_tenant" not in existing:
        op.create_index("idx_defender_response_actions_tenant", "defender_response_actions", ["tenant_id", "connector_id", "state"])
    if "idx_defender_response_actions_machine" not in existing:
        op.create_index("idx_defender_response_actions_machine", "defender_response_actions", ["tenant_id", "machine_id"])
    if "uq_defender_response_open" not in existing:
        # One open request per connector, device and action (a partial unique index, on PostgreSQL and SQLite).
        open_states = sa.text(OPEN_STATES_SQL)
        op.create_index(
            "uq_defender_response_open",
            "defender_response_actions",
            ["connector_id", "machine_id", "action"],
            unique=True,
            postgresql_where=open_states,
            sqlite_where=open_states,
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table in ("defender_response_actions", "connector_push_items"):
        if inspector.has_table(table):
            op.drop_table(table)
