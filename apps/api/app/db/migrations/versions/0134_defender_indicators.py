"""Custom indicators Hawk AI sends to Microsoft Defender for Endpoint (app/db/models/defender_indicator.py;
app/services/defender_indicator_service.py).

- defender_indicators: one row per connector, indicator type and value; Hawk AI only changes or removes its own.

Idempotent: the table and its indexes are made only when missing.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0134_defender_indicators"
down_revision = "0133_scim_saml"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("defender_indicators"):
        op.create_table(
            "defender_indicators",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("connector_id", sa.String(length=36), sa.ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False),
            sa.Column("indicator_type", sa.String(length=32), nullable=False),
            sa.Column("indicator_value", sa.String(length=512), nullable=False),
            sa.Column("action", sa.String(length=16), nullable=False),
            sa.Column("app_key", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("app_label", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("reason", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("defender_id", sa.String(length=64), nullable=True),
            sa.Column("state", sa.String(length=16), nullable=False, server_default="active"),
            sa.Column("failure_reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        inspector = sa.inspect(op.get_bind())
    existing = {item["name"] for item in inspector.get_indexes("defender_indicators")}
    if "uq_defender_indicator" not in existing:
        op.create_index("uq_defender_indicator", "defender_indicators", ["connector_id", "indicator_type", "indicator_value"], unique=True)
    if "idx_defender_indicators_tenant" not in existing:
        op.create_index("idx_defender_indicators_tenant", "defender_indicators", ["tenant_id", "connector_id"])


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("defender_indicators"):
        op.drop_table("defender_indicators")
