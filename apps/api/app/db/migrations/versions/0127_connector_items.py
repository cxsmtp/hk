"""What each connector fetched (app/db/models/monitoring.py ConnectorItem; app/services/connector_item_service.py).

- connector_items: one row per record a connector's pull returned (a Checkmarx One finding, project or scan; a
  Microsoft Defender alert or incident; …), updated in place by each pull (first and last seen), listed under the
  connector on Integrations. Removed with its connector.

down_revision is 0126_licence_usage.
"""

from alembic import op
import sqlalchemy as sa


revision = "0127_connector_items"
down_revision = "0126_licence_usage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "connector_items",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("connector_id", sa.String(length=36), sa.ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider_key", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("item_type", sa.String(length=64), nullable=False),
        sa.Column("external_id", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("category", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("url", sa.String(length=1024), nullable=False, server_default=""),
        sa.Column("observed_at", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("uq_connector_item", "connector_items", ["connector_id", "item_type", "external_id"], unique=True)
    op.create_index("idx_connector_item_tenant_seen", "connector_items", ["tenant_id", "connector_id", "last_seen_at"])


def downgrade() -> None:
    op.drop_index("idx_connector_item_tenant_seen", table_name="connector_items")
    op.drop_index("uq_connector_item", table_name="connector_items")
    op.drop_table("connector_items")
