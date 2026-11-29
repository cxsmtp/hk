"""Agent access & permission controls for Google Drive and Zoho WorkDrive (Pillar 3).

- drive_agent_access_connections: the tenant's Google Workspace (Drive) and Zoho WorkDrive connections, credentials
  encrypted (app/db/models/drive_agent_access.py).

The grants and the previews/executions go in the shared agent_access_grants and agent_access_actions tables, created by
0109_m365_agent_access (provider google_workspace / zoho_workdrive); this migration adds no column to them.
"""

from alembic import op
import sqlalchemy as sa


revision = "0110_google_zoho_agent_access"
down_revision = "0109_m365_agent_access"
branch_labels = None
depends_on = None

CONNECTIONS = "drive_agent_access_connections"
PROVIDERS = "('google_workspace', 'zoho_workdrive')"


def upgrade() -> None:
    op.create_table(
        CONNECTIONS,
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("encrypted_secrets", sa.Text(), nullable=True),
        sa.Column("sync_interval_minutes", sa.Integer(), nullable=False, server_default=sa.text("360")),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_status", sa.String(length=16), nullable=False, server_default="never"),
        sa.Column("last_test_detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sync_status", sa.String(length=16), nullable=False, server_default="never"),
        sa.Column("last_sync_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("inventory", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "provider", name="uq_drive_agent_access_connection"),
    )


def downgrade() -> None:
    op.execute(sa.text(f"DELETE FROM agent_access_actions WHERE provider IN {PROVIDERS}"))
    op.execute(sa.text(f"DELETE FROM agent_access_grants WHERE provider IN {PROVIDERS}"))
    op.drop_table(CONNECTIONS)
