"""Agent access & permission controls for Google Drive and Zoho WorkDrive (Pillar 3).

- agent_access_grants: provider-neutral grants (OAuth apps / AI agents / external share links) with access to a
  tenant's drives (app/db/models/agent_access.py). The Microsoft OneDrive/SharePoint lane creates the same table;
  creation here is skipped when the table already exists so either migration can run first.
- drive_agent_access_connections: the Google Drive / Zoho WorkDrive connections, credentials encrypted
  (app/db/models/drive_agent_access.py).

down_revision is 0107_data_subject_requests (re-chained at integration).
"""

from alembic import op
import sqlalchemy as sa


revision = "0110_google_zoho_agent_access"
down_revision = "0107_data_subject_requests"
branch_labels = None
depends_on = None

GRANTS = "agent_access_grants"
CONNECTIONS = "drive_agent_access_connections"


def _has_table(name: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(name)


def upgrade() -> None:
    if not _has_table(GRANTS):
        op.create_table(
            GRANTS,
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), nullable=False),
            sa.Column("provider", sa.String(length=32), nullable=False),
            sa.Column("principal_id", sa.String(length=255), nullable=False),
            sa.Column("principal_name", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("principal_type", sa.String(length=32), nullable=False, server_default="oauth_app"),
            sa.Column("is_ai", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("ai_app_id", sa.String(length=128), nullable=True),
            sa.Column("scopes", sa.JSON(), nullable=False),
            sa.Column("consent_type", sa.String(length=32), nullable=False, server_default="user"),
            sa.Column("consented_by", sa.JSON(), nullable=False),
            sa.Column("risk_score", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("risk_reasons", sa.JSON(), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("raw", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.UniqueConstraint("tenant_id", "provider", "principal_id", name="uq_agent_access_grant_principal"),
        )
        op.create_index("idx_agent_access_grant_tenant_provider", GRANTS, ["tenant_id", "provider"])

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
    op.drop_table(CONNECTIONS)
    # agent_access_grants is shared with the Microsoft lane: dropped only with no Microsoft rows left in it.
    if _has_table(GRANTS):
        remaining = op.get_bind().execute(
            sa.text(f"SELECT COUNT(*) FROM {GRANTS} WHERE provider NOT IN ('google_drive', 'zoho_workdrive')")
        ).scalar()
        if not remaining:
            op.drop_index("idx_agent_access_grant_tenant_provider", table_name=GRANTS)
            op.drop_table(GRANTS)
        else:
            op.execute(sa.text(f"DELETE FROM {GRANTS} WHERE provider IN ('google_drive', 'zoho_workdrive')"))
