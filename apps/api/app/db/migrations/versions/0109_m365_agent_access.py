"""Agent access & permission controls for Microsoft 365 (OneDrive / SharePoint): app/services/m365_agent_access_service.py.

- m365_agent_access_connections: a connected Entra directory (app registration, encrypted credential, sync state).
- agent_access_grants: generic (provider column) inventory of apps / agents / service principals holding file access,
  with AI classification and risk score; reusable by the Google Workspace / Zoho WorkDrive lanes.
- agent_access_actions: every dry-run preview and executed change, with who, when, what and the provider's answer.

down_revision is 0107_data_subject_requests (lanes are re-chained at integration).
"""

from alembic import op
import sqlalchemy as sa


revision = "0109_m365_agent_access"
down_revision = "0107_data_subject_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "m365_agent_access_connections",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("directory_tenant_id", sa.String(length=128), nullable=False),
        sa.Column("client_id", sa.String(length=64), nullable=False),
        sa.Column("credential_type", sa.String(length=32), nullable=False, server_default="client_secret"),
        sa.Column("encrypted_secrets", sa.Text(), nullable=True),
        sa.Column("credential_hint", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("granted_permissions", sa.JSON(), nullable=False),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_result", sa.JSON(), nullable=False),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sync_status", sa.String(length=16), nullable=False, server_default="never"),
        sa.Column("last_sync_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("last_sync_summary", sa.JSON(), nullable=False),
        sa.Column("sync_interval_minutes", sa.Integer(), nullable=False, server_default=sa.text("360")),
        sa.Column("unused_days", sa.Integer(), nullable=False, server_default=sa.text("90")),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "directory_tenant_id", name="uq_m365_agent_access_directory"),
    )
    op.create_index("ix_m365_agent_access_connections_tenant_id", "m365_agent_access_connections", ["tenant_id"])

    op.create_table(
        "agent_access_grants",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("connection_id", sa.String(length=36), nullable=True),
        sa.Column("provider_tenant_id", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("external_id", sa.String(length=255), nullable=False),
        sa.Column("grant_type", sa.String(length=32), nullable=False),
        sa.Column("principal_id", sa.String(length=255), nullable=False),
        sa.Column("principal_app_id", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("principal_name", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("principal_type", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("resource_id", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("resource_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("publisher_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("publisher_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_ai", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ai_app_id", sa.String(length=128), nullable=True),
        sa.Column("ai_app_name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("is_copilot", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("consent_type", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("consented_by", sa.JSON(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("risk_reasons", sa.JSON(), nullable=False),
        sa.Column("account_enabled", sa.Boolean(), nullable=True),
        sa.Column("last_sign_in_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="active"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "provider", "connection_id", "external_id", name="uq_agent_access_grant_external"),
    )
    op.create_index("idx_agent_access_grant_tenant_provider", "agent_access_grants", ["tenant_id", "provider", "status"])
    op.create_index("idx_agent_access_grant_principal", "agent_access_grants", ["tenant_id", "provider", "principal_id"])

    op.create_table(
        "agent_access_actions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("connection_id", sa.String(length=36), nullable=True),
        sa.Column("grant_id", sa.String(length=36), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("preview_id", sa.String(length=36), nullable=True),
        sa.Column("target", sa.JSON(), nullable=False),
        sa.Column("response", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False, server_default=""),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("idx_agent_access_action_tenant_at", "agent_access_actions", ["tenant_id", "provider", "created_at"])


def downgrade() -> None:
    op.drop_index("idx_agent_access_action_tenant_at", table_name="agent_access_actions")
    op.drop_table("agent_access_actions")
    op.drop_index("idx_agent_access_grant_principal", table_name="agent_access_grants")
    op.drop_index("idx_agent_access_grant_tenant_provider", table_name="agent_access_grants")
    op.drop_table("agent_access_grants")
    op.drop_index("ix_m365_agent_access_connections_tenant_id", table_name="m365_agent_access_connections")
    op.drop_table("m365_agent_access_connections")
