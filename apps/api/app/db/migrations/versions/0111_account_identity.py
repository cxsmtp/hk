"""Personal vs corporate AI accounts (app/db/models/account_identity.py; app/services/account_identity_service.py).

- tenant_account_policies: per tenant, the corporate email domains, allowed workspace / organization ids per app, the
  action for a personal account per app, where the corporate account is, and the values for the tenant-restriction
  headers Hawk generates for the customer's gateway.
- ai_account_observations: what the browser extension saw per person, app and account: email domain, a salted hash of
  the local part (never the address), plan / workspace type, detection method and classification.

down_revision is 0110_google_zoho_agent_access.
"""

from alembic import op
import sqlalchemy as sa


revision = "0111_account_identity"
down_revision = "0110_google_zoho_agent_access"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_account_policies",
        sa.Column("tenant_id", sa.String(length=36), primary_key=True),
        sa.Column("detection_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("corporate_domains", sa.JSON(), nullable=False),
        sa.Column("allowed_workspace_ids", sa.JSON(), nullable=False),
        sa.Column("personal_account_actions", sa.JSON(), nullable=False),
        sa.Column("corporate_account_hints", sa.JSON(), nullable=False),
        sa.Column("unknown_account_action", sa.String(length=16), nullable=False, server_default="allow"),
        sa.Column("network_enforcement", sa.JSON(), nullable=False),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "ai_account_observations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("subject_key", sa.String(length=320), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("user_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("app", sa.String(length=32), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("email_domain", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("email_local_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("workspace_type", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("workspace_match", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("detection_method", sa.String(length=32), nullable=False, server_default="none"),
        sa.Column("classification", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("classification_reason", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("policy_action", sa.String(length=16), nullable=False, server_default="allow"),
        sa.Column("seen_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint(
            "tenant_id", "subject_key", "app", "email_domain", "email_local_hash", "workspace_type",
            name="uq_ai_account_observation_subject",
        ),
    )
    op.create_index("idx_ai_account_obs_tenant_class", "ai_account_observations", ["tenant_id", "classification"])
    op.create_index("idx_ai_account_obs_tenant_last_seen", "ai_account_observations", ["tenant_id", "last_seen"])


def downgrade() -> None:
    op.drop_index("idx_ai_account_obs_tenant_last_seen", table_name="ai_account_observations")
    op.drop_index("idx_ai_account_obs_tenant_class", table_name="ai_account_observations")
    op.drop_table("ai_account_observations")
    op.drop_table("tenant_account_policies")
