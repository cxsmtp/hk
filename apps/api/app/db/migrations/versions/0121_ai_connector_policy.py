"""The tenant's AI connector policy (app/db/models/ai_connector_policy.py; app/services/ai_connector_policy_service.py).

- tenant_ai_connector_policies: per tenant, whether the browser extension acts on an employee connecting a company
  data source (Google Drive, Gmail, OneDrive / SharePoint, ...) to an AI assistant, the default action (warn) and the
  per data source and per AI app actions. A tenant without a row has the defaults.

down_revision is 0120_topic_policies.
"""

from alembic import op
import sqlalchemy as sa


revision = "0121_ai_connector_policy"
down_revision = "0120_topic_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_ai_connector_policies",
        sa.Column("tenant_id", sa.String(length=36), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("default_action", sa.String(length=16), nullable=False, server_default="warn"),
        sa.Column("source_actions", sa.JSON(), nullable=False),
        sa.Column("app_actions", sa.JSON(), nullable=False),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("tenant_ai_connector_policies")
