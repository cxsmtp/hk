"""Topic policies (app/db/models/topic_policy.py; app/services/topic_policies/service.py).

- tenant_topic_policies: per tenant, the action (off, warn, block) and optional message per harmful-topic catalogue
  category, whether answers are checked too, and per-AI-system overrides. No row means the catalogue defaults.

down_revision is 0119_app_key_service_principals.
"""

from alembic import op
import sqlalchemy as sa


revision = "0120_topic_policies"
down_revision = "0119_app_key_service_principals"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_topic_policies",
        sa.Column("tenant_id", sa.String(length=36), primary_key=True),
        sa.Column("settings", sa.JSON(), nullable=False),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("tenant_topic_policies")
