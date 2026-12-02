"""The organisational AI use notice (app/db/models/ai_use_notice.py; app/services/ai_use_notice_service.py).

- tenant_ai_use_notices: per tenant, whether the notice is on (off by default, so existing policies are unchanged),
  the administrator's text (empty for the platform default) and whether the organisation's name is written into it.

down_revision is 0113_prompt_check_enrichment_indexes.
"""

from alembic import op
import sqlalchemy as sa


revision = "0114_ai_use_notice"
down_revision = "0113_prompt_check_enrichment_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_ai_use_notices",
        sa.Column("tenant_id", sa.String(length=36), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("text", sa.Text(), nullable=False, server_default=""),
        sa.Column("include_organisation_name", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("tenant_ai_use_notices")
