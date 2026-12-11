"""AI sites for the browser extension's site catalogue (app/services/extension_ai_sites_service.py,
Deployments → AI sites): the custom AI sites administrators add, and the built-in sites they turn off, per workspace or
server-wide (tenant_id NULL). Layered over the signed built-in catalogue (app/services/extension_catalogue.py).

Follows 0129_error_hardening_indexes.
"""

from alembic import op
import sqlalchemy as sa


revision = "0130_extension_ai_sites"
down_revision = "0129_error_hardening_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "extension_ai_sites",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True),
        sa.Column("app_id", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=60), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False, server_default="custom"),
        sa.Column("profile", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_by", sa.String(length=320), nullable=False, server_default=""),
    )
    op.create_index("idx_extension_ai_sites_tenant_app", "extension_ai_sites", ["tenant_id", "app_id"])


def downgrade() -> None:
    op.drop_index("idx_extension_ai_sites_tenant_app", table_name="extension_ai_sites")
    op.drop_table("extension_ai_sites")
