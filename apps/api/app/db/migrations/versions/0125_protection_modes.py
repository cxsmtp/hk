"""Protection modes: Monitor / Mask / Block, company-wide and per AI app (app/services/platform_mode_service.py).

- tenants.platform_mode now holds monitor / mask / block. Existing tenants are mapped: discovery -> monitor,
  enforce -> block (redact rules keep masking in Block, as they did in enforce).
- tenant_app_protection_policies: per tenant and AI app, the app's own mode ("" follows the company-wide one) and
  who may use it (any account, company accounts only, blocked entirely).

down_revision is 0122_compliance_region.
"""

from alembic import op
import sqlalchemy as sa


revision = "0125_protection_modes"
down_revision = "0122_compliance_region"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE tenants SET platform_mode = 'monitor' WHERE platform_mode = 'discovery'")
    op.execute("UPDATE tenants SET platform_mode = 'block' WHERE platform_mode NOT IN ('monitor', 'mask', 'block') OR platform_mode IS NULL")
    op.create_table(
        "tenant_app_protection_policies",
        sa.Column("tenant_id", sa.String(length=36), primary_key=True),
        sa.Column("app_key", sa.String(length=255), primary_key=True),
        sa.Column("protection_mode", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("access", sa.String(length=16), nullable=False, server_default="any"),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="manual"),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("tenant_app_protection_policies")
    op.execute("UPDATE tenants SET platform_mode = 'discovery' WHERE platform_mode IN ('monitor', 'mask')")
    op.execute("UPDATE tenants SET platform_mode = 'enforce' WHERE platform_mode = 'block'")
