"""The installation's region for Settings → Compliance (app/services/compliance_service.py, compliance_packs).

- compliance_policy.region: where the organisation mainly works (us, uae, india, international, eu, saudi,
  australia; empty when not chosen). The framework packs of that region are listed first. Kept once for the whole
  server, like the rest of compliance_policy; every change is in the audit log.

down_revision is 0121_ai_connector_policy.
"""

from alembic import op
import sqlalchemy as sa


revision = "0122_compliance_region"
down_revision = "0121_ai_connector_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("compliance_policy") as batch:
        batch.add_column(sa.Column("region", sa.String(length=16), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("compliance_policy") as batch:
        batch.drop_column("region")
