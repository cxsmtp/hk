"""The POV / value report (app/services/pov_report_service.py, https://docs.cyquake.com/t/licence#pov-report).

- value_report_snapshots: reports frozen as they were generated (tenant, licence, period, when, by whom, the generator
  version and the whole report as JSON): the final one at a POV licence's end, daily interim ones during a POV, and
  those an administrator makes. Never removed by the data-retention jobs.
- value_report_settings: each tenant's value-model assumptions and the success criteria its administrators added.

Follows 0127_connector_items.
"""

from alembic import op
import sqlalchemy as sa


revision = "0128_value_reports"
down_revision = "0127_connector_items"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "value_report_snapshots",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("licence_id", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("licence_type", sa.String(length=16), nullable=False, server_default="production"),
        sa.Column("kind", sa.String(length=16), nullable=False, server_default="manual"),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("generated_by", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("generator_version", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("report", sa.JSON(), nullable=False),
    )
    op.create_index("idx_value_report_snapshots_tenant_time", "value_report_snapshots", ["tenant_id", "generated_at"])
    op.create_index("idx_value_report_snapshots_tenant_licence_kind", "value_report_snapshots", ["tenant_id", "licence_id", "kind"])
    op.create_table(
        "value_report_settings",
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("assumptions", sa.JSON(), nullable=False),
        sa.Column("criteria", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_by", sa.String(length=320), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("value_report_settings")
    op.drop_index("idx_value_report_snapshots_tenant_licence_kind", table_name="value_report_snapshots")
    op.drop_index("idx_value_report_snapshots_tenant_time", table_name="value_report_snapshots")
    op.drop_table("value_report_snapshots")
