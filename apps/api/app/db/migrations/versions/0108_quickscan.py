"""The AI Exposure QuickScan (Console → QuickScan; app/services/quickscan_service.py).

- quickscan_runs: one scan of a tenant with its scores and each check's result (counts and names, never content).
- quickscan_fixes: each "Fix now" applied from a run's finding, with the run and check it came from.

down_revision is 0107_data_subject_requests.
"""

from alembic import op
import sqlalchemy as sa


revision = "0108_quickscan"
down_revision = "0107_data_subject_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "quickscan_runs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="queued"),
        sa.Column("dispatch", sa.String(length=16), nullable=False, server_default="worker"),
        sa.Column("requested_by", sa.String(length=36), nullable=True),
        sa.Column("requested_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("previous_run_id", sa.String(length=36), nullable=True),
        sa.Column("score", sa.Integer(), nullable=True),
        sa.Column("pillars", sa.JSON(), nullable=False),
        sa.Column("checks", sa.JSON(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("idx_quickscan_runs_tenant_created", "quickscan_runs", ["tenant_id", "created_at"])
    op.create_table(
        "quickscan_fixes",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("run_id", sa.String(length=36), sa.ForeignKey("quickscan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("check_id", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("outcome", sa.JSON(), nullable=False),
        sa.Column("applied_by", sa.String(length=36), nullable=True),
        sa.Column("applied_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("idx_quickscan_fixes_tenant_run", "quickscan_fixes", ["tenant_id", "run_id"])


def downgrade() -> None:
    op.drop_index("idx_quickscan_fixes_tenant_run", table_name="quickscan_fixes")
    op.drop_table("quickscan_fixes")
    op.drop_index("idx_quickscan_runs_tenant_created", table_name="quickscan_runs")
    op.drop_table("quickscan_runs")
