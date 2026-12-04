"""Answer-check drift (app/services/output_guardrails/drift.py).

- output_drift_settings: per AI system, the pinned drift baseline (a time window or one model / prompt / policy
  version; none = the days just before the current window), who pinned it and when, whether new drift asks for a
  red-team re-run, and the alert state that deduplicates drift alerts.

down_revision is 0117_redteam_validation.
"""

from alembic import op
import sqlalchemy as sa


revision = "0118_output_drift"
down_revision = "0117_redteam_validation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "output_drift_settings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), nullable=False),
        sa.Column("baseline_kind", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("baseline_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_field", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("baseline_value", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("baseline_note", sa.Text(), nullable=False, server_default=""),
        sa.Column("baseline_pinned_by", sa.String(length=36), nullable=True),
        sa.Column("baseline_pinned_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("baseline_pinned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rerun_redteam_on_drift", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("alert_state", sa.JSON(), nullable=False),
        sa.Column("last_summary", sa.JSON(), nullable=False),
        sa.Column("last_evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "ai_system_id", name="uq_output_drift_settings_system"),
    )
    op.create_index("ix_output_drift_settings_tenant_id", "output_drift_settings", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_output_drift_settings_tenant_id", table_name="output_drift_settings")
    op.drop_table("output_drift_settings")
