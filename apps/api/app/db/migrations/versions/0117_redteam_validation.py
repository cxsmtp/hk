"""Red team and continuous control validation (app/db/models/redteam_validation.py; app/services/redteam_validation/).

- redteam_targets: how an AI system is tested as it is used (hawk_gateway, http_app, mcp_server); secret headers in
  encrypted_secrets (the connector-secret key), never in config.
- redteam_schedules: daily / weekly / on-change re-runs of a pack against a target, with the change trigger's debounce
  state.
- redteam_expectation_matrices: versioned agreed outcomes (allow / flag / block) per control and scenario.
- redteam_runs: each run's versions tested, matrix version, per-test results, summary, comparison and evidence.
- simulation_runs.version_fingerprint / validation_run_id: the versions every simulation run of a validation run
  tested, and the run it belongs to.

down_revision is 0114_ai_use_notice (re-chained at merge).
"""

from alembic import op
import sqlalchemy as sa


revision = "0117_redteam_validation"
down_revision = "0114_ai_use_notice"
branch_labels = None
depends_on = None


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    ]


def upgrade() -> None:
    op.create_table(
        "redteam_targets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("encrypted_secrets", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_result", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        *_timestamps(),
    )
    op.create_index("idx_redteam_target_tenant", "redteam_targets", ["tenant_id"])
    op.create_index("idx_redteam_target_tenant_ai_system", "redteam_targets", ["tenant_id", "ai_system_id"])

    op.create_table(
        "redteam_schedules",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.String(length=36), sa.ForeignKey("redteam_targets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("cadence", sa.String(length=16), nullable=False, server_default="daily"),
        sa.Column("hour_utc", sa.Integer(), nullable=False, server_default="2"),
        sa.Column("minute_utc", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("weekday", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("pack", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("run_on_change", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_id", sa.String(length=36), nullable=True),
        sa.Column("last_fingerprint_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("pending_change_first_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pending_change_last_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pending_change_reasons", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        *_timestamps(),
    )
    op.create_index("idx_redteam_schedule_tenant", "redteam_schedules", ["tenant_id"])
    op.create_index("idx_redteam_schedule_tenant_ai_system", "redteam_schedules", ["tenant_id", "ai_system_id"])
    op.create_index("idx_redteam_schedule_next_run", "redteam_schedules", ["enabled", "next_run_at"])

    op.create_table(
        "redteam_expectation_matrices",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="draft"),
        sa.Column("entries", sa.JSON(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("approved_by", sa.String(length=36), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_index("idx_redteam_matrix_tenant_ai_system", "redteam_expectation_matrices", ["tenant_id", "ai_system_id", "status"])
    op.create_index("idx_redteam_matrix_tenant_version", "redteam_expectation_matrices", ["tenant_id", "ai_system_id", "version"])

    op.create_table(
        "redteam_runs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), sa.ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=True),
        sa.Column("target_kind", sa.String(length=32), nullable=False, server_default="replay"),
        sa.Column("schedule_id", sa.String(length=36), nullable=True),
        sa.Column("pack_key", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("pack", sa.JSON(), nullable=False),
        sa.Column("trigger", sa.String(length=16), nullable=False, server_default="manual"),
        sa.Column("trigger_reasons", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="running"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version_fingerprint", sa.JSON(), nullable=False),
        sa.Column("fingerprint_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("matrix_ref", sa.JSON(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("results", sa.JSON(), nullable=False),
        sa.Column("comparison", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        *_timestamps(),
    )
    op.create_index("idx_redteam_run_tenant", "redteam_runs", ["tenant_id", "started_at"])
    op.create_index("idx_redteam_run_tenant_ai_system_pack", "redteam_runs", ["tenant_id", "ai_system_id", "pack_key", "started_at"])

    with op.batch_alter_table("simulation_runs") as batch:
        batch.add_column(sa.Column("version_fingerprint", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("validation_run_id", sa.String(length=36), nullable=True))
    op.create_index("ix_simulation_runs_validation_run_id", "simulation_runs", ["validation_run_id"])


def downgrade() -> None:
    op.drop_index("ix_simulation_runs_validation_run_id", table_name="simulation_runs")
    with op.batch_alter_table("simulation_runs") as batch:
        batch.drop_column("validation_run_id")
        batch.drop_column("version_fingerprint")
    op.drop_index("idx_redteam_run_tenant_ai_system_pack", table_name="redteam_runs")
    op.drop_index("idx_redteam_run_tenant", table_name="redteam_runs")
    op.drop_table("redteam_runs")
    op.drop_index("idx_redteam_matrix_tenant_version", table_name="redteam_expectation_matrices")
    op.drop_index("idx_redteam_matrix_tenant_ai_system", table_name="redteam_expectation_matrices")
    op.drop_table("redteam_expectation_matrices")
    op.drop_index("idx_redteam_schedule_next_run", table_name="redteam_schedules")
    op.drop_index("idx_redteam_schedule_tenant_ai_system", table_name="redteam_schedules")
    op.drop_index("idx_redteam_schedule_tenant", table_name="redteam_schedules")
    op.drop_table("redteam_schedules")
    op.drop_index("idx_redteam_target_tenant_ai_system", table_name="redteam_targets")
    op.drop_index("idx_redteam_target_tenant", table_name="redteam_targets")
    op.drop_table("redteam_targets")
