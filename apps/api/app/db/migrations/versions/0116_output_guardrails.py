"""Answer checking (app/db/models/output_guardrails.py; app/services/output_guardrails/).

- output_guardrail_profiles: one application profile per AI system (purpose, topics, approved sources, messages,
  per-check actions, groundedness threshold, optional judge model).
- output_check_results: one row per answer check, without text, for rates over time and across model / prompt /
  policy versions.

down_revision is 0114_ai_use_notice (re-chained at merge).
"""

from alembic import op
import sqlalchemy as sa


revision = "0116_output_guardrails"
down_revision = "0114_ai_use_notice"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "output_guardrail_profiles",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("intended_purpose", sa.Text(), nullable=False, server_default=""),
        sa.Column("allowed_topics", sa.JSON(), nullable=False),
        sa.Column("excluded_topics", sa.JSON(), nullable=False),
        sa.Column("approved_sources", sa.JSON(), nullable=False),
        sa.Column("scope_message", sa.Text(), nullable=False, server_default=""),
        sa.Column("insufficient_information_message", sa.Text(), nullable=False, server_default=""),
        sa.Column("actions", sa.JSON(), nullable=False),
        sa.Column("groundedness_threshold", sa.Float(), nullable=False, server_default="0.6"),
        sa.Column("require_sources", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("sensitive_allowlist", sa.JSON(), nullable=False),
        sa.Column("judge", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_by_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "ai_system_id", name="uq_output_guardrail_profile_system"),
    )
    op.create_index("ix_output_guardrail_profiles_tenant_id", "output_guardrail_profiles", ["tenant_id"])

    op.create_table(
        "output_check_results",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("ai_system_id", sa.String(length=36), nullable=False),
        sa.Column("check_id", sa.String(length=64), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("model_version", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("prompt_version", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("policy_version", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("profile_revision", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("request_id", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("event_id", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("reason_codes", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "idx_output_check_results_series",
        "output_check_results",
        ["tenant_id", "ai_system_id", "check_id", "created_at"],
    )
    op.create_index("idx_output_check_results_tenant_time", "output_check_results", ["tenant_id", "created_at"])


def downgrade() -> None:
    op.drop_index("idx_output_check_results_tenant_time", table_name="output_check_results")
    op.drop_index("idx_output_check_results_series", table_name="output_check_results")
    op.drop_table("output_check_results")
    op.drop_index("ix_output_guardrail_profiles_tenant_id", table_name="output_guardrail_profiles")
    op.drop_table("output_guardrail_profiles")
