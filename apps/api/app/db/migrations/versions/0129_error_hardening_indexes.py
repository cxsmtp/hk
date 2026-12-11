"""Indexes for tenant-scoped reads, and one row where there must be one.

- tenant_id indexes on eight tables that had none starting with it: action_plans_v2, action_plan_steps_v2,
  execution_receipt_v2_extensions, expected_outcomes_v2, outcome_verifications_v2, licence_users,
  data_subject_request_events, terms_acceptances.
- approval_requests (status, created_at): the approval timeout job reads every tenant's pending requests.
- tenant_sector_profiles: one business-purpose profile per tenant (two first reads at once used to seed two).
- user_business_function_mappings: one imported (CSV) mapping per tenant and email (a CSV that repeated an email, or
  two imports at once, made two). Mappings made by hand are not limited.

Existing duplicates are removed first, keeping the most recently updated row of each group. Every step checks what is
already there, so the migration can run again after an interruption.

Follows 0128_value_reports.
"""

from alembic import op
import sqlalchemy as sa


revision = "0129_error_hardening_indexes"
down_revision = "0128_value_reports"
branch_labels = None
depends_on = None


TENANT_INDEXES = (
    ("idx_action_plans_v2_tenant", "action_plans_v2"),
    ("idx_action_plan_steps_v2_tenant", "action_plan_steps_v2"),
    ("idx_execution_receipt_v2_ext_tenant", "execution_receipt_v2_extensions"),
    ("idx_expected_outcomes_v2_tenant", "expected_outcomes_v2"),
    ("idx_outcome_verifications_v2_tenant", "outcome_verifications_v2"),
    ("idx_licence_users_tenant", "licence_users"),
    ("idx_dsr_events_tenant", "data_subject_request_events"),
    ("idx_terms_acceptances_tenant", "terms_acceptances"),
)


def _indexes(table: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(table):
        return set()
    return {index["name"] for index in inspector.get_indexes(table)}


def _has_table(table: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table)


def _dedupe(table: str, partition: str, where: str = "") -> None:
    """Delete all but the most recently updated row of each group (portable: ROW_NUMBER in PostgreSQL and SQLite)."""

    condition = f"WHERE {where}" if where else ""
    op.execute(
        sa.text(
            f"""
            DELETE FROM {table} WHERE id IN (
                SELECT id FROM (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY {partition} ORDER BY updated_at DESC, created_at DESC, id DESC
                    ) AS position
                    FROM {table} {condition}
                ) ranked WHERE position > 1
            )
            """
        )
    )


def upgrade() -> None:
    for name, table in TENANT_INDEXES:
        if _has_table(table) and name not in _indexes(table):
            op.create_index(name, table, ["tenant_id"])

    if "idx_approval_status_created" not in _indexes("approval_requests") and _has_table("approval_requests"):
        op.create_index("idx_approval_status_created", "approval_requests", ["status", "created_at"])

    if _has_table("tenant_sector_profiles") and "uq_tenant_sector_profiles_tenant" not in _indexes("tenant_sector_profiles"):
        _dedupe("tenant_sector_profiles", "tenant_id")
        op.create_index("uq_tenant_sector_profiles_tenant", "tenant_sector_profiles", ["tenant_id"], unique=True)

    mappings = "user_business_function_mappings"
    if _has_table(mappings) and "uq_user_business_function_mappings_csv_email" not in _indexes(mappings):
        _dedupe(mappings, "tenant_id, email", where="source = 'csv' AND email IS NOT NULL")
        op.create_index(
            "uq_user_business_function_mappings_csv_email",
            mappings,
            ["tenant_id", "email"],
            unique=True,
            postgresql_where=sa.text("source = 'csv' AND email IS NOT NULL"),
            sqlite_where=sa.text("source = 'csv' AND email IS NOT NULL"),
        )


def downgrade() -> None:
    mappings = "user_business_function_mappings"
    if "uq_user_business_function_mappings_csv_email" in _indexes(mappings):
        op.drop_index("uq_user_business_function_mappings_csv_email", table_name=mappings)
    if "uq_tenant_sector_profiles_tenant" in _indexes("tenant_sector_profiles"):
        op.drop_index("uq_tenant_sector_profiles_tenant", table_name="tenant_sector_profiles")
    if "idx_approval_status_created" in _indexes("approval_requests"):
        op.drop_index("idx_approval_status_created", table_name="approval_requests")
    for name, table in reversed(TENANT_INDEXES):
        if name in _indexes(table):
            op.drop_index(name, table_name=table)
