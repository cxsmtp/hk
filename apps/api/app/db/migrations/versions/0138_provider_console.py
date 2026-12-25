"""The provider console (HK-00.03.78): provider operators and delegated sessions in customer tenants.

- users.is_provider_operator: may open the provider console; granted only from the command line.
- tenants.provider_access: "always", "approval" (the default for tenants already here) or "never".
- tenants.created_by_provider: the tenant was made from the provider console.
- provider_delegations: each request for a delegated session (app/db/models/provider.py).

Idempotent: columns and the table are added only when missing.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0138_provider_console"
down_revision = "0137_endpoint_enrollment_ai_system"
branch_labels = None
depends_on = None


def _columns(inspector, table: str) -> set[str]:
    return {column["name"] for column in inspector.get_columns(table)} if inspector.has_table(table) else set()


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("users") and "is_provider_operator" not in _columns(inspector, "users"):
        with op.batch_alter_table("users") as batch:
            batch.add_column(sa.Column("is_provider_operator", sa.Boolean(), nullable=False, server_default=sa.false()))
    tenant_columns = _columns(inspector, "tenants")
    if inspector.has_table("tenants"):
        with op.batch_alter_table("tenants") as batch:
            if "provider_access" not in tenant_columns:
                batch.add_column(sa.Column("provider_access", sa.String(length=16), nullable=False, server_default="approval"))
            if "created_by_provider" not in tenant_columns:
                batch.add_column(sa.Column("created_by_provider", sa.Boolean(), nullable=False, server_default=sa.false()))
    if not inspector.has_table("provider_delegations"):
        op.create_table(
            "provider_delegations",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("operator_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False, server_default=""),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
            sa.Column("minutes", sa.Integer(), nullable=False, server_default="60"),
            sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("decided_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("ended_reason", sa.String(length=24), nullable=False, server_default=""),
            sa.Column("ended_by_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
        op.create_index("idx_provider_delegations_operator_status", "provider_delegations", ["operator_user_id", "status"])
        op.create_index("idx_provider_delegations_tenant_status", "provider_delegations", ["tenant_id", "status"])
        # One tenant at a time, even when two requests race: at most one pending or active row per operator.
        op.create_index(
            "uq_provider_delegations_operator_open",
            "provider_delegations",
            ["operator_user_id"],
            unique=True,
            postgresql_where=sa.text("status IN ('pending', 'active')"),
            sqlite_where=sa.text("status IN ('pending', 'active')"),
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table("provider_delegations"):
        op.drop_index("uq_provider_delegations_operator_open", table_name="provider_delegations")
        op.drop_index("idx_provider_delegations_tenant_status", table_name="provider_delegations")
        op.drop_index("idx_provider_delegations_operator_status", table_name="provider_delegations")
        op.drop_table("provider_delegations")
    tenant_columns = _columns(inspector, "tenants")
    with op.batch_alter_table("tenants") as batch:
        if "created_by_provider" in tenant_columns:
            batch.drop_column("created_by_provider")
        if "provider_access" in tenant_columns:
            batch.drop_column("provider_access")
    if "is_provider_operator" in _columns(inspector, "users"):
        with op.batch_alter_table("users") as batch:
            batch.drop_column("is_provider_operator")
