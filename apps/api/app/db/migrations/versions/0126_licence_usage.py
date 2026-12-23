"""Licensed users (app/services/licence_usage_service.py, https://docs.cyquake.com/t/licence).

- licence_users: each person seen using AI through Hawk AI (browser extension, desktop guard, gateway calls made for
  a person), once for the whole installation, with when they were first and last seen. A licensed user is one seen
  in the last 30 days.
- licence_usage_days: the licensed users counted each day (the 90-day trend).
- licence_usage_state: one row, the grace period when the licensed users go over the licence's number.

down_revision is 0125_protection_modes.
"""

from alembic import op
import sqlalchemy as sa


revision = "0126_licence_usage"
down_revision = "0125_protection_modes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "licence_users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("person_key", sa.String(length=320), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("tenant_id", sa.String(length=36), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("active_since", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_source", sa.String(length=32), nullable=False, server_default=""),
        sa.UniqueConstraint("person_key", name="uq_licence_users_person_key"),
    )
    op.create_index("idx_licence_users_last_seen", "licence_users", ["last_seen"])
    op.create_index("idx_licence_users_active_since", "licence_users", ["active_since"])
    op.create_table(
        "licence_usage_days",
        sa.Column("day", sa.String(length=10), primary_key=True),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cap", sa.Integer(), nullable=True),
        sa.Column("in_grace", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "licence_usage_state",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("grace_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("warned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_noted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("refused", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_refused_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("licence_usage_state")
    op.drop_table("licence_usage_days")
    op.drop_index("idx_licence_users_active_since", table_name="licence_users")
    op.drop_index("idx_licence_users_last_seen", table_name="licence_users")
    op.drop_table("licence_users")
