"""Bind a Windows MSI enrolment to the AI system the console chose (HK-00.03.77).

- endpoint_enrollment_authorizations.ai_system_id: set by POST /endpoint-agent/msi-enrollment-tokens; the AI system
  inside the token the device carries is only a hint, this column is what counts.
- endpoint_device_identities.ai_system_id: copied from the authorization on enrolment; decisions from that endpoint
  may then name no other AI system.

Both nullable (older enrolments and the hand-run flow carry none). Idempotent: columns are added only when missing.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0137_endpoint_enrollment_ai_system"
down_revision = "0136_connector_push_and_response"
branch_labels = None
depends_on = None

_TABLES = ("endpoint_enrollment_authorizations", "endpoint_device_identities")


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table in _TABLES:
        if not inspector.has_table(table):
            continue
        columns = {column["name"] for column in inspector.get_columns(table)}
        if "ai_system_id" not in columns:
            with op.batch_alter_table(table) as batch:
                batch.add_column(sa.Column("ai_system_id", sa.String(length=64), nullable=True))


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table in _TABLES:
        if not inspector.has_table(table):
            continue
        columns = {column["name"] for column in inspector.get_columns(table)}
        if "ai_system_id" in columns:
            with op.batch_alter_table(table) as batch:
                batch.drop_column("ai_system_id")
