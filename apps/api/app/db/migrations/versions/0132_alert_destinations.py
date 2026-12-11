"""Alerts to Slack / Teams / webhooks, SIEM streaming and scheduled report emails (app/services/notifications):

- alert_destinations: where alerts go, which events and from what severity; the address and signing secret encrypted.
- alert_deliveries: one alert to one destination: the redacted alert, repeats grouped, attempts, next try, outcome.
- alert_cursors: how far through each audit chain alerts were looked for (sequence number).
- siem_streams: a tenant's audit log streamed to syslog over TLS, Splunk HEC or Microsoft Sentinel, from a cursor.
- report_schedules: an existing report emailed daily, weekly or monthly.

Idempotent: a table that is already there is left as it is. Follows 0131_edm_datasets.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0132_alert_destinations"
down_revision = "0131_edm_datasets"
branch_labels = None
depends_on = None


def _ts(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=True)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("alert_destinations"):
        op.create_table(
            "alert_destinations",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(length=16), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("encrypted_secrets", sa.Text(), nullable=True),
            sa.Column("event_types", sa.JSON(), nullable=False),
            sa.Column("min_severity", sa.String(length=16), nullable=False, server_default="high"),
            _ts("last_delivery_at"),
            sa.Column("last_status", sa.String(length=16), nullable=False, server_default=""),
            sa.Column("last_error", sa.String(length=300), nullable=False, server_default=""),
            _ts("created_at"),
            _ts("updated_at"),
            sa.Column("created_by", sa.String(length=320), nullable=False, server_default=""),
        )
        op.create_index("ix_alert_destinations_tenant_id", "alert_destinations", ["tenant_id"])
    if not inspector.has_table("alert_deliveries"):
        op.create_table(
            "alert_deliveries",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("destination_id", sa.String(length=36), sa.ForeignKey("alert_destinations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("event_type", sa.String(length=64), nullable=False),
            sa.Column("severity", sa.String(length=16), nullable=False),
            sa.Column("group_key", sa.String(length=64), nullable=False),
            sa.Column("title", sa.String(length=200), nullable=False),
            sa.Column("alert", sa.JSON(), nullable=False),
            sa.Column("occurrences", sa.Integer(), nullable=False, server_default=sa.text("1")),
            _ts("first_seen_at"),
            _ts("last_seen_at"),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
            _ts("next_attempt_at"),
            sa.Column("last_error", sa.String(length=300), nullable=False, server_default=""),
            sa.Column("last_http_status", sa.Integer(), nullable=True),
            _ts("delivered_at"),
            _ts("created_at"),
            sa.Column("source_ref", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("is_test", sa.Boolean(), nullable=False, server_default=sa.false()),
        )
        op.create_index("ix_alert_deliveries_tenant_id", "alert_deliveries", ["tenant_id"])
        op.create_index("ix_alert_deliveries_due", "alert_deliveries", ["status", "next_attempt_at"])
        op.create_index("ix_alert_deliveries_group", "alert_deliveries", ["destination_id", "group_key", "created_at"])
    if not inspector.has_table("alert_cursors"):
        op.create_table(
            "alert_cursors",
            sa.Column("chain", sa.String(length=64), primary_key=True),
            sa.Column("seq", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
            _ts("updated_at"),
        )
    if not inspector.has_table("siem_streams"):
        op.create_table(
            "siem_streams",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("kind", sa.String(length=16), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("config", sa.JSON(), nullable=False),
            sa.Column("encrypted_secrets", sa.Text(), nullable=True),
            sa.Column("cursor_seq", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
            sa.Column("last_event_id", sa.String(length=36), nullable=False, server_default=""),
            sa.Column("sent_count", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
            sa.Column("status", sa.String(length=16), nullable=False, server_default="new"),
            sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
            _ts("last_sent_at"),
            _ts("last_attempt_at"),
            _ts("next_attempt_at"),
            sa.Column("last_error", sa.String(length=300), nullable=False, server_default=""),
            _ts("created_at"),
            _ts("updated_at"),
            sa.Column("created_by", sa.String(length=320), nullable=False, server_default=""),
        )
        op.create_index("ix_siem_streams_tenant_id", "siem_streams", ["tenant_id"])
    if not inspector.has_table("report_schedules"):
        op.create_table(
            "report_schedules",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.String(length=36), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("report", sa.String(length=32), nullable=False),
            sa.Column("format", sa.String(length=8), nullable=False, server_default="pdf"),
            sa.Column("frequency", sa.String(length=16), nullable=False, server_default="weekly"),
            sa.Column("weekday", sa.Integer(), nullable=False, server_default=sa.text("0")),
            sa.Column("day_of_month", sa.Integer(), nullable=False, server_default=sa.text("1")),
            sa.Column("hour_utc", sa.Integer(), nullable=False, server_default=sa.text("6")),
            sa.Column("recipients", sa.JSON(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            _ts("next_run_at"),
            _ts("last_run_at"),
            sa.Column("last_status", sa.String(length=16), nullable=False, server_default=""),
            sa.Column("last_error", sa.String(length=300), nullable=False, server_default=""),
            _ts("created_at"),
            _ts("updated_at"),
            sa.Column("created_by", sa.String(length=320), nullable=False, server_default=""),
        )
        op.create_index("ix_report_schedules_tenant_id", "report_schedules", ["tenant_id"])


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table in ("report_schedules", "siem_streams", "alert_cursors", "alert_deliveries", "alert_destinations"):
        if inspector.has_table(table):
            op.drop_table(table)
