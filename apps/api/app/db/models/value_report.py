"""The POV / value report (app/services/pov_report_service.py, migration 0128_value_reports, /settings/guide/value-report).

- value_report_snapshots: a report frozen as it was generated (the whole report as JSON), for a tenant and a period:
  the final one made when a POV licence reaches its end, the daily interim ones during a POV, and those an
  administrator makes. Never changed once written, never removed by the data-retention jobs, and readable after the
  licence has ended (app/core/licence_gate.py).
- value_report_settings: a tenant's value-model assumptions (per-record breach cost, hourly rates, minutes per item…)
  and the success criteria an administrator added, one row per tenant.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, ForeignKey, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class ValueReportSnapshot(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "value_report_snapshots"
    __table_args__ = (
        Index("idx_value_report_snapshots_tenant_time", "tenant_id", "generated_at"),
        Index("idx_value_report_snapshots_tenant_licence_kind", "tenant_id", "licence_id", "kind"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    #: The licence the report was made under ("" when there was none, e.g. during the trial).
    licence_id: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    #: "pov" or "production" (the licence's kind when it was made).
    licence_type: Mapped[str] = mapped_column(String(16), nullable=False, default="production", server_default="production")
    #: final (the POV's end), interim (daily during a POV) or manual (an administrator).
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="manual", server_default="manual")
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    #: Who made it: an administrator's email, or "Hawk AI (scheduled)".
    generated_by: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    #: The version of the report's generator (pov_report_service.GENERATOR_VERSION) that made it.
    generator_version: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    #: The whole report, as it was generated.
    report: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class ValueReportSettings(Base):
    __tablename__ = "value_report_settings"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    #: {key: number} overriding the default assumptions (pov_report_service.DEFAULT_ASSUMPTIONS).
    assumptions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    #: [{id, title, metric?, target?, status?, evidence?}] added by an administrator.
    criteria: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_by: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
