"""What Hawk AI sent to Microsoft Defender for Endpoint as custom indicators (app/services/defender_indicator_service.py;
migration 0134_defender_indicators).

One row per connector, indicator type and value: the action Hawk AI asked for (Block, Warn or Audit), why (the app
and the decision behind it), the indicator's id in Defender and when it expires. Hawk AI only ever changes or removes
the indicators it has a row for, never one an administrator made in the Defender portal.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class DefenderIndicator(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "defender_indicators"
    __table_args__ = (
        Index("uq_defender_indicator", "connector_id", "indicator_type", "indicator_value", unique=True),
        Index("idx_defender_indicators_tenant", "tenant_id", "connector_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    connector_id: Mapped[str] = mapped_column(ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False)
    #: DomainName or Url (Defender's indicatorType).
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False)
    #: Block, Warn or Audit.
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    app_key: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    app_label: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    #: blocked_app | unapproved_ai | company_only
    reason: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    #: The indicator's id in Defender for Endpoint (empty until Defender accepted it).
    defender_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    #: active (in Defender) | failed (Defender refused it; failure_reason says why)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    failure_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
