"""The drive connections Hawk AI reads agent access through (Google Drive via Google Workspace domain-wide
delegation, Zoho WorkDrive via Zoho OAuth): one per tenant and provider.

Credentials are Fernet-encrypted exactly like a monitoring connector's (app/services/connector_secret_service.py) and
are never returned by the API or written to the log.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class DriveAgentAccessConnection(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "drive_agent_access_connections"
    __table_args__ = (UniqueConstraint("tenant_id", "provider", name="uq_drive_agent_access_connection"),)

    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    # google_drive | zoho_workdrive
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Non-secret settings: admin email, customer id, Zoho data centre, team id...
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    encrypted_secrets: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=360)
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # never | ok | failed
    last_test_status: Mapped[str] = mapped_column(String(16), nullable=False, default="never")
    last_test_detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # never | ok | partial | failed
    last_sync_status: Mapped[str] = mapped_column(String(16), nullable=False, default="never")
    last_sync_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # What the last sync saw that is not a grant: counts; for Zoho the team members / team folders summary.
    inventory: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
