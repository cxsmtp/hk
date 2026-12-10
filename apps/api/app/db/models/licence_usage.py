from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Index, Integer, String, false, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class LicenceUser(Base, UUIDPrimaryKeyMixin):
    """A person seen using AI through Hawk AI (app/services/licence_usage_service.py): one row per person for the whole
    installation, keyed by their email (or their Hawk user id when no email is known). A licensed user is a row whose
    ``last_seen`` is within the last 30 days. ``active_since`` is when their current stretch of use began (first come,
    first served when the licence is full); it starts again when they come back after 30 days away."""

    __tablename__ = "licence_users"
    __table_args__ = (
        Index("idx_licence_users_last_seen", "last_seen"),
        Index("idx_licence_users_active_since", "active_since"),
    )

    person_key: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    tenant_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    active_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    #: Where they were last seen: browser, desktop or gateway.
    last_source: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")


class LicenceUsageDay(Base):
    """The licensed users counted each day (the 90-day trend on Settings → Licence)."""

    __tablename__ = "licence_usage_days"

    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    used: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    cap: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    in_grace: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class LicenceUsageState(Base):
    """The over-the-cap grace period: one row, id 1. ``grace_since`` is when the licensed users first went over the
    licence's number (cleared once they are back within it); ``warned_at`` / ``ended_noted_at`` when admins were told
    it began / ended; ``refused`` counts the people turned away since the grace period ended."""

    __tablename__ = "licence_usage_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    grace_since: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    warned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_noted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    refused: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_refused_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# Tenant-scoped reads of these tables filter on tenant_id first (migration 0129_error_hardening_indexes).
Index("idx_licence_users_tenant", LicenceUser.tenant_id)
