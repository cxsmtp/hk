"""The provider console (HK-00.03.78): a provider (Cyquake, an MSP, a bank group) runs one Hawk AI server for several
customer tenants and looks after them from one console.

A provider operator (``users.is_provider_operator``, granted only from the server's command line:
``python -m app.cli.provider_operator``) has no access to any customer tenant by that flag alone. To work in one, they
ask for a delegated session: one tenant, a reason, a time limit. Each request is a ``ProviderDelegation`` row. The
tenant's own setting (``tenants.provider_access``) decides what happens: ``always`` starts it at once, ``approval``
waits for an owner or admin of that tenant, ``never`` refuses. Every request made in it is checked against this row on
the server (app/core/tenant.py): the operator, the tenant, the status, the end. Nothing the browser sends chooses the
tenant or extends the time.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class ProviderDelegation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "provider_delegations"
    __table_args__ = (
        Index("idx_provider_delegations_operator_status", "operator_user_id", "status"),
        Index("idx_provider_delegations_tenant_status", "tenant_id", "status"),
        # One tenant at a time, even when two requests race (HK-00.03.78): one pending or active row per operator.
        Index(
            "uq_provider_delegations_operator_open",
            "operator_user_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'active')"),
            sqlite_where=text("status IN ('pending', 'active')"),
        ),
    )

    operator_user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    #: pending (waiting for the tenant), active, ended (left, ended by the tenant or the provider, or timed out),
    #: denied, cancelled (a pending request withdrawn or replaced).
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: left, tenant, provider, suspended, timeout, access_never, replaced
    ended_reason: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    ended_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
