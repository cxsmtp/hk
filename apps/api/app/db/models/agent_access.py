"""Agent access & permission controls (Pillar 3): which third-party apps and AI agents hold access to a tenant's
cloud drives (Google Drive, Zoho WorkDrive, Microsoft OneDrive/SharePoint).

``agent_access_grants``: one row per (tenant, provider, principal): an OAuth app / AI agent (or, for Zoho WorkDrive,
an external share link) with access, its scopes, who consented, a risk score and when it was last seen or revoked.
Provider-neutral: every drive lane writes here.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class AgentAccessGrant(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "agent_access_grants"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "principal_id", name="uq_agent_access_grant_principal"),
        Index("idx_agent_access_grant_tenant_provider", "tenant_id", "provider"),
    )

    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(255), nullable=False)
    principal_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    principal_type: Mapped[str] = mapped_column(String(32), nullable=False, default="oauth_app")
    is_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ai_app_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    scopes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    consent_type: Mapped[str] = mapped_column(String(32), nullable=False, default="user")
    consented_by: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    raw: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
