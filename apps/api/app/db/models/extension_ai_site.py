"""AI sites administrators add to, or turn off in, the browser extension's site catalogue (Deployments → AI sites;
app/services/extension_ai_sites_service.py, migration 0130_extension_ai_sites).

One row per site and scope: ``tenant_id`` names the workspace, or is NULL for a server-wide row (every workspace on
this server, and the public catalogue a browser reads before anyone signs in). A tenant's row wins over a server-wide
row for the same ``app_id``.

- A custom site: ``profile`` is a whole site profile (host patterns and selectors, checked as the extension checks them).
- A built-in site turned off or on: ``profile`` is empty and ``enabled`` says which.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class ExtensionAiSite(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "extension_ai_sites"
    __table_args__ = (Index("idx_extension_ai_sites_tenant_app", "tenant_id", "app_id"),)

    #: The workspace, or NULL for a server-wide row.
    tenant_id: Mapped[Optional[str]] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True)
    app_id: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(60), nullable=False)
    #: "custom" (a site the administrator added) or "builtin" (a built-in site turned off or on).
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="custom", server_default="custom")
    #: A custom site's whole profile; {} for a built-in site.
    profile: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_by: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
