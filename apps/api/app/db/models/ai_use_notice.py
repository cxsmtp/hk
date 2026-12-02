"""The organisational AI use notice (app/services/ai_use_notice_service.py; migration 0114_ai_use_notice).

One row per tenant: whether the notice is on, its text (empty for the platform default) and whether the organisation's
name is written into it. The browser extension appends the notice to each prompt on the supported AI chat sites; the
gateway returns it as the system message for the calling app (/gateway/llm/intercept) and prepends it to the system
prompt of the calls it makes itself (/llm-gateway). Off until an administrator turns it on.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, Text, false, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class TenantAIUseNotice(Base):
    __tablename__ = "tenant_ai_use_notices"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    #: The administrator's text; empty means the platform default (ai_use_notice_service.DEFAULT_NOTICE_TEXT).
    text: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    include_organisation_name: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
