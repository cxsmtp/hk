"""Topic policies (app/services/topic_policies/service.py; migration 0120_topic_policies).

One row per tenant: the administrator's action (off, warn or block) and optional message per catalogue category,
whether answers are checked too (output guardrails, scope check), and per-AI-system overrides. A tenant without a row
uses the catalogue defaults (app/services/topic_policies/catalogue.py).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class TenantTopicPolicy(Base):
    __tablename__ = "tenant_topic_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    #: {"categories": {id: {"action": ..., "message": ...}}, "apply_to_answers": bool, "ai_systems": {id: {cat: action}}}
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
