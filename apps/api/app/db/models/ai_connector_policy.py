"""The tenant's AI connector policy (app/services/ai_connector_policy_service.py; migration 0119_ai_connector_policy).

One row per tenant: whether the browser extension acts on AI connector consents at all, the action for a data source
no rule names (warn by default), and the per data source and per AI app actions (allow / warn / block). A tenant
without a row has the defaults: on, warn for every company data source.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, String, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class TenantAIConnectorPolicy(Base):
    __tablename__ = "tenant_ai_connector_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    default_action: Mapped[str] = mapped_column(String(16), nullable=False, default="warn", server_default="warn")
    #: {data_source: action}
    source_actions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    #: {ai_app: {data_source: action}}
    app_actions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
