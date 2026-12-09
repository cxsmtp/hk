"""Per-AI-app protection policy (app/services/app_protection_service.py; migration 0125_protection_modes).

One row per tenant and AI app (a known app id such as ``claude``, or a domain for any other app):
- protection_mode: monitor / mask / block for this app, or "" to follow the company-wide mode;
- access: any (any account), company_only (corporate accounts only) or blocked (the app is blocked entirely).
  company_only is applied through the account policy (tenant_account_policies.personal_account_actions = block).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class TenantAppProtectionPolicy(Base):
    __tablename__ = "tenant_app_protection_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    app_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    protection_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    access: Mapped[str] = mapped_column(String(16), nullable=False, default="any", server_default="any")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="manual", server_default="manual")
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
