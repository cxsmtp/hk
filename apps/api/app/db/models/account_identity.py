"""Personal vs corporate AI accounts (app/services/account_identity_service.py; migration 0111_account_identity).

- tenant_account_policies: per tenant, the corporate email domains, the allowed workspace / organization ids per app,
  what to do when a personal account is signed in (per app), where the corporate account is, and the values needed
  to generate tenant-restriction headers for the customer's gateway (Microsoft tenant id, Google domains...).
- ai_account_observations: what the browser extension saw, one row per person, app and account: the account's email
  domain and a salted hash of its local part (never the address), the plan / workspace type, how it was detected and
  how it was classified. No token, no workspace id, no prompt.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Index, Integer, JSON, String, UniqueConstraint, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class TenantAccountPolicy(Base):
    __tablename__ = "tenant_account_policies"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    detection_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    corporate_domains: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_workspace_ids: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    personal_account_actions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    corporate_account_hints: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    unknown_account_action: Mapped[str] = mapped_column(String(16), nullable=False, default="allow", server_default="allow")
    network_enforcement: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AIAccountObservation(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "ai_account_observations"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "subject_key", "app", "email_domain", "email_local_hash", "workspace_type",
            name="uq_ai_account_observation_subject",
        ),
        Index("idx_ai_account_obs_tenant_class", "tenant_id", "classification"),
        Index("idx_ai_account_obs_tenant_last_seen", "tenant_id", "last_seen"),
    )

    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    #: The Hawk user id, or "email:<address>" / "endpoint:<id>" for a report without a signed-in user.
    subject_key: Mapped[str] = mapped_column(String(320), nullable=False)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    user_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    app: Mapped[str] = mapped_column(String(32), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    email_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    email_local_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    workspace_type: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown", server_default="unknown")
    workspace_match: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown", server_default="unknown")
    detection_method: Mapped[str] = mapped_column(String(32), nullable=False, default="none", server_default="none")
    classification: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown", server_default="unknown")
    classification_reason: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    policy_action: Mapped[str] = mapped_column(String(16), nullable=False, default="allow", server_default="allow")
    seen_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    #: The device the account was last seen on (deployment_endpoints.endpoint_id) and its host name (0123_extension_devices).
    device_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
