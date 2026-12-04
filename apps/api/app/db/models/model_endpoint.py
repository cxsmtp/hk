"""Model endpoints and application keys of AI systems (app/services/model_endpoint_service.py,
app/services/gateway_app_key_service.py; migration 0115_model_endpoints_app_keys).

- ai_system_model_endpoints: at most one per AI system. Where the gateway sends that system's model calls: the provider
  kind, the base URL, the model and its version label, Azure's deployment and API version, the timeout, and the
  credential (encrypted with CONNECTOR_SECRETS_KEY; only its last four characters are ever shown). With none, the
  gateway keeps its global provider settings (OPENAI_BASE_URL, LLM_BASE_URL and the provider keys).
- gateway_app_keys: keys an application presents to the gateway instead of a person's sign-in. Each is bound to one
  AI system (and optionally one policy version), reaches only the gateway's call routes, and is stored as a SHA-256
  hash: the full key is shown once, when it is made. Its calls act as its own service principal (a users row with
  is_service_account, ``service_user_id``; migration 0119), not as the person who made it.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class AISystemModelEndpoint(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "ai_system_model_endpoints"
    __table_args__ = (
        UniqueConstraint("ai_system_id", name="uq_ai_system_model_endpoints_ai_system"),
        Index("idx_ai_system_model_endpoints_tenant", "tenant_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False)
    #: openai | anthropic | azure_openai | gemini | openai_compatible (bedrock is reserved and refused).
    provider_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    model_name: Mapped[str] = mapped_column(String(255), nullable=False)
    model_version_label: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    azure_deployment: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    azure_api_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    credential_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    credential_last4: Mapped[str] = mapped_column(String(8), nullable=False, default="")
    timeout_secs: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    #: Plain http:// is refused by the gateway's transport check unless this is on (a self-hosted model on a private
    #: network without TLS); a policy can still forbid it.
    allow_plain_http: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_test_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class GatewayAppKey(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "gateway_app_keys"
    __table_args__ = (
        UniqueConstraint("key_hash", name="uq_gateway_app_keys_key_hash"),
        Index("idx_gateway_app_keys_tenant_ai_system", "tenant_id", "ai_system_id"),
        Index("uq_gateway_app_keys_service_user", "service_user_id", unique=True),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False)
    policy_version_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: The public part shown in lists, e.g. ``hk_app_3f9c2a1b7d4e``.
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    #: SHA-256 (hex) of the whole key.
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    scopes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: The person who made the key, kept for the audit trail. Calls made with it do not act as them.
    created_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    #: The key's service principal (users.is_service_account): the identity its calls act as and its evidence names.
    #: Every key has one (migration 0119_app_key_service_principals); a key without one is refused.
    service_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
