"""Silent rollout of the browser extension (app/services/extension_device_service.py; migration 0123_extension_devices).

- ExtensionEnrollmentToken: a tenant's enrolment token. IT puts it in the browser's managed policy (``enrollment_token``)
  with the server address and tenant; on first start the extension trades it, with the facts of its machine, for a
  device credential of its own. Stored as a SHA-256 hash: the token itself is shown once, when it is made.
- ExtensionDeviceCredential: one browser install's credential (``hkd_...``). It reaches only the extension's own routes
  (policy sync, telemetry, status, heartbeat, refresh) and holds no permission but deployments.view. It is never a
  person's sign-in. Hashed, it expires, it is rotated by refresh and it can be revoked.

The device itself is the existing deployment_endpoints row (app/db/models/activity_audit.py DeploymentEndpoint),
extended with the serial number, asset tag, OS user, browser profile email and where the person's identity came from.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class ExtensionEnrollmentToken(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "extension_enrollment_tokens"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_extension_enrollment_token_hash"),
        Index("idx_extension_enrollment_tokens_tenant", "tenant_id", "revoked_at"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    token_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class ExtensionDeviceCredential(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "extension_device_credentials"
    __table_args__ = (
        UniqueConstraint("credential_hash", name="uq_extension_device_credential_hash"),
        Index("idx_extension_device_credentials_endpoint", "tenant_id", "endpoint_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("deployment_endpoints.endpoint_id", ondelete="CASCADE"), nullable=False
    )
    enrollment_token_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("extension_enrollment_tokens.id", ondelete="SET NULL"), nullable=True
    )
    credential_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    credential_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
