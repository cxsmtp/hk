"""A Microsoft 365 tenant connected for agent access & permission controls (app/services/m365_agent_access_service.py).

One row per Entra directory a Hawk tenant connects: the customer's own app registration (client id), how it signs in
(client secret or certificate) and the credential itself, encrypted with the connector secret key
(app/services/connector_secret_service.py) and never returned by the API. The grants it finds are kept in
``agent_access_grants`` (app/db/models/agent_access.py) with provider ``m365``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class M365AgentAccessConnection(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "m365_agent_access_connections"
    __table_args__ = (UniqueConstraint("tenant_id", "directory_tenant_id", name="uq_m365_agent_access_directory"),)

    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    # The Entra directory (tenant) id or verified domain, and the app registration's application (client) id.
    directory_tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    client_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # client_secret | certificate
    credential_type: Mapped[str] = mapped_column(String(32), nullable=False, default="client_secret", server_default="client_secret")
    encrypted_secrets: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # A hint shown in the console instead of the secret: the certificate thumbprint, or the secret's last 4 characters.
    credential_hint: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="1")
    # pending (saved, never tested) | connected | error
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", server_default="pending")
    granted_permissions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # never | running | ok | partial | error
    last_sync_status: Mapped[str] = mapped_column(String(16), nullable=False, default="never", server_default="never")
    last_sync_error: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    last_sync_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=360, server_default="360")
    # A grant whose principal has not signed in for this many days is scored as unused.
    unused_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90, server_default="90")
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
