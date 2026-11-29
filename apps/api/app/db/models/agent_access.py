"""Agent access & permission grants (Pillar 3): which apps, agents and service principals hold access to a tenant's
files in a collaboration suite, and what Hawk did about it.

Generic on purpose: ``provider`` says which suite the grant lives in (``m365`` here, app/services/m365_agent_access_service.py;
``google_workspace`` / ``zoho_workdrive`` can reuse the same rows), so the console can show one inventory.

- ``agent_access_grants``: one row per grant as the provider reports it (a Microsoft 365 delegated permission grant or
  app role assignment): who holds it (principal), what it allows (scopes), who consented, how Hawk classified it (is it
  an AI app, which one in the AI app catalogue) and how risky it is, with the reasons. ``raw`` keeps the provider's
  record, without secrets (the provider never returns any for these objects).
- ``agent_access_actions``: every dry-run preview and every executed change (revoke a grant, remove an assignment,
  disable a principal): who, when, what was sent and what the provider answered. Also written to the audit log.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class AgentAccessGrant(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "agent_access_grants"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "connection_id", "external_id", name="uq_agent_access_grant_external"),
        Index("idx_agent_access_grant_tenant_provider", "tenant_id", "provider", "status"),
        Index("idx_agent_access_grant_principal", "tenant_id", "provider", "principal_id"),
    )

    # The Hawk tenant the grant was found for.
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    # m365 | google_workspace | zoho_workdrive | ...
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    # The provider connection it came from (m365_agent_access_connections.id for m365).
    connection_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    # The provider's own directory / organisation id (Entra directory tenant id for m365).
    provider_tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    # The provider's id of the grant (oauth2PermissionGrant id or appRoleAssignment id).
    external_id: Mapped[str] = mapped_column(String(255), nullable=False)
    # delegated | application
    grant_type: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(255), nullable=False)
    principal_app_id: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    principal_name: Mapped[str] = mapped_column(String(512), nullable=False, default="", server_default="")
    # Application | ManagedIdentity | Legacy | SocialIdp | ... (servicePrincipalType for m365)
    principal_type: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    resource_name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    publisher_name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    publisher_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    is_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    # The AI app catalogue's id (app/services/provider_catalog) when the principal matched it.
    ai_app_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    ai_app_name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    is_copilot: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="0")
    scopes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # AllPrincipals | Principal (delegated) | Application (application permission)
    consent_type: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    consented_by: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="low", server_default="low")
    risk_reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    account_enabled: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_sign_in_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # active | revoked (by Hawk) | gone (no longer reported by the provider)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", server_default="active")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    raw: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AgentAccessAction(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "agent_access_actions"
    __table_args__ = (Index("idx_agent_access_action_tenant_at", "tenant_id", "provider", "created_at"),)

    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    connection_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    grant_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    # revoke_delegated_grant | remove_app_role_assignment | disable_service_principal
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    # preview | execute
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    # previewed | succeeded | failed | refused
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    # For an execute: the preview it confirmed.
    preview_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    # What was (or would be) sent: method, path, body, principal and grant summary.
    target: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # What the provider answered: status code and body (trimmed).
    response: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    actor_user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
