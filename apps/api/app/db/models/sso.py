"""Single sign-on with SAML 2.0, SCIM 2.0 provisioning and identity-provider groups, per tenant (migration 0133_scim_saml).

- TenantSso: one row per tenant. The tenant's SAML identity provider (entity id, sign-in address, signing certificates),
  how its answers must be signed, the attribute names, whether people are added at their first sign-in (and with which
  role), the email domains that find this tenant from the sign-in page, and whether single sign-on is enforced (then
  only the break-glass Owner signs in with a password).
- ScimToken: a bearer token an identity provider provisions with (``hkscim_...``). Kept as a SHA-256 hash; shown once.
- ScimIdentity: a person as the tenant's identity provider knows them (SCIM's User resource): externalId, userName,
  names, emails, active; and what the identity-provider groups last gave them (role and team), so that leaving the
  group takes it back. The person themself is the global ``users`` row; their access to this tenant is their
  membership (``user_tenant_roles``).
- ScimGroup / ScimGroupMember: SCIM's Group resource and its members.
- IdpGroupMapping: an identity-provider group (by name or id, from SCIM, SAML or OpenID Connect) and the team and/or
  role it gives in this tenant.
- SamlPending: a short-lived single-use value (an AuthnRequest id waiting for its answer, a sign-in ticket, a test
  result), kept by its SHA-256.
- SamlSeenAssertion: assertion ids already used (replay protection), until they expire.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, false, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class TenantSso(Base, TimestampMixin):
    __tablename__ = "tenant_sso"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    saml_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    idp_entity_id: Mapped[str] = mapped_column(String(512), nullable=False, default="", server_default="")
    idp_sso_url: Mapped[str] = mapped_column(String(1024), nullable=False, default="", server_default="")
    #: The identity provider's signing certificates (PEM, a JSON list): two during a certificate rollover.
    idp_certificates: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    metadata_url: Mapped[str] = mapped_column(String(1024), nullable=False, default="", server_default="")
    #: What must carry a valid signature: "assertion" (the default), "response", or "both".
    signature_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="assertion", server_default="assertion")
    allow_idp_initiated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    attr_email: Mapped[str] = mapped_column(String(256), nullable=False, default="", server_default="")
    attr_name: Mapped[str] = mapped_column(String(256), nullable=False, default="", server_default="")
    attr_groups: Mapped[str] = mapped_column(String(256), nullable=False, default="", server_default="")
    #: Add people at their first sign-in (just in time), with this role (never owner or admin).
    jit_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    jit_role: Mapped[str] = mapped_column(String(32), nullable=False, default="viewer", server_default="viewer")
    #: Email domains that find this tenant's single sign-on from the sign-in page (a JSON list).
    domains: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    #: Only single sign-on: a password signs in only the break-glass Owner.
    enforce_sso: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    break_glass_user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    #: The last "Test sign-in" that worked (enforcing needs one).
    tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")


class ScimToken(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "scim_tokens"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_scim_tokens_hash"),
        Index("idx_scim_tokens_tenant", "tenant_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class ScimIdentity(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scim_identities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", name="uq_scim_identities_tenant_user"),
        Index("idx_scim_identities_tenant_external", "tenant_id", "external_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    external_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    user_name: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    display_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    given_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    family_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    emails: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    #: Other attributes the identity provider sent (title, the enterprise extension), kept and returned.
    attributes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    #: "scim" (provisioned), "saml" or "oidc" (seen at a sign-in).
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="scim")
    #: Group names from the last SAML / OpenID Connect sign-in.
    sso_groups: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    #: What the group mappings gave last (None: nothing), so leaving the group takes it back.
    mapped_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    mapped_team_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    #: The membership kept while deactivated in a tenant the person is not the only one of (restored on reactivation).
    saved_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    saved_team_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))


class ScimGroup(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scim_groups"
    __table_args__ = (Index("idx_scim_groups_tenant", "tenant_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    external_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))


class ScimGroupMember(Base):
    __tablename__ = "scim_group_members"
    __table_args__ = (Index("idx_scim_group_members_user", "tenant_id", "user_id"),)

    group_id: Mapped[str] = mapped_column(ForeignKey("scim_groups.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)


class IdpGroupMapping(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "idp_group_mappings"
    __table_args__ = (UniqueConstraint("tenant_id", "group_key", name="uq_idp_group_mappings_group"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    #: The group as the identity provider names it (display name or object id), as typed.
    idp_group: Mapped[str] = mapped_column(String(255), nullable=False)
    #: The same, lower case: what is matched.
    group_key: Mapped[str] = mapped_column(String(255), nullable=False)
    team_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    #: Lower first: which mapping's team wins when someone is in several mapped groups.
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100, server_default=text("100"))
    created_by: Mapped[str] = mapped_column(String(320), nullable=False, default="")


class SamlPending(Base):
    __tablename__ = "saml_pending"
    __table_args__ = (Index("idx_saml_pending_expires", "expires_at"),)

    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SamlSeenAssertion(Base):
    __tablename__ = "saml_seen_assertions"
    __table_args__ = (Index("idx_saml_seen_expires", "expires_at"),)

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

