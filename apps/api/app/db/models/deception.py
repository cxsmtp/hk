"""Hawk AI Deceive (HK-00.03.82): decoys that nobody has a reason to touch, so any touch is a strong signal.

- ``DecoyAsset``: one decoy. ``mcp_tool`` is a tool the MCP proxy adds to the tools an agent sees (it never reaches
  the real MCP server); ``gateway_app_key`` and ``capability_token`` are credentials that look exactly like real ones
  but are not in the real credential tables at all, so they can never authorise anything: their SHA-256 is kept here
  (``secret_hash``), the whole value is shown once when it is made.
- ``DecoyPlacement``: where someone put a decoy (a vault entry, a repository's CI variables, a wiki page), by whom.
- ``DecoyHit``: one touch, with what the caller could be identified by. Never a secret value or a tool's arguments:
  only a SHA-256 digest of the arguments and the names of their top-level keys.
- ``DecoyAllowlist``: authorised testers and the red team (an agent identity, an application key, a network range):
  their hits are recorded but raise no alert. Matched only on identities Hawk AI verified itself.

The principle (https://docs.cyquake.com/t/deceive): a decoy never harms whoever touches it. It slows them only with a
bounded delay and harmless, made-up content, on systems the customer owns.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base

DECOY_KINDS: tuple[str, ...] = ("mcp_tool", "gateway_app_key", "capability_token", "context_canary")
CREDENTIAL_KINDS: frozenset[str] = frozenset({"gateway_app_key", "capability_token"})
#: Decoys with a value made by Hawk AI, shown once, of which only the SHA-256 is kept (credentials and canaries).
SECRET_KINDS: frozenset[str] = CREDENTIAL_KINDS | {"context_canary"}
#: What a context canary looks like (HK-00.03.84): a document reference, an API key or a cloud access key id.
CANARY_FORMATS: tuple[str, ...] = ("document_id", "api_key", "cloud_key")
#: Containment on Hawk AI's own systems, proposed from a touch and run only when approved (HK-00.03.84).
CONTAINMENT_ACTIONS: tuple[str, ...] = ("end_mcp_session", "revoke_app_key", "isolate_agent", "release_agent")
CONTAINMENT_STATES: tuple[str, ...] = ("pending_approval", "approving", "succeeded", "failed", "rejected")
#: The rows of uq_decoy_containment_open (migration 0140 has the same).
OPEN_CONTAINMENT = "status = 'pending_approval'"
DECOY_STATUSES: tuple[str, ...] = ("active", "retired")
DECOY_MODES: tuple[str, ...] = ("monitor", "contain")
ALLOWLIST_KINDS: tuple[str, ...] = ("agent_identity", "gateway_app_key", "ip_cidr")
#: The rows of uq_decoy_assets_active_tool (migration 0139 has the same): plain columns and literals, so the partial
#: index means the same on PostgreSQL and SQLite.
ACTIVE_TOOL = "kind = 'mcp_tool' AND status = 'active'"


class DecoyAsset(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "decoy_assets"
    __table_args__ = (
        Index("idx_decoy_assets_tenant_kind_status", "tenant_id", "kind", "status"),
        # Credentials: looked up by their hash on a failed sign-in, across tenants for application keys (the key names
        # its tenant), within the tenant for capability tokens.
        Index("uq_decoy_assets_secret_hash", "secret_hash", unique=True),
        # One active decoy tool per name in a tenant (two at once would race the check in create_decoy).
        Index(
            "uq_decoy_assets_active_tool", "tenant_id", "name", unique=True,
            postgresql_where=text(ACTIVE_TOOL), sqlite_where=text(ACTIVE_TOOL),
        ),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    #: mcp_tool: {input_schema, delay_ms, stub_text, mcp_server_ids}; credentials: {}; context_canary: {format}.
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    #: monitor: record and alert. contain: also propose containment on Hawk AI's own systems for each alerted touch,
    #: which runs only when an administrator approves it (HK-00.03.84).
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="monitor")
    #: Credentials only: SHA-256 (hex) of the whole decoy value, and the part shown in lists (e.g. hk_app_3f9c2a1b7d4e).
    secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    secret_prefix: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    created_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DecoyPlacement(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "decoy_placements"
    __table_args__ = (Index("idx_decoy_placements_tenant_decoy", "tenant_id", "decoy_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    decoy_id: Mapped[str] = mapped_column(ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=False)
    #: Where it was put, in the words of the person who put it there (e.g. "Vault: kv/prod/payments").
    location: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    placed_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class DecoyHit(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "decoy_hits"
    __table_args__ = (
        Index("idx_decoy_hits_tenant_observed", "tenant_id", "observed_at"),
        Index("idx_decoy_hits_tenant_decoy", "tenant_id", "decoy_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    decoy_id: Mapped[str] = mapped_column(ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=False)
    decoy_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: Where it was touched: mcp_proxy, gateway_app_key, capability_token.mcp_session, capability_token.ai_iam, and for a
    #: canary gateway.prompt, gateway.response, browser.prompt, desktop.prompt.
    channel: Mapped[str] = mapped_column(String(48), nullable=False, default="")
    session_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    agent_identity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    machine_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ai_system_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    app_key_prefix: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    mcp_server_id: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    client_app: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    route: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    #: SHA-256 of the tool call's arguments (canonical JSON), and their top-level key names: never the values.
    args_digest: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    args_keys: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: Whether this hit raised an alert (False when allowlisted, or grouped into a recent alert for the same source).
    alerted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    finding_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evidence_node_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class DecoyAllowlist(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "decoy_allowlist"
    __table_args__ = (Index("idx_decoy_allowlist_tenant_kind", "tenant_id", "kind"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    #: An agent identity id, an application key prefix (hk_app_<12 hex>), or a CIDR (10.0.0.0/8, 2001:db8::/32).
    value: Mapped[str] = mapped_column(String(128), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    #: Only this decoy (None: every decoy of the tenant).
    decoy_id: Mapped[str | None] = mapped_column(ForeignKey("decoy_assets.id", ondelete="CASCADE"), nullable=True)
    #: The entry stops applying then (None: until removed).
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class DecoyContainmentAction(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A containment action on Hawk AI's own systems after a decoy touch (HK-00.03.84): end the MCP session, revoke the
    application key or isolate the agent that touched it (and release an isolated agent). Proposed by an administrator,
    or by Hawk AI for a decoy in "contain" mode; it runs only when an administrator approves it (another administrator
    than the one who asked, unless the tenant allows otherwise). Its target is copied from the touch, never chosen."""

    __tablename__ = "decoy_containment_actions"
    __table_args__ = (
        Index("idx_decoy_containment_tenant_status", "tenant_id", "status"),
        # One open request per action and target in a tenant.
        Index(
            "uq_decoy_containment_open", "tenant_id", "action", "target", unique=True,
            postgresql_where=text(OPEN_CONTAINMENT), sqlite_where=text(OPEN_CONTAINMENT),
        ),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    hit_id: Mapped[str | None] = mapped_column(ForeignKey("decoy_hits.id", ondelete="SET NULL"), nullable=True)
    decoy_id: Mapped[str | None] = mapped_column(ForeignKey("decoy_assets.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    #: What it acts on: an MCP session id, an application key prefix or an agent identity id.
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    #: The MCP session's owner (end_mcp_session only), from the touch.
    target_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_approval")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    #: None: proposed by Hawk AI (a decoy in "contain" mode).
    requested_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decided_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    evidence_node_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class DeceptionSettings(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A tenant's Deceive settings (HK-00.03.84). One row per tenant, made when first changed."""

    __tablename__ = "deception_settings"
    __table_args__ = (Index("uq_deception_settings_tenant", "tenant_id", unique=True),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    #: Whether the administrator who asked for a containment action may approve it too (default: another must).
    allow_self_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
