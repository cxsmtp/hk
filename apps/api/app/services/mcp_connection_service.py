"""Connect Claude Desktop or Cursor to an AI system through the Hawk MCP proxy, in one step
(Governance → Model & keys → "Connect an MCP client"; app/api/routers/ai_system_connectivity.py).

POST /ai-systems/{id}/mcp-connections makes, in one transaction, everything the proxy needs and returns the secrets
once:

- an agent identity for the connection (agent_type ``desktop_mcp_connection``), or the same connection's agent again
  for another computer;
- its owner attestation, given by the administrator making the connection, for ``attestation_minutes`` (at most
  settings.mcp_connection_attestation_max_minutes; 60 by default, as POST /ai-iam/agents/{id}/owner-attestation/refresh);
- a purpose granted to the new application key's service principal (what POST /ai-iam/purpose-sessions with app_key_id
  does), for the reference filesystem server's tools: reading, or reading and changing files;
- a capability token for this AI system (``file_read`` or ``file_read`` + ``file_write``), ``token_days`` long (90 by
  default, 1 to 365). High-risk AI systems need a JIT approval first (ai_iam_service.jit_token_mint_requires_approval):
  the first call answers 409 ``jit_approval_required`` with the approval request and the agent; once approved, the same
  call with ``approval_request_id`` and ``agent_id`` finishes it. The approval is never bypassed;
- an application key with only the "mcp" scope, expiring with the token.

The key and the token are stored as hashes, as everywhere else; the answer is the only place they are whole. Each part
is written to the audit log, then the connection itself (``ai_system.mcp_connection.created``).

Owner attestation is checked by every MCP session and tool call (mcp_session_service, validate_capability_token), and a
session never outlives it, so a desktop client keeps working only while the attestation lasts. POST
/ai-systems/{id}/mcp-connections/{agent_id}/renew renews the attestation and the key's purpose for the same length,
without a new key or token; the proxy then opens a new session by itself. Nothing on the user's computer changes.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.ai_iam import AgentIdentity, CapabilityToken
from app.db.models.ai_system import AISystem
from app.db.models.model_endpoint import GatewayAppKey
from app.db.models.policy import BusinessPurposeSession
from app.services import gateway_app_key_service as app_keys
from app.services.ai_iam_service import jit_token_mint_requires_approval, mint_capability_token_with_authority
from app.services.audit_service import write_audit_log

AGENT_TYPE = "desktop_mcp_connection"
SERVER_ID = "filesystem"
#: The reference filesystem server's tools that only read (examples/demo-kit/mcp_demo.py READ_TOOLS), and those that
#: change files. The proxy classifies them as file_read and file_write (packages/hawk-mcp-proxy/src/policy.mjs).
READ_TOOLS = (
    "read_file",
    "read_text_file",
    "read_media_file",
    "read_multiple_files",
    "list_directory",
    "list_directory_with_sizes",
    "search_files",
    "get_file_info",
    "list_allowed_directories",
)
WRITE_TOOLS = ("write_file", "edit_file", "create_directory", "move_file")
READ_ACTION = "file_read"
WRITE_ACTION = "file_write"
ACCESS_LEVELS = ("read", "read_write")
CLIENTS = ("claude-desktop", "cursor")

DEFAULT_TOKEN_DAYS = 90
MAX_TOKEN_DAYS = 365
DEFAULT_ATTESTATION_MINUTES = 60
#: The highest value settings.mcp_connection_attestation_max_minutes may raise the limit to (90 days).
ATTESTATION_CEILING_MINUTES = 90 * 24 * 60
CHAIN_DEPTH = 1


class ConnectionRefused(Exception):
    """A refusal with an HTTP status, a code and a message in plain words."""

    def __init__(self, status_code: int, code: str, message: str, **extra: Any):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.extra = extra

    def detail(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, **self.extra}


def attestation_max_minutes() -> int:
    try:
        value = int(settings.mcp_connection_attestation_max_minutes)
    except (TypeError, ValueError):
        value = DEFAULT_ATTESTATION_MINUTES
    return max(1, min(value, ATTESTATION_CEILING_MINUTES))


def default_attestation_minutes() -> int:
    return min(DEFAULT_ATTESTATION_MINUTES, attestation_max_minutes())


def limits() -> dict[str, Any]:
    """What the console shows next to the form."""

    return {
        "token_days": {"default": DEFAULT_TOKEN_DAYS, "min": 1, "max": MAX_TOKEN_DAYS},
        "attestation_minutes": {"default": default_attestation_minutes(), "min": 1, "max": attestation_max_minutes()},
        "access": list(ACCESS_LEVELS),
        "clients": list(CLIENTS),
        "server": SERVER_ID,
    }


def ai_system_is_active(ai_system: AISystem) -> bool:
    """As POST /gateway/mcp/sessions/open decides it: the status and the governance lifecycle state are both live."""

    from app.services.governance_guard import _resolve_lifecycle_state

    status = str(ai_system.status or "").strip().lower()
    return status in {"active", "live"} and _resolve_lifecycle_state(ai_system) in {"ACTIVE", "LIVE"}


def access_scopes(access: str) -> tuple[list[str], list[str]]:
    """The capability token's scopes (also the agent's actions) and the agent's tools for an access level."""

    if access == "read_write":
        return [READ_ACTION, WRITE_ACTION], [*READ_TOOLS, *WRITE_TOOLS]
    return [READ_ACTION], list(READ_TOOLS)


def agent_access(agent: AgentIdentity) -> str:
    return "read_write" if WRITE_ACTION in [str(item).lower() for item in (agent.action_scope or [])] else "read"


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _iso(value: datetime | None) -> str | None:
    value = _aware(value)
    return value.isoformat() if value else None


@dataclass
class ConnectionRequest:
    name: str
    access: str = "read"
    token_days: int = DEFAULT_TOKEN_DAYS
    attestation_minutes: int | None = None
    agent_id: str | None = None
    approval_request_id: str | None = None
    clients: tuple[str, ...] = CLIENTS

    def validated(self) -> "ConnectionRequest":
        name = str(self.name or "").strip()
        if not name or len(name) > 120:
            raise ConnectionRefused(422, "invalid_mcp_connection", "Give the connection a name of 1 to 120 characters.")
        access = str(self.access or "read").strip().lower()
        if access not in ACCESS_LEVELS:
            raise ConnectionRefused(422, "invalid_mcp_connection", "Access must be read or read_write.")
        days = int(self.token_days or DEFAULT_TOKEN_DAYS)
        if not 1 <= days <= MAX_TOKEN_DAYS:
            raise ConnectionRefused(422, "invalid_mcp_connection", f"The keys can last 1 to {MAX_TOKEN_DAYS} days.")
        maximum = attestation_max_minutes()
        minutes = int(self.attestation_minutes or default_attestation_minutes())
        if not 1 <= minutes <= maximum:
            raise ConnectionRefused(
                422,
                "invalid_mcp_connection",
                f"The owner attestation can last 1 to {maximum} minutes on this server.",
            )
        clients = tuple(dict.fromkeys(str(client).strip().lower() for client in (self.clients or CLIENTS)))
        if not clients or any(client not in CLIENTS for client in clients):
            raise ConnectionRefused(422, "invalid_mcp_connection", "Clients must be claude-desktop and/or cursor.")
        return ConnectionRequest(
            name=name,
            access=access,
            token_days=days,
            attestation_minutes=minutes,
            agent_id=str(self.agent_id or "").strip() or None,
            approval_request_id=str(self.approval_request_id or "").strip() or None,
            clients=clients,
        )


def _audit(db: Session, *, tenant_id: str, user_id: str, action: str, resource_type: str, resource_id: str, payload: dict[str, Any]) -> None:
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_type="human",
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload={**payload, "source": "mcp_connection"},
    )


def _attest(db: Session, agent: AgentIdentity, *, tenant_id: str, user_id: str, minutes: int, now: datetime) -> datetime:
    expires_at = now + timedelta(minutes=minutes)
    agent.owner_attested_at = now
    agent.owner_attestation_expiry = expires_at
    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_iam.agent.owner_attestation.refresh",
        resource_type="agent_identity",
        resource_id=agent.id,
        payload={
            "expires_minutes": minutes,
            "owner_attested_at": now.isoformat(),
            "owner_attestation_expiry": expires_at.isoformat(),
            "attested_by_user_id": user_id,
        },
    )
    return expires_at


def _approved_scope(agent: AgentIdentity, *, ai_system_id: str, key_id: str) -> dict[str, Any]:
    return {
        "identity_type": "agent",
        "identity_id": agent.id,
        "scope": {
            "allowed_actions": list(agent.action_scope or []),
            "allowed_tools": list(agent.tool_registry or []),
            "allowed_resources": ["*"],
            "allowed_data_scopes": ["*"],
        },
        "mode": "block",
        "mcp_connection": {"ai_system_id": ai_system_id, "app_key_id": key_id, "server": SERVER_ID},
    }


def _grant_purpose(
    db: Session,
    *,
    tenant_id: str,
    user_id: str,
    agent: AgentIdentity,
    key: GatewayAppKey,
    ai_system: AISystem,
    expires_at: datetime,
) -> BusinessPurposeSession:
    row = BusinessPurposeSession(
        tenant_id=tenant_id,
        user_id=key.service_user_id,
        declared_purpose=f"Desktop MCP client ({key.name}) uses the files server through Hawk AI for {ai_system.name}"[:512],
        purpose_category="desktop_mcp_connection",
        business_function="unknown",
        approved_scope=_approved_scope(agent, ai_system_id=ai_system.id, key_id=key.id),
        expires_at=expires_at,
        status="active",
    )
    db.add(row)
    db.flush()
    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_iam.purpose_session.create",
        resource_type="business_purpose_session",
        resource_id=row.id,
        payload={
            "purpose_category": row.purpose_category,
            "identity_type": "agent",
            "identity_id": agent.id,
            "expires_at": expires_at.isoformat(),
            "holder": app_keys.service_actor_label(key.key_prefix),
        },
    )
    return row


def _connection_agent(db: Session, *, tenant_id: str, agent_id: str) -> AgentIdentity:
    agent = db.scalar(select(AgentIdentity).where(AgentIdentity.id == agent_id, AgentIdentity.tenant_id == tenant_id))
    if agent is None:
        raise ConnectionRefused(404, "mcp_connection_agent_not_found", "That connection's agent was not found.")
    if agent.agent_type != AGENT_TYPE:
        raise ConnectionRefused(
            409,
            "mcp_connection_agent_not_a_connection",
            "Only an agent made by Connect an MCP client can be used again here.",
        )
    if agent.status != "active":
        raise ConnectionRefused(409, "mcp_connection_agent_inactive", "That connection's agent is not active.")
    return agent


def create_connection(
    db: Session,
    *,
    tenant_id: str,
    user_id: str,
    ai_system: AISystem,
    request: ConnectionRequest,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Make the connection (see the module docstring) and commit. Raises ConnectionRefused."""

    req = request.validated()
    now = now or datetime.now(timezone.utc)
    if not ai_system_is_active(ai_system):
        raise ConnectionRefused(
            409,
            "mcp_connection_ai_system_not_active",
            f"{ai_system.name} is not active, so Hawk AI would refuse its MCP sessions. Approve it and make it active "
            "first (Governance), then connect the client.",
        )
    scopes, tools = access_scopes(req.access)
    token_minutes = req.token_days * 24 * 60

    created_agent = False
    if req.agent_id:
        agent = _connection_agent(db, tenant_id=tenant_id, agent_id=req.agent_id)
        if agent_access(agent) != req.access:
            raise ConnectionRefused(
                409,
                "mcp_connection_access_differs",
                "That connection was made with different file access. Make a new connection for this access.",
            )
    else:
        agent = AgentIdentity(
            tenant_id=tenant_id,
            name=f"MCP client: {req.name}"[:255],
            description=f"Claude Desktop / Cursor through the Hawk MCP proxy for {ai_system.name}"[:1000],
            max_chain_depth=CHAIN_DEPTH,
            capability_inheritance=False,
            action_scope=list(scopes),
            tool_registry=list(tools),
            external_system_access=[],
            agent_type=AGENT_TYPE,
            autonomy_level="low",
            status="active",
        )
        db.add(agent)
        db.flush()
        created_agent = True
        _audit(
            db,
            tenant_id=tenant_id,
            user_id=user_id,
            action="ai_iam.agent.create",
            resource_type="agent_identity",
            resource_id=agent.id,
            payload={
                "name": agent.name,
                "agent_type": AGENT_TYPE,
                "ai_system_id": ai_system.id,
                "action_scope": list(agent.action_scope),
                "tool_registry": list(agent.tool_registry),
                "max_chain_depth": agent.max_chain_depth,
            },
        )

    # A high-risk system: a person approves the token first (never bypassed). The agent is kept so that the same call,
    # with the approval and the agent, finishes the connection.
    if jit_token_mint_requires_approval(ai_system.risk_tier) and not req.approval_request_id:
        from app.api.routers.ai_iam import _raise_jit_approval_required
        from fastapi import HTTPException

        try:
            _raise_jit_approval_required(
                tenant_id=tenant_id,
                ai_system_id=ai_system.id,
                agent_id=agent.id,
                scopes=list(scopes),
                chain_depth=CHAIN_DEPTH,
                expires_minutes=token_minutes,
                db=db,
            )
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, dict) else {}
            raise ConnectionRefused(
                409,
                "jit_approval_required",
                f"{ai_system.name} is a {str(ai_system.risk_tier or '').upper() or 'high'}-risk AI system, so its "
                "capability token needs an approval first. An owner or administrator approves it under Approvals "
                "within 30 minutes; then press Connect again: the same connection is finished with that approval.",
                approval_request_id=detail.get("approval_request_id"),
                agent_id=agent.id,
                agent_created=created_agent,
            ) from exc

    attestation_expiry = _attest(db, agent, tenant_id=tenant_id, user_id=user_id, minutes=int(req.attestation_minutes), now=now)

    raw_token = secrets.token_urlsafe(32)
    try:
        token, approval_id = mint_capability_token_with_authority(
            db,
            tenant_id=tenant_id,
            ai_system=ai_system,
            agent_identity_id=agent.id,
            raw_token=raw_token,
            scopes=list(scopes),
            expires_minutes=token_minutes,
            chain_depth=CHAIN_DEPTH,
            issued_by_user_id=user_id,
            approval_request_id=req.approval_request_id,
        )
    except ValueError as exc:
        db.rollback()
        raise ConnectionRefused(409, "mcp_connection_token_refused", f"The capability token was refused: {exc}.") from exc
    token_expiry = _aware(token.expires_at) or (now + timedelta(minutes=token_minutes))
    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_iam.token.mint",
        resource_type="capability_token",
        resource_id=token.id,
        payload={
            "ai_system_id": ai_system.id,
            "agent_id": agent.id,
            "scopes": list(scopes),
            "expires_at": _iso(token_expiry),
            "approval_request_id": approval_id,
        },
    )

    try:
        key, raw_key = app_keys.create_key(
            db,
            tenant_id=tenant_id,
            ai_system_id=ai_system.id,
            policy_version_id=None,
            name=f"MCP client: {req.name}"[:255],
            scopes=["mcp"],
            expires_at=token_expiry,
            rate_limit_per_minute=None,
            created_by_user_id=user_id,
        )
    except ValueError as exc:
        db.rollback()
        raise ConnectionRefused(422, "invalid_mcp_connection", str(exc)) from exc
    key_view = app_keys.serialize(key, now=now)
    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_system.app_key.created",
        resource_type="gateway_app_key",
        resource_id=key.id,
        payload={k: key_view[k] for k in ("name", "key_prefix", "ai_system_id", "policy_version_id", "scopes", "rate_limit_per_minute", "expires_at")},
    )

    purpose = _grant_purpose(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        agent=agent,
        key=key,
        ai_system=ai_system,
        expires_at=min(attestation_expiry, token_expiry),
    )

    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_system.mcp_connection.created",
        resource_type="agent_identity",
        resource_id=agent.id,
        payload={
            "ai_system_id": ai_system.id,
            "name": req.name,
            "agent_id": agent.id,
            "agent_created": created_agent,
            "access": req.access,
            "clients": list(req.clients),
            "capability_token_id": token.id,
            "app_key_id": key.id,
            "app_key_prefix": key.key_prefix,
            "purpose_session_id": purpose.id,
            "token_expires_at": _iso(token_expiry),
            "owner_attestation_expires_at": _iso(attestation_expiry),
            "approval_request_id": approval_id,
        },
    )
    db.commit()
    return {
        "ai_system_id": ai_system.id,
        "ai_system_name": ai_system.name,
        "tenant_id": tenant_id,
        "agent_id": agent.id,
        "agent_created": created_agent,
        "name": req.name,
        "access": req.access,
        "clients": list(req.clients),
        "server": SERVER_ID,
        # Shown once: only hashes are stored.
        "app_key": raw_key,
        "capability_token": raw_token,
        "app_key_id": key.id,
        "app_key_prefix": key.key_prefix,
        "capability_token_id": token.id,
        "purpose_session_id": purpose.id,
        "scopes": list(scopes),
        "tools": list(tools),
        "token_expires_at": _iso(token_expiry),
        "app_key_expires_at": key_view["expires_at"],
        "owner_attestation_expires_at": _iso(attestation_expiry),
        "approval_request_id": approval_id,
        "service_principal": key_view["service_principal"]["actor"],
    }


def _connection_keys(db: Session, *, tenant_id: str, ai_system_id: str, agent_id: str, now: datetime) -> list[GatewayAppKey]:
    """The live "mcp" keys of this AI system whose principal was granted a purpose for this connection's agent."""

    keys = [
        row
        for row in db.scalars(
            select(GatewayAppKey).where(GatewayAppKey.tenant_id == tenant_id, GatewayAppKey.ai_system_id == ai_system_id)
        ).all()
        if row.revoked_at is None
        and "mcp" in (row.scopes or [])
        and (row.expires_at is None or _aware(row.expires_at) > now)
        and row.service_user_id
    ]
    if not keys:
        return []
    by_user = {row.service_user_id: row for row in keys}
    holders: dict[str, GatewayAppKey] = {}
    for purpose in db.scalars(
        select(BusinessPurposeSession).where(
            BusinessPurposeSession.tenant_id == tenant_id,
            BusinessPurposeSession.user_id.in_(list(by_user)),
        )
    ).all():
        scope = purpose.approved_scope if isinstance(purpose.approved_scope, dict) else {}
        if str(scope.get("identity_id") or "") == agent_id and purpose.user_id in by_user:
            holders[purpose.user_id] = by_user[purpose.user_id]
    return list(holders.values())


def _connection_tokens(db: Session, *, tenant_id: str, ai_system_id: str, agent_id: str) -> list[CapabilityToken]:
    return list(
        db.scalars(
            select(CapabilityToken).where(
                CapabilityToken.tenant_id == tenant_id,
                CapabilityToken.ai_system_id == ai_system_id,
                CapabilityToken.agent_identity_id == agent_id,
            )
        ).all()
    )


def renew_connection(
    db: Session,
    *,
    tenant_id: str,
    user_id: str,
    ai_system: AISystem,
    agent_id: str,
    attestation_minutes: int | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Renew the owner attestation and each of the connection's keys' purpose (no new key or token). Commits."""

    now = now or datetime.now(timezone.utc)
    maximum = attestation_max_minutes()
    minutes = int(attestation_minutes or default_attestation_minutes())
    if not 1 <= minutes <= maximum:
        raise ConnectionRefused(422, "invalid_mcp_connection", f"The owner attestation can last 1 to {maximum} minutes on this server.")
    agent = _connection_agent(db, tenant_id=tenant_id, agent_id=agent_id)
    tokens = [
        row
        for row in _connection_tokens(db, tenant_id=tenant_id, ai_system_id=ai_system.id, agent_id=agent.id)
        if row.revoked_at is None and _aware(row.expires_at) > now
    ]
    keys = _connection_keys(db, tenant_id=tenant_id, ai_system_id=ai_system.id, agent_id=agent.id, now=now)
    if not tokens or not keys:
        raise ConnectionRefused(
            409,
            "mcp_connection_not_live",
            "This connection has no live key or capability token for this AI system any more. Make a new connection.",
        )
    attestation_expiry = _attest(db, agent, tenant_id=tenant_id, user_id=user_id, minutes=minutes, now=now)
    latest_token = max(_aware(row.expires_at) for row in tokens)
    purposes = [
        _grant_purpose(
            db,
            tenant_id=tenant_id,
            user_id=user_id,
            agent=agent,
            key=key,
            ai_system=ai_system,
            expires_at=min(attestation_expiry, latest_token, _aware(key.expires_at) or latest_token),
        )
        for key in keys
    ]
    _audit(
        db,
        tenant_id=tenant_id,
        user_id=user_id,
        action="ai_system.mcp_connection.renewed",
        resource_type="agent_identity",
        resource_id=agent.id,
        payload={
            "ai_system_id": ai_system.id,
            "agent_id": agent.id,
            "attestation_minutes": minutes,
            "owner_attestation_expires_at": attestation_expiry.isoformat(),
            "app_key_prefixes": [key.key_prefix for key in keys],
            "purpose_session_ids": [row.id for row in purposes],
        },
    )
    db.commit()
    return {
        "agent_id": agent.id,
        "owner_attestation_expires_at": attestation_expiry.isoformat(),
        "app_key_prefixes": [key.key_prefix for key in keys],
    }


def list_connections(db: Session, *, tenant_id: str, ai_system_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """This AI system's MCP client connections: no secrets, only prefixes and dates."""

    now = now or datetime.now(timezone.utc)
    agents = db.scalars(
        select(AgentIdentity).where(AgentIdentity.tenant_id == tenant_id, AgentIdentity.agent_type == AGENT_TYPE)
    ).all()
    items: list[dict[str, Any]] = []
    for agent in agents:
        tokens = _connection_tokens(db, tenant_id=tenant_id, ai_system_id=ai_system_id, agent_id=agent.id)
        if not tokens:
            continue
        live_tokens = [row for row in tokens if row.revoked_at is None and _aware(row.expires_at) > now]
        keys = _connection_keys(db, tenant_id=tenant_id, ai_system_id=ai_system_id, agent_id=agent.id, now=now)
        attestation_expiry = _aware(agent.owner_attestation_expiry)
        items.append({
            "agent_id": agent.id,
            "name": agent.name,
            "status": agent.status,
            "access": agent_access(agent),
            "owner_attestation_expires_at": _iso(attestation_expiry),
            "owner_attestation_valid": bool(attestation_expiry and attestation_expiry > now),
            "token_expires_at": _iso(max((_aware(row.expires_at) for row in live_tokens), default=None)),
            "live_tokens": len(live_tokens),
            "app_key_prefixes": [key.key_prefix for key in keys],
            "created_at": _iso(agent.created_at),
        })
    items.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    return items


#: How long each automatic renewal lasts, and how close to its end the sign-off is renewed.
AUTO_RENEW_MINUTES = 60
AUTO_RENEW_WINDOW_MINUTES = 15
AUTO_RENEW_ROLES = ("owner", "admin")


def _vouching_administrator(db: Session, *, tenant_id: str, user_id: str | None) -> bool:
    """True while the person who made the connection is still an active (non-service) owner or administrator here."""

    if not user_id:
        return False
    from app.db.models.user import User, UserTenantRole

    return (
        db.scalar(
            select(User.id)
            .join(UserTenantRole, UserTenantRole.user_id == User.id)
            .where(
                User.id == user_id,
                UserTenantRole.tenant_id == tenant_id,
                UserTenantRole.role.in_(AUTO_RENEW_ROLES),
                User.is_active.is_(True),
                User.is_service_account.is_(False),
            )
            .limit(1)
        )
        is not None
    )


def auto_renew_if_due(db: Session, *, tenant_id: str, agent: AgentIdentity | None, now: datetime | None = None) -> bool:
    """Renew a desktop MCP connection's owner sign-off in the backend, so nobody has to press Renew.

    Called where the sign-off is checked (MCP session open, every tool call, capability token checks). It renews only a
    connection made by Connect an MCP client (agent_type ``desktop_mcp_connection``), only within the last
    AUTO_RENEW_WINDOW_MINUTES of the sign-off (or after it ran out), and only while every one of these still holds:

    - the administrator who made the connection (the token's issuer) is still an active owner or administrator;
    - the AI system is active;
    - the agent is active, and a capability token and an "mcp" key for it are neither revoked nor expired.

    Each renewal lasts AUTO_RENEW_MINUTES (never past the token or the key) and is written to the audit log as
    ``ai_system.mcp_connection.auto_renewed``. If any condition fails, nothing is renewed and the normal check refuses
    the call: removing the administrator, revoking the key or token, or retiring the AI system stops the connection
    within the hour. Commits when it renews. Never raises.
    """

    if agent is None or agent.agent_type != AGENT_TYPE or agent.status != "active":
        return False
    now = now or datetime.now(timezone.utc)
    expiry = _aware(agent.owner_attestation_expiry)
    if expiry is not None and expiry - now > timedelta(minutes=AUTO_RENEW_WINDOW_MINUTES):
        return False
    try:
        tokens = [
            row
            for row in db.scalars(
                select(CapabilityToken).where(
                    CapabilityToken.tenant_id == tenant_id,
                    CapabilityToken.agent_identity_id == agent.id,
                    CapabilityToken.revoked_at.is_(None),
                )
            ).all()
            if _aware(row.expires_at) and _aware(row.expires_at) > now
        ]
        for token in sorted(tokens, key=lambda row: _aware(row.expires_at), reverse=True):
            if not _vouching_administrator(db, tenant_id=tenant_id, user_id=token.issued_by_user_id):
                continue
            ai_system = db.scalar(select(AISystem).where(AISystem.id == token.ai_system_id, AISystem.tenant_id == tenant_id))
            if ai_system is None or not ai_system_is_active(ai_system):
                continue
            keys = _connection_keys(db, tenant_id=tenant_id, ai_system_id=ai_system.id, agent_id=agent.id, now=now)
            if not keys:
                continue
            token_expiry = _aware(token.expires_at)
            new_expiry = min(now + timedelta(minutes=AUTO_RENEW_MINUTES), token_expiry)
            agent.owner_attested_at = now
            agent.owner_attestation_expiry = new_expiry
            key_users = {key.service_user_id: key for key in keys}
            extended: list[str] = []
            for purpose in db.scalars(
                select(BusinessPurposeSession).where(
                    BusinessPurposeSession.tenant_id == tenant_id,
                    BusinessPurposeSession.user_id.in_(list(key_users)),
                    BusinessPurposeSession.status == "active",
                )
            ).all():
                scope = purpose.approved_scope if isinstance(purpose.approved_scope, dict) else {}
                if str(scope.get("identity_id") or "") != agent.id:
                    continue
                key = key_users[purpose.user_id]
                purpose.expires_at = min(new_expiry, _aware(key.expires_at) or new_expiry)
                extended.append(purpose.id)
            write_audit_log(
                db,
                tenant_id=tenant_id,
                actor_user_id=token.issued_by_user_id,
                actor_type="system",
                action="ai_system.mcp_connection.auto_renewed",
                resource_type="agent_identity",
                resource_id=agent.id,
                payload={
                    "source": "mcp_connection",
                    "ai_system_id": ai_system.id,
                    "agent_id": agent.id,
                    "vouched_by_user_id": token.issued_by_user_id,
                    "capability_token_id": token.id,
                    "owner_attested_at": now.isoformat(),
                    "owner_attestation_expiry": new_expiry.isoformat(),
                    "app_key_prefixes": [key.key_prefix for key in keys],
                    "purpose_session_ids": extended,
                },
            )
            db.commit()
            return True
    except Exception:  # pragma: no cover - a failed renewal must never break the check that called it
        db.rollback()
    return False
