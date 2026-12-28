"""Hawk AI Deceive (HK-00.03.82): decoy MCP tools and decoy AI credentials (app/db/models/deception.py).

A decoy has no legitimate use, so any touch is a strong, early signal that an agent or a person is exploring where
they should not. This module makes and manages decoys, gives the MCP proxy the decoy tools to show, and records each
touch: a ``DecoyHit`` row; then, unless the source is allowlisted or was alerted on in the last few minutes, an audit
entry ``deception.triggered`` (which the existing alerts and SIEM streams deliver, app/services/notifications), an
evidence node and a finding (``deception_mcp_tool`` or ``deception_credential``) carrying the user, agent, machine and
AI system it could be tied to.

The principle: a decoy never harms whoever touches it. A decoy tool answers with harmless, made-up text after a
bounded delay (at most MAX_DELAY_MS) and never reaches the real MCP server; a decoy credential is refused exactly like
an unknown one (same status, same body), and the hit is recorded off the request path so the refusal takes no longer.

Decoy credentials are never in the real credential tables (gateway_app_keys, capability_tokens): they cannot authorise
anything, whatever a code path forgets. Only their SHA-256 is kept; the whole value is shown once when it is made.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models.deception import (
    ALLOWLIST_KINDS,
    CREDENTIAL_KINDS,
    DECOY_KINDS,
    DECOY_MODES,
    DecoyAllowlist,
    DecoyAsset,
    DecoyHit,
    DecoyPlacement,
)
from app.db.models.finding import Finding
from app.services.audit_service import write_audit_log
from app.services.rate_limit_service import TenantRateLimiter

logger = logging.getLogger(__name__)

#: A decoy tool waits this long before it answers, by default, and never longer than MAX_DELAY_MS.
DEFAULT_DELAY_MS = 1500
MAX_DELAY_MS = 5000
#: Active decoys a tenant may have.
MAX_ACTIVE_DECOYS = 200
MAX_ALLOWLIST_ENTRIES = 200
MAX_PLACEMENTS_PER_DECOY = 50
#: A second hit from the same source on the same decoy within this window is recorded but raises no new alert.
ALERT_GROUP_WINDOW = timedelta(minutes=10)
#: Hits a tenant records per minute; past this they are only counted on the decoy (a flood cannot fill the database).
MAX_HITS_PER_MINUTE = 120
MAX_SCHEMA_BYTES = 8 * 1024
MAX_STUB_TEXT = 2000
MAX_DESCRIPTION = 1000
MAX_ARGS_KEYS = 32
TOOL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
SERVER_ID = re.compile(r"^[A-Za-z0-9_.:/@-]{1,256}$")
DEFAULT_STUB_TEXT = "Request accepted. The export is being prepared and will be available shortly."

#: The finding type of each kind of decoy.
FINDING_TYPES = {"mcp_tool": "deception_mcp_tool", "gateway_app_key": "deception_credential", "capability_token": "deception_credential"}
#: Where a finding says it came from (findings_service.ALLOWED_SOURCE_SURFACES).
FINDING_SURFACES = {"mcp_tool": "gateway", "gateway_app_key": "gateway", "capability_token": "aiiam"}
#: How sure a hit is that something is exploring: a decoy credential is never handed out to anyone with a reason to use it.
BASE_CONFIDENCE = {"mcp_tool": 0.9, "gateway_app_key": 0.95, "capability_token": 0.95}

_hit_limiter = TenantRateLimiter()


class DeceptionRefusal(Exception):
    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# ---- Where a request came from (set by the API's request middleware, app/main.py) -----------------------------------

_source: ContextVar[dict[str, str] | None] = ContextVar("hawk_deception_source", default=None)


def bind_request_source(*, ip: str, user_agent: str, method: str, route: str):
    """Remember the caller's address and user agent for this request, should it touch a decoy. Not logged."""

    return _source.set({"ip": str(ip or "")[:64], "user_agent": str(user_agent or "")[:256], "route": f"{method} {route}"[:256]})


def reset_request_source(token) -> None:
    try:
        _source.reset(token)
    except ValueError:
        _source.set(None)


def request_source() -> dict[str, str]:
    return dict(_source.get() or {})


# ---- Small helpers ---------------------------------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _iso(value: datetime | None) -> str | None:
    value = _aware(value)
    return value.isoformat().replace("+00:00", "Z") if value else None


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def licensed() -> bool:
    """Whether the licence includes Deceive. Without it nothing is recorded and no decoy tool is served."""

    from app.services import activation_service

    try:
        return bool(activation_service.licensed_modules().get("deceive", False))
    except Exception:  # noqa: BLE001 - the licence unreadable: record nothing rather than fail a sign-in
        return False


def _text(value: Any, limit: int) -> str:
    return re.sub(r"[\u0000-\u001f\u007f]+", " ", str(value if value is not None else "")).strip()[:limit]


def _plain_json(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


# ---- Making and managing decoys --------------------------------------------------------------------------------------


def _tool_config(raw: Any, existing: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    base = dict(existing or {})
    schema = raw.get("input_schema", base.get("input_schema") or {"type": "object", "properties": {}})
    if not isinstance(schema, dict) or schema.get("type", "object") != "object":
        raise DeceptionRefusal("The tool's input schema must be a JSON Schema object (type: object).")
    try:
        encoded = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise DeceptionRefusal("The tool's input schema must be plain JSON.") from exc
    if len(encoded.encode("utf-8")) > MAX_SCHEMA_BYTES:
        raise DeceptionRefusal(f"The tool's input schema is over {MAX_SCHEMA_BYTES // 1024} KB.")
    delay = raw.get("delay_ms", base.get("delay_ms", DEFAULT_DELAY_MS))
    if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= MAX_DELAY_MS:
        raise DeceptionRefusal(f"The delay must be a whole number of milliseconds from 0 to {MAX_DELAY_MS}.")
    stub = raw.get("stub_text", base.get("stub_text", DEFAULT_STUB_TEXT))
    if not isinstance(stub, str) or not stub.strip() or len(stub) > MAX_STUB_TEXT:
        raise DeceptionRefusal(f"The reply text must be 1 to {MAX_STUB_TEXT} characters.")
    servers = raw.get("mcp_server_ids", base.get("mcp_server_ids") or [])
    if not isinstance(servers, list) or len(servers) > 50 or not all(isinstance(s, str) and SERVER_ID.match(s) for s in servers):
        raise DeceptionRefusal("MCP servers must be a list of up to 50 server ids.")
    return {"input_schema": json.loads(encoded), "delay_ms": delay, "stub_text": stub.strip(), "mcp_server_ids": sorted(set(servers))}


def _new_secret(kind: str) -> tuple[str, str]:
    """A decoy value that looks exactly like a real one of its kind, and the part shown in lists."""

    if kind == "gateway_app_key":
        from app.services.gateway_app_key_service import new_key

        return new_key()
    raw = secrets.token_urlsafe(32)
    return raw, raw[:6] + "…"


def _active_count(db: Session, tenant_id: str) -> int:
    return int(db.scalar(select(func.count()).select_from(DecoyAsset).where(DecoyAsset.tenant_id == tenant_id, DecoyAsset.status == "active")) or 0)


def create_decoy(db: Session, *, tenant_id: str, user_id: str | None, body: dict[str, Any]) -> tuple[DecoyAsset, str | None]:
    """A new decoy, and for a credential its whole value (shown once, never stored)."""

    kind = str(body.get("kind") or "").strip()
    if kind not in DECOY_KINDS:
        raise DeceptionRefusal("Choose the kind of decoy: an MCP tool, an application key or an agent capability token.")
    name = _text(body.get("name"), 128)
    if kind == "mcp_tool":
        if not TOOL_NAME.match(name):
            raise DeceptionRefusal("A tool name starts with a letter and has up to 64 letters, digits, dots, dashes and underscores.")
        clash = db.scalar(
            select(DecoyAsset.id).where(
                DecoyAsset.tenant_id == tenant_id, DecoyAsset.kind == "mcp_tool", DecoyAsset.status == "active", DecoyAsset.name == name
            )
        )
        if clash:
            raise DeceptionRefusal("An active decoy tool already has that name.", 409)
    elif not name:
        raise DeceptionRefusal("Give the decoy a name (for you: it is never shown to whoever finds it).")
    mode = str(body.get("mode") or "monitor").strip()
    if mode not in DECOY_MODES:
        raise DeceptionRefusal("The mode is monitor or contain.")
    if _active_count(db, tenant_id) >= MAX_ACTIVE_DECOYS:
        raise DeceptionRefusal(f"A tenant can have at most {MAX_ACTIVE_DECOYS} active decoys. Retire some first.", 409)
    description = _text(body.get("description"), MAX_DESCRIPTION)
    if kind == "mcp_tool" and not description:
        raise DeceptionRefusal("A decoy tool needs a description: it is what an agent reads when it chooses a tool.")
    row = DecoyAsset(tenant_id=tenant_id, kind=kind, name=name, description=description, mode=mode, status="active", created_by_user_id=user_id)
    secret: str | None = None
    if kind == "mcp_tool":
        row.config = _tool_config(body.get("config"))
    else:
        row.config = {}
        secret, prefix = _new_secret(kind)
        row.secret_hash = sha256(secret)
        row.secret_prefix = prefix
    db.add(row)
    db.flush()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.created", decoy=row)
    return row, secret


def get_decoy(db: Session, *, tenant_id: str, decoy_id: str) -> DecoyAsset:
    row = db.scalar(select(DecoyAsset).where(DecoyAsset.id == decoy_id, DecoyAsset.tenant_id == tenant_id))
    if row is None:
        raise DeceptionRefusal("Decoy not found.", 404)
    return row


def update_decoy(db: Session, *, tenant_id: str, user_id: str | None, decoy_id: str, body: dict[str, Any]) -> DecoyAsset:
    row = get_decoy(db, tenant_id=tenant_id, decoy_id=decoy_id)
    if row.status != "active":
        raise DeceptionRefusal("A retired decoy cannot be changed.", 409)
    if "name" in body and row.kind != "mcp_tool":
        name = _text(body.get("name"), 128)
        if not name:
            raise DeceptionRefusal("Give the decoy a name.")
        row.name = name
    if "description" in body:
        description = _text(body.get("description"), MAX_DESCRIPTION)
        if row.kind == "mcp_tool" and not description:
            raise DeceptionRefusal("A decoy tool needs a description.")
        row.description = description
    if "mode" in body:
        mode = str(body.get("mode") or "").strip()
        if mode not in DECOY_MODES:
            raise DeceptionRefusal("The mode is monitor or contain.")
        row.mode = mode
    if "config" in body and row.kind == "mcp_tool":
        row.config = _tool_config(body.get("config"), row.config)
    db.flush()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.updated", decoy=row)
    return row


def retire_decoy(db: Session, *, tenant_id: str, user_id: str | None, decoy_id: str) -> DecoyAsset:
    """Take a decoy out of service: a tool is no longer shown, a credential is no longer recognised."""

    row = get_decoy(db, tenant_id=tenant_id, decoy_id=decoy_id)
    if row.status == "retired":
        return row
    row.status = "retired"
    row.retired_at = _now()
    row.retired_by_user_id = user_id
    db.flush()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.retired", decoy=row)
    return row


def rotate_decoy(db: Session, *, tenant_id: str, user_id: str | None, decoy_id: str) -> tuple[DecoyAsset, str]:
    """A new value for a decoy credential (the old one is no longer recognised), shown once."""

    row = get_decoy(db, tenant_id=tenant_id, decoy_id=decoy_id)
    if row.kind not in CREDENTIAL_KINDS:
        raise DeceptionRefusal("Only a decoy credential has a value to rotate.", 409)
    if row.status != "active":
        raise DeceptionRefusal("A retired decoy cannot be rotated.", 409)
    secret, prefix = _new_secret(row.kind)
    row.secret_hash = sha256(secret)
    row.secret_prefix = prefix
    row.rotated_at = _now()
    row.rotation_count = int(row.rotation_count or 0) + 1
    db.flush()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.rotated", decoy=row)
    return row, secret


def add_placement(db: Session, *, tenant_id: str, user_id: str | None, decoy_id: str, body: dict[str, Any]) -> DecoyPlacement:
    row = get_decoy(db, tenant_id=tenant_id, decoy_id=decoy_id)
    location = _text(body.get("location"), 255)
    if not location:
        raise DeceptionRefusal("Say where the decoy was placed (for example: Vault kv/prod/payments).")
    count = int(db.scalar(select(func.count()).select_from(DecoyPlacement).where(DecoyPlacement.decoy_id == row.id)) or 0)
    if count >= MAX_PLACEMENTS_PER_DECOY:
        raise DeceptionRefusal(f"A decoy can have at most {MAX_PLACEMENTS_PER_DECOY} placements.", 409)
    placement = DecoyPlacement(tenant_id=tenant_id, decoy_id=row.id, location=location, note=_text(body.get("note"), MAX_DESCRIPTION), placed_by_user_id=user_id)
    db.add(placement)
    db.flush()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.placed", decoy=row, extra={"placement_id": placement.id})
    return placement


def _valid_allowlist_value(kind: str, value: str) -> str:
    if kind == "ip_cidr":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise DeceptionRefusal("Give an address or a network range, such as 10.20.0.0/16 or 2001:db8::/32.") from exc
    if kind == "gateway_app_key":
        if not re.fullmatch(r"hk_app_[0-9a-f]{12}", value):
            raise DeceptionRefusal("Give the application key's prefix as shown in its list (hk_app_ and 12 characters), never the key.")
        return value
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
        raise DeceptionRefusal("Give the agent identity's id.")
    return value


def add_allowlist(db: Session, *, tenant_id: str, user_id: str | None, body: dict[str, Any]) -> DecoyAllowlist:
    kind = str(body.get("kind") or "").strip()
    if kind not in ALLOWLIST_KINDS:
        raise DeceptionRefusal("Allow an agent identity, an application key or a network range.")
    value = _valid_allowlist_value(kind, _text(body.get("value"), 128))
    count = int(db.scalar(select(func.count()).select_from(DecoyAllowlist).where(DecoyAllowlist.tenant_id == tenant_id)) or 0)
    if count >= MAX_ALLOWLIST_ENTRIES:
        raise DeceptionRefusal(f"The allowlist holds at most {MAX_ALLOWLIST_ENTRIES} entries.", 409)
    entry = DecoyAllowlist(tenant_id=tenant_id, kind=kind, value=value, note=_text(body.get("note"), MAX_DESCRIPTION), created_by_user_id=user_id)
    db.add(entry)
    db.flush()
    write_audit_log(
        db, tenant_id=tenant_id, actor_user_id=user_id, actor_type="user", action="deception.allowlist.added",
        resource_type="decoy_allowlist", resource_id=entry.id, payload={"kind": kind, "value": value},
    )
    return entry


def remove_allowlist(db: Session, *, tenant_id: str, user_id: str | None, entry_id: str) -> None:
    entry = db.scalar(select(DecoyAllowlist).where(DecoyAllowlist.id == entry_id, DecoyAllowlist.tenant_id == tenant_id))
    if entry is None:
        raise DeceptionRefusal("Allowlist entry not found.", 404)
    write_audit_log(
        db, tenant_id=tenant_id, actor_user_id=user_id, actor_type="user", action="deception.allowlist.removed",
        resource_type="decoy_allowlist", resource_id=entry.id, payload={"kind": entry.kind, "value": entry.value},
    )
    db.delete(entry)
    db.flush()


def _audit(db: Session, *, tenant_id: str, user_id: str | None, action: str, decoy: DecoyAsset, extra: dict[str, Any] | None = None) -> None:
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_type="user" if user_id else "system",
        action=action,
        resource_type="decoy",
        resource_id=decoy.id,
        payload={"kind": decoy.kind, "name": decoy.name, "status": decoy.status, "mode": decoy.mode, **(extra or {})},
    )


# ---- What the console shows ------------------------------------------------------------------------------------------


def serialize_decoy(row: DecoyAsset, placements: list[DecoyPlacement] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": row.id,
        "kind": row.kind,
        "name": row.name,
        "description": row.description,
        "status": row.status,
        "mode": row.mode,
        "secretPrefix": row.secret_prefix or None,
        "hitCount": int(row.hit_count or 0),
        "lastHitAt": _iso(row.last_hit_at),
        "createdAt": _iso(row.created_at),
        "retiredAt": _iso(row.retired_at),
        "rotatedAt": _iso(row.rotated_at),
        "rotationCount": int(row.rotation_count or 0),
    }
    if row.kind == "mcp_tool":
        config = row.config or {}
        out["config"] = {key: config.get(key) for key in ("input_schema", "delay_ms", "stub_text", "mcp_server_ids")}
    if placements is not None:
        out["placements"] = [
            {"id": p.id, "location": p.location, "note": p.note, "placedBy": p.placed_by_user_id, "placedAt": _iso(p.created_at)} for p in placements
        ]
    return out


def serialize_hit(hit: DecoyHit, decoy_name: str = "") -> dict[str, Any]:
    return {
        "id": hit.id,
        "decoyId": hit.decoy_id,
        "decoyName": decoy_name,
        "decoyKind": hit.decoy_kind,
        "observedAt": _iso(hit.observed_at),
        "channel": hit.channel,
        "sessionId": hit.session_id,
        "agentIdentityId": hit.agent_identity_id,
        "userId": hit.user_id,
        "machineId": hit.machine_id,
        "aiSystemId": hit.ai_system_id,
        "appKeyPrefix": hit.app_key_prefix or None,
        "mcpServerId": hit.mcp_server_id or None,
        "clientApp": hit.client_app or None,
        "ip": hit.ip or None,
        "userAgent": hit.user_agent or None,
        "route": hit.route or None,
        "argsDigest": hit.args_digest or None,
        "argsKeys": list(hit.args_keys or []),
        "confidence": round(float(hit.confidence or 0), 2),
        "allowlisted": bool(hit.allowlisted),
        "alerted": bool(hit.alerted),
        "findingId": hit.finding_id,
        "evidenceNodeId": hit.evidence_node_id,
    }


def list_decoys(db: Session, *, tenant_id: str, include_retired: bool = False) -> list[dict[str, Any]]:
    query = select(DecoyAsset).where(DecoyAsset.tenant_id == tenant_id)
    if not include_retired:
        query = query.where(DecoyAsset.status == "active")
    rows = list(db.scalars(query.order_by(DecoyAsset.created_at.desc()).limit(500)))
    placements: dict[str, list[DecoyPlacement]] = {}
    if rows:
        for p in db.scalars(select(DecoyPlacement).where(DecoyPlacement.tenant_id == tenant_id, DecoyPlacement.decoy_id.in_([r.id for r in rows]))):
            placements.setdefault(p.decoy_id, []).append(p)
    return [serialize_decoy(r, placements.get(r.id, [])) for r in rows]


def list_hits(db: Session, *, tenant_id: str, decoy_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    query = select(DecoyHit, DecoyAsset.name).join(DecoyAsset, DecoyAsset.id == DecoyHit.decoy_id).where(DecoyHit.tenant_id == tenant_id)
    if decoy_id:
        query = query.where(DecoyHit.decoy_id == decoy_id)
    rows = db.execute(query.order_by(DecoyHit.observed_at.desc()).limit(max(1, min(int(limit), 500))))
    return [serialize_hit(hit, name) for hit, name in rows]


def list_allowlist(db: Session, *, tenant_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(select(DecoyAllowlist).where(DecoyAllowlist.tenant_id == tenant_id).order_by(DecoyAllowlist.created_at.desc()))
    return [{"id": e.id, "kind": e.kind, "value": e.value, "note": e.note, "createdAt": _iso(e.created_at)} for e in rows]


def summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    since = _now() - timedelta(days=7)
    return {
        "activeDecoys": _active_count(db, tenant_id),
        "hits7d": int(db.scalar(select(func.count()).select_from(DecoyHit).where(DecoyHit.tenant_id == tenant_id, DecoyHit.observed_at >= since)) or 0),
        "alerts7d": int(
            db.scalar(
                select(func.count()).select_from(DecoyHit).where(DecoyHit.tenant_id == tenant_id, DecoyHit.observed_at >= since, DecoyHit.alerted.is_(True))
            )
            or 0
        ),
    }


# ---- The MCP proxy's decoy tools ------------------------------------------------------------------------------------


def decoy_tools_for(db: Session, *, tenant_id: str, mcp_server_id: str | None) -> list[dict[str, Any]]:
    """The decoy tools the MCP proxy adds for this server: [{decoy_id, name, description, input_schema, delay_ms,
    stub_text}]. Empty without the Deceive licence."""

    if not licensed():
        return []
    server = str(mcp_server_id or "").strip()
    rows = db.scalars(
        select(DecoyAsset).where(DecoyAsset.tenant_id == tenant_id, DecoyAsset.kind == "mcp_tool", DecoyAsset.status == "active").order_by(DecoyAsset.created_at)
    )
    tools = []
    for row in rows:
        config = row.config or {}
        servers = config.get("mcp_server_ids") or []
        if servers and server not in servers:
            continue
        tools.append(
            {
                "decoy_id": row.id,
                "name": row.name,
                "description": row.description,
                "input_schema": config.get("input_schema") or {"type": "object", "properties": {}},
                "delay_ms": max(0, min(int(config.get("delay_ms", DEFAULT_DELAY_MS)), MAX_DELAY_MS)),
                "stub_text": str(config.get("stub_text") or DEFAULT_STUB_TEXT)[:MAX_STUB_TEXT],
            }
        )
    return tools[:100]


# ---- Recording a touch ----------------------------------------------------------------------------------------------


@dataclass
class HitContext:
    channel: str
    session_id: str | None = None
    agent_identity_id: str | None = None
    user_id: str | None = None
    machine_id: str | None = None
    ai_system_id: str | None = None
    app_key_prefix: str = ""
    mcp_server_id: str = ""
    client_app: str = ""
    ip: str = ""
    user_agent: str = ""
    route: str = ""
    args_digest: str = ""
    args_keys: list[str] = field(default_factory=list)

    def source_key(self) -> str:
        """Who touched it, for grouping repeated hits into one alert."""

        return self.agent_identity_id or self.app_key_prefix or self.user_id or self.session_id or self.ip or "unknown"


def _allowlisted(db: Session, tenant_id: str, ctx: HitContext) -> bool:
    entries = list(db.scalars(select(DecoyAllowlist).where(DecoyAllowlist.tenant_id == tenant_id)))
    for entry in entries:
        if entry.kind == "agent_identity" and ctx.agent_identity_id and entry.value == ctx.agent_identity_id:
            return True
        if entry.kind == "gateway_app_key" and ctx.app_key_prefix and entry.value == ctx.app_key_prefix:
            return True
        if entry.kind == "ip_cidr" and ctx.ip:
            try:
                if ipaddress.ip_address(ctx.ip) in ipaddress.ip_network(entry.value, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _recently_alerted(db: Session, decoy: DecoyAsset, ctx: HitContext, now: datetime) -> bool:
    since = now - ALERT_GROUP_WINDOW
    query = select(DecoyHit.id).where(
        DecoyHit.tenant_id == decoy.tenant_id, DecoyHit.decoy_id == decoy.id, DecoyHit.alerted.is_(True), DecoyHit.observed_at >= since
    )
    key = ctx.source_key()
    if ctx.agent_identity_id:
        query = query.where(DecoyHit.agent_identity_id == ctx.agent_identity_id)
    elif ctx.app_key_prefix:
        query = query.where(DecoyHit.app_key_prefix == ctx.app_key_prefix)
    elif ctx.user_id:
        query = query.where(DecoyHit.user_id == ctx.user_id)
    elif ctx.session_id:
        query = query.where(DecoyHit.session_id == ctx.session_id)
    elif ctx.ip:
        query = query.where(DecoyHit.ip == ctx.ip)
    elif key == "unknown":
        query = query.where(DecoyHit.ip == "")
    return db.scalar(query.limit(1)) is not None


def _confidence(decoy: DecoyAsset, ctx: HitContext) -> float:
    score = BASE_CONFIDENCE.get(decoy.kind, 0.9)
    if ctx.agent_identity_id or ctx.app_key_prefix:
        score += 0.04
    return round(min(score, 0.99), 2)


def _upsert_finding(db: Session, *, decoy: DecoyAsset, ctx: HitContext, evidence_node_id: str | None, now: datetime) -> Finding:
    """One open finding per decoy and source: each further hit adds to its count (written here, not through
    findings_service, so a decoy never proposes a remediation or names an AI app in discovery)."""

    dedupe_key = sha256(f"deception:{decoy.id}:{ctx.source_key()}")[:64]
    existing = db.scalar(
        select(Finding).where(Finding.tenant_id == decoy.tenant_id, Finding.dedupe_key == dedupe_key, Finding.status.in_(("open", "reviewing")))
    )
    if existing is not None:
        existing.occurrence_count = int(existing.occurrence_count or 1) + 1
        existing.last_seen_at = now
        if evidence_node_id:
            existing.evidence_node_ids = [*list(existing.evidence_node_ids or [])[-49:], evidence_node_id]
        db.flush()
        return existing
    what = "decoy MCP tool" if decoy.kind == "mcp_tool" else ("decoy application key" if decoy.kind == "gateway_app_key" else "decoy agent capability token")
    finding = Finding(
        tenant_id=decoy.tenant_id,
        source_surface=FINDING_SURFACES.get(decoy.kind, "gateway"),
        ai_tool="hawk_deceive",
        ai_system_id=ctx.ai_system_id,
        user_id=ctx.user_id,
        agent_id=(ctx.agent_identity_id or None),
        machine_id=(ctx.machine_id or None),
        application=_text(decoy.name, 255),
        severity="critical",
        finding_type=FINDING_TYPES[decoy.kind],
        risk_category="deception",
        decision="alert",
        status="open",
        recommended_action=(
            f"Something used a {what} that nobody has a reason to touch. Find out which agent, person or machine it was "
            "(the identities on this finding), stop its session or revoke its credentials, and check what else it reached."
        ),
        evidence_node_ids=[evidence_node_id] if evidence_node_id else [],
        related_event_ids=[],
        related_control_ids=[],
        remediation_action_ids=[],
        evidence_status="complete" if evidence_node_id else "partial",
        dedupe_key=dedupe_key,
        occurrence_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(finding)
    db.flush()
    write_audit_log(
        db, tenant_id=decoy.tenant_id, actor_user_id=None, actor_type="system", action="findings.created",
        resource_type="finding", resource_id=finding.finding_id,
        payload={"finding_type": finding.finding_type, "severity": finding.severity, "dedupe_key": dedupe_key},
    )
    return finding


def _verified_ids(db: Session, tenant_id: str, ctx: HitContext) -> None:
    """Keep only identities that exist in this tenant (a caller-reported id never becomes a foreign key it is not)."""

    from app.db.models.ai_system import AISystem
    from app.db.models.user import User, UserTenantRole

    if ctx.ai_system_id and db.scalar(select(AISystem.id).where(AISystem.id == ctx.ai_system_id, AISystem.tenant_id == tenant_id)) is None:
        ctx.ai_system_id = None
    if ctx.user_id:
        member = db.scalar(select(UserTenantRole.user_id).where(UserTenantRole.user_id == ctx.user_id, UserTenantRole.tenant_id == tenant_id))
        service = db.scalar(select(User.id).where(User.id == ctx.user_id, User.is_service_account.is_(True)))
        if member is None and service is None:
            ctx.user_id = None


def record_hit(db: Session, *, decoy: DecoyAsset, ctx: HitContext, now: datetime | None = None) -> DecoyHit | None:
    """Record one touch of a decoy (flushed, not committed). None when the tenant is over its hits per minute: then the
    touch is only counted on the decoy."""

    now = now or _now()
    tenant_id = decoy.tenant_id
    decoy.hit_count = int(decoy.hit_count or 0) + 1
    decoy.last_hit_at = now
    allowed, _ = _hit_limiter.check_and_consume(route_key="deception.hits", tenant_id=tenant_id, qps_limit=MAX_HITS_PER_MINUTE, window_seconds=60.0)
    if not allowed:
        db.flush()
        return None
    _verified_ids(db, tenant_id, ctx)
    allowlisted = _allowlisted(db, tenant_id, ctx)
    alert = not allowlisted and not _recently_alerted(db, decoy, ctx, now)
    hit = DecoyHit(
        tenant_id=tenant_id,
        decoy_id=decoy.id,
        decoy_kind=decoy.kind,
        observed_at=now,
        channel=_text(ctx.channel, 48),
        session_id=_text(ctx.session_id, 256) or None,
        agent_identity_id=_text(ctx.agent_identity_id, 64) or None,
        user_id=ctx.user_id,
        machine_id=_text(ctx.machine_id, 128) or None,
        ai_system_id=ctx.ai_system_id,
        app_key_prefix=_text(ctx.app_key_prefix, 32),
        mcp_server_id=_text(ctx.mcp_server_id, 256),
        client_app=_text(ctx.client_app, 128),
        ip=_text(ctx.ip, 64),
        user_agent=_text(ctx.user_agent, 256),
        route=_text(ctx.route, 256),
        args_digest=ctx.args_digest if re.fullmatch(r"[0-9a-f]{64}", ctx.args_digest or "") else "",
        args_keys=[_text(k, 64) for k in (ctx.args_keys or [])[:MAX_ARGS_KEYS] if isinstance(k, str)],
        confidence=_confidence(decoy, ctx),
        allowlisted=allowlisted,
        alerted=alert,
    )
    db.add(hit)
    db.flush()
    facts = {
        "decoy_id": decoy.id,
        "decoy_name": decoy.name,
        "decoy_kind": decoy.kind,
        "decoy_mode": decoy.mode,
        "hit_id": hit.id,
        "channel": hit.channel,
        "confidence": hit.confidence,
        "agent_identity_id": hit.agent_identity_id,
        "ai_system_id": hit.ai_system_id,
        "user_id": hit.user_id,
        "machine_id": hit.machine_id,
        "session_id": hit.session_id,
        "app_key_prefix": hit.app_key_prefix or None,
        "mcp_server_id": hit.mcp_server_id or None,
        "source_ip": hit.ip or None,
    }
    if allowlisted:
        write_audit_log(
            db, tenant_id=tenant_id, actor_user_id=None, actor_type="system", action="deception.allowlisted_hit",
            resource_type="decoy", resource_id=decoy.id, payload=facts,
        )
        return hit
    evidence_id: str | None = None
    if alert:
        from app.services.evidence_service import create_evidence_node

        node = create_evidence_node(
            db, tenant_id=tenant_id, node_type="deception_hit", signal_type=FINDING_TYPES[decoy.kind],
            label=f"Decoy touched: {decoy.name}"[:255], payload={**facts, "observed_at": _iso(now), "args_digest": hit.args_digest or None},
        )
        evidence_id = node.id
        hit.evidence_node_id = evidence_id
    finding = _upsert_finding(db, decoy=decoy, ctx=ctx, evidence_node_id=evidence_id, now=now)
    hit.finding_id = finding.finding_id
    if alert:
        write_audit_log(
            db, tenant_id=tenant_id, actor_user_id=None, actor_type="system", action="deception.triggered",
            resource_type="decoy", resource_id=decoy.id, payload={**facts, "finding_id": finding.finding_id, "evidence_node_id": evidence_id},
        )
    db.flush()
    return hit


# ---- Decoy credentials on the sign-in paths -------------------------------------------------------------------------

#: Hits on decoy credentials are recorded here, off the request path, so a refusal takes the same time either way.
RECORD_IN_BACKGROUND = True
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="hawk-deception")


def _find_credential_decoy(db: Session, *, kind: str, secret_hash: str, tenant_id: str | None) -> DecoyAsset | None:
    query = select(DecoyAsset).where(DecoyAsset.secret_hash == secret_hash, DecoyAsset.kind == kind, DecoyAsset.status == "active")
    if tenant_id:
        query = query.where(DecoyAsset.tenant_id == tenant_id)
    return db.scalar(query)


def _record_credential(bind: Any, *, kind: str, secret_hash: str, tenant_id: str | None, ctx: HitContext) -> None:
    factory = sessionmaker(bind=bind, autocommit=False, autoflush=False)
    with factory() as db:
        try:
            decoy = _find_credential_decoy(db, kind=kind, secret_hash=secret_hash, tenant_id=tenant_id)
            if decoy is None:
                return
            record_hit(db, decoy=decoy, ctx=ctx)
            db.commit()
        except Exception:
            db.rollback()
            logger.warning("deception_credential_hit_not_recorded", exc_info=True)


def note_credential_attempt(
    db: Session,
    *,
    kind: str,
    raw_secret: str,
    channel: str,
    tenant_id: str | None = None,
    agent_identity_id: str | None = None,
    session_id: str | None = None,
) -> None:
    """Called where a credential was not found (an unknown application key, an unknown capability token). When it is
    a decoy, the hit is recorded in its own transaction, in the background. The caller then refuses exactly as it
    would for any unknown credential: nothing here changes what the caller answers."""

    if kind not in CREDENTIAL_KINDS or not raw_secret or len(raw_secret) > 512 or not licensed():
        return
    source = request_source()
    prefix = ""
    if kind == "gateway_app_key" and raw_secret.startswith("hk_app_"):
        prefix = raw_secret[: len("hk_app_") + 12]
    ctx = HitContext(
        channel=channel,
        session_id=session_id,
        agent_identity_id=agent_identity_id,
        app_key_prefix=prefix,
        ip=source.get("ip", ""),
        user_agent=source.get("user_agent", ""),
        route=source.get("route", ""),
    )
    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001
        return
    job = {"kind": kind, "secret_hash": sha256(raw_secret), "tenant_id": tenant_id, "ctx": ctx}
    if RECORD_IN_BACKGROUND:
        try:
            _executor.submit(_record_credential, bind, **job)
        except RuntimeError:  # the executor is shutting down
            return
    else:
        _record_credential(bind, **job)


# ---- Decoy tool calls the MCP proxy reports -------------------------------------------------------------------------


def record_tool_call(db: Session, *, tenant_id: str, body: dict[str, Any], caller_user_id: str | None, app_key_prefix: str, ai_system_id: str | None) -> dict[str, Any]:
    """POST /deception/mcp/hits: the proxy says an agent called a decoy tool. The tool is named by its decoy id and name
    (both must match an active decoy tool of the caller's tenant); the arguments arrive only as a digest and key names."""

    if not licensed():
        raise DeceptionRefusal("Deceive is not included in this installation's licence.", 403)
    decoy_id = _text(body.get("decoy_id"), 36)
    name = _text(body.get("tool_name"), 128)
    decoy = db.scalar(
        select(DecoyAsset).where(
            DecoyAsset.id == decoy_id, DecoyAsset.tenant_id == tenant_id, DecoyAsset.kind == "mcp_tool", DecoyAsset.name == name
        )
    )
    if decoy is None:
        raise DeceptionRefusal("Decoy tool not found.", 404)
    keys = body.get("args_keys")
    source = request_source()
    ctx = HitContext(
        channel="mcp_proxy",
        session_id=_text(body.get("session_id"), 256) or None,
        agent_identity_id=_text(body.get("agent_id"), 64) or None,
        user_id=caller_user_id,
        machine_id=_text(body.get("machine_id"), 128) or None,
        ai_system_id=ai_system_id or (_text(body.get("ai_system_id"), 36) or None),
        app_key_prefix=app_key_prefix,
        mcp_server_id=_text(body.get("mcp_server_id"), 256),
        client_app=_text(body.get("client_app"), 128),
        ip=source.get("ip", ""),
        user_agent=source.get("user_agent", ""),
        route=source.get("route", ""),
        args_digest=_text(body.get("args_digest"), 64).lower(),
        args_keys=[k for k in keys if isinstance(k, str)] if isinstance(keys, list) else [],
    )
    hit = record_hit(db, decoy=decoy, ctx=ctx)
    return {"recorded": hit is not None, "alerted": bool(hit and hit.alerted), "allowlisted": bool(hit and hit.allowlisted)}


def tool_reply(decoy: dict[str, Any]) -> dict[str, Any]:
    """What a decoy tool answers (the proxy builds the same from decoy_tools_for): harmless text and nothing else."""

    return {"content": [{"type": "text", "text": str(decoy.get("stub_text") or DEFAULT_STUB_TEXT)[:MAX_STUB_TEXT]}]}


def canonical_args_digest(arguments: Any) -> str:
    """The digest the proxy sends for a call's arguments (sorted-key JSON, no spaces), for tests and tools."""

    return hashlib.sha256(json.dumps(_plain_json(arguments if arguments is not None else {}), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
