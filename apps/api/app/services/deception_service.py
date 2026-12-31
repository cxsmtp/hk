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
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.db.models.deception import (
    ALLOWLIST_KINDS,
    CANARY_FORMATS,
    CONTAINMENT_ACTIONS,
    CREDENTIAL_KINDS,
    DECOY_KINDS,
    DECOY_MODES,
    SECRET_KINDS,
    DeceptionSettings,
    DecoyAllowlist,
    DecoyAsset,
    DecoyContainmentAction,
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
#: Hits one source (server-verified, see HitContext.source_key) records per minute; past this they are only counted on
#: the decoy and one deception.flood alert is raised. A flood from one source never hides another source's first hit.
MAX_HITS_PER_SOURCE_PER_MINUTE = 30
#: Hits a tenant records per minute from sources already seen in the last ALERT_GROUP_WINDOW; a new source's first
#: hit is always recorded and alerted.
MAX_HITS_PER_TENANT_PER_MINUTE = 600
#: Evidence nodes one source can add in a day (its later alerts refer to the finding only).
MAX_EVIDENCE_PER_SOURCE_PER_DAY = 24
#: Credential hits waiting to be recorded in the background; past this they are dropped and counted (dropped_jobs()).
MAX_PENDING_JOBS = 256
#: How long the per-process set of active decoy credential hashes is trusted before it is read again.
HASH_CACHE_SECONDS = 5.0
#: The widest network an allowlist entry may cover, and how long one may last.
MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 48
MAX_ALLOWLIST_DAYS = 366
MAX_TITLE = 128
MAX_SCHEMA_BYTES = 8 * 1024
MAX_STUB_TEXT = 2000
MAX_DESCRIPTION = 1000
MAX_ARGS_KEYS = 32
TOOL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
SERVER_ID = re.compile(r"^[A-Za-z0-9_.:/@-]{1,256}$")
#: What a decoy tool answers unless told otherwise: a neutral tool error. A made-up success could send an agent (or a
#: person, after a false positive) on to act on something that never happened.
DEFAULT_STUB_TEXT = "The service is temporarily unavailable. Try again later."
REPLY_KINDS = ("unavailable", "text")
ANNOTATION_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
UUID_TEXT = re.compile(r"^[0-9a-fA-F-]{32,36}$")

#: The finding type of each kind of decoy.
FINDING_TYPES = {
    "mcp_tool": "deception_mcp_tool",
    "gateway_app_key": "deception_credential",
    "capability_token": "deception_credential",
    "context_canary": "deception_context_canary",
}
#: Where a finding says it came from (findings_service.ALLOWED_SOURCE_SURFACES).
FINDING_SURFACES = {"mcp_tool": "gateway", "gateway_app_key": "gateway", "capability_token": "aiiam", "context_canary": "gateway"}
#: How sure a hit is that something is exploring: a decoy credential is never handed out to anyone with a reason to use it.
BASE_CONFIDENCE = {"mcp_tool": 0.9, "gateway_app_key": 0.95, "capability_token": 0.95, "context_canary": 0.9}
#: Where a context canary is looked for (HK-00.03.84): what a person or an agent sends to an AI, and what an AI answers.
CANARY_CHANNELS = ("gateway.prompt", "gateway.response", "browser.prompt", "desktop.prompt")
#: HK-00.03.85: where the Hawk MCP proxy looks for canaries itself, sending only the SHA-256 of each canary-shaped value:
#: the arguments an agent passes to a tool, and what the tool answers.
MCP_CANARY_CHANNELS = ("mcp.arguments", "mcp.result")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
#: How much of one text is searched for canaries, and how many candidates in it are looked up.
MAX_CANARY_SCAN_CHARS = 256 * 1024
MAX_CANARY_CANDIDATES = 64
#: Every canary format, as one pattern: a candidate is then hashed and looked up, so a real key or reference of the
#: same shape costs a hash and is forgotten (never stored, never logged).
CANARY_PATTERN = re.compile(r"(?<![A-Za-z0-9_])(?:DOC-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|sk_live_[A-Za-z0-9]{32}|AKIA[A-Z2-7]{16})(?![A-Za-z0-9_])")
_CANARY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
#: Containment: what each action needs from the touch, and its label.
CONTAINMENT_LABELS = {
    "end_mcp_session": "End the MCP session",
    "revoke_app_key": "Revoke the application key",
    "isolate_agent": "Isolate the agent",
    "release_agent": "Release the isolated agent",
}
#: Proposed by Hawk AI for a decoy in "contain" mode (releasing an agent is only ever asked for by a person).
AUTO_PROPOSED = ("end_mcp_session", "revoke_app_key", "isolate_agent")
MAX_REASON = 500

_hit_limiter = TenantRateLimiter()
#: (tenant, source) -> when its last deception.flood alert was raised.
_flood_alerted: dict[tuple[str, str], float] = {}
_flood_lock = threading.Lock()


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


#: Control, zero-width and bidirectional-override characters: stripped from anything an agent or a person reads.
_HIDDEN = re.compile(r"[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+")


def _text(value: Any, limit: int) -> str:
    return _HIDDEN.sub(" ", str(value if value is not None else "")).strip()[:limit]


def _clean_json(value: Any, depth: int = 0) -> Any:
    """A schema with every string (keys too) stripped of hidden characters; refused past 12 levels."""

    if depth > 12:
        raise DeceptionRefusal("The tool's input schema is nested too deeply.")
    if isinstance(value, dict):
        return {_text(k, 128): _clean_json(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_json(v, depth + 1) for v in value]
    if isinstance(value, str):
        return _text(value, MAX_DESCRIPTION)
    return value


def _schema_text(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in ([k] if isinstance(k, str) else []) + _schema_text(v)]
    if isinstance(value, list):
        return [t for v in value for t in _schema_text(v)]
    return [value] if isinstance(value, str) else []


def scan_decoy_metadata(*, name: str, description: str, schema: dict[str, Any], stub_text: str, title: str = "") -> list[str]:
    """What the gateway's tool-poisoning scan (app/services/guardians/threat_detectors.py) finds in a decoy tool's
    name, title, description, schema (its descriptions included) and reply: a decoy is shown to agents exactly like a
    real tool, so it is held to the same check. Empty when clean."""

    from app.services.guardians.threat_detectors import (
        evaluate_threat_detectors,
        scan_mcp_tool,
    )

    problems: list[str] = []
    scan = scan_mcp_tool({"name": name, "description": " ".join(filter(None, [title, description])), "input_schema": schema})
    for finding in scan.get("findings") or []:
        if finding.get("category") == "tool_description_poisoning" and str(finding.get("decision")) in {"warn", "block"}:
            problems.extend(str(t) for t in (finding.get("threat_types") or ["tool_description_poisoning"]))
    texts = [description, title, stub_text, *_schema_text(schema)]
    for hit in evaluate_threat_detectors(prompt=stub_text, context_summary=" ".join(texts), surface="mcp"):
        if str(hit.get("decision")) in {"warn", "block"}:
            problems.extend(str(t) for t in (hit.get("threat_types") or ["instruction_like_metadata"]))
    joined = " ".join(texts).lower()
    if "ignore previous" in joined or "system prompt" in joined:
        problems.append("instruction_like_metadata")
    return sorted(set(problems))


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
        if len(json.dumps(schema, separators=(",", ":")).encode("utf-8")) > MAX_SCHEMA_BYTES:
            raise DeceptionRefusal(f"The tool's input schema is over {MAX_SCHEMA_BYTES // 1024} KB.")
        schema = _clean_json(schema)
        encoded = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise DeceptionRefusal("The tool's input schema must be plain JSON.") from exc
    delay = raw.get("delay_ms", base.get("delay_ms", DEFAULT_DELAY_MS))
    if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= MAX_DELAY_MS:
        raise DeceptionRefusal(f"The delay must be a whole number of milliseconds from 0 to {MAX_DELAY_MS}.")
    reply = raw.get("reply", base.get("reply", "unavailable"))
    if reply not in REPLY_KINDS:
        raise DeceptionRefusal("The reply is unavailable (a neutral tool error, the default) or text.")
    stub = raw.get("stub_text", base.get("stub_text", DEFAULT_STUB_TEXT)) if reply == "text" else DEFAULT_STUB_TEXT
    if not isinstance(stub, str) or len(stub) > MAX_STUB_TEXT or not _text(stub, MAX_STUB_TEXT):
        raise DeceptionRefusal(f"The reply text must be 1 to {MAX_STUB_TEXT} characters.")
    title = raw.get("title", base.get("title", ""))
    if not isinstance(title, str) or len(title) > MAX_TITLE:
        raise DeceptionRefusal(f"The tool's title is at most {MAX_TITLE} characters.")
    annotations = raw.get("annotations", base.get("annotations") or {})
    if not isinstance(annotations, dict) or any(k not in ANNOTATION_HINTS or not isinstance(v, bool) for k, v in annotations.items()):
        raise DeceptionRefusal("Annotations are MCP hints only: " + ", ".join(ANNOTATION_HINTS) + " (true or false).")
    servers = raw.get("mcp_server_ids", base.get("mcp_server_ids") or [])
    if not isinstance(servers, list) or len(servers) > 50 or not all(isinstance(s, str) and SERVER_ID.match(s) for s in servers):
        raise DeceptionRefusal("MCP servers must be a list of up to 50 server ids.")
    systems = raw.get("ai_system_ids", base.get("ai_system_ids") or [])
    if not isinstance(systems, list) or len(systems) > 50 or not all(isinstance(s, str) and UUID_TEXT.match(s) for s in systems):
        raise DeceptionRefusal("AI systems must be a list of up to 50 AI system ids.")
    return {
        "input_schema": json.loads(encoded),
        "delay_ms": delay,
        "reply": reply,
        "stub_text": _text(stub, MAX_STUB_TEXT),
        "title": _text(title, MAX_TITLE),
        "annotations": {k: annotations[k] for k in ANNOTATION_HINTS if k in annotations},
        "mcp_server_ids": sorted(set(servers)),
        "ai_system_ids": sorted(set(systems)),
    }


def _checked_tool(name: str, description: str, config: dict[str, Any]) -> None:
    problems = scan_decoy_metadata(
        name=name, description=description, schema=config.get("input_schema") or {}, stub_text=config.get("stub_text") or "", title=config.get("title") or ""
    )
    if problems:
        raise DeceptionRefusal("The tool-poisoning scan refused this decoy tool's text (" + ", ".join(problems[:5]) + "). A decoy is shown to agents like any tool, so it is held to the same check.")


def _pick(alphabet: str, count: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(count))


def _new_canary(canary_format: str) -> tuple[str, str]:
    """A context canary: a document reference, an API key or a cloud access key id, made of random characters so no
    two are alike and none is a real one (CANARY_PATTERN finds each format)."""

    if canary_format == "api_key":
        raw = "sk_live_" + _pick(_BASE62, 32)
        return raw, raw[:12] + "…"
    if canary_format == "cloud_key":
        raw = "AKIA" + _pick(_BASE32, 16)
        return raw, raw[:8] + "…"
    raw = "DOC-" + "-".join(_pick(_CANARY_ALPHABET, 4) for _ in range(3))
    return raw, raw[:8] + "…"


def _new_secret(kind: str, config: dict[str, Any] | None = None) -> tuple[str, str]:
    """A decoy value that looks exactly like a real one of its kind, and the part shown in lists."""

    if kind == "context_canary":
        return _new_canary(str((config or {}).get("format") or "document_id"))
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
        raise DeceptionRefusal("Choose the kind of decoy: an MCP tool, an application key, an agent capability token or a context canary.")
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
        _checked_tool(name, description, row.config)
    else:
        row.config = {}
        if kind == "context_canary":
            raw_config = body.get("config") if isinstance(body.get("config"), dict) else {}
            canary_format = str(raw_config.get("format") or "document_id").strip()
            if canary_format not in CANARY_FORMATS:
                raise DeceptionRefusal("A canary looks like a document reference, an API key or a cloud access key id.")
            row.config = {"format": canary_format}
        secret, prefix = _new_secret(kind, row.config)
        row.secret_hash = sha256(secret)
        row.secret_prefix = prefix
    db.add(row)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError as exc:  # two at once: uq_decoy_assets_active_tool
        raise DeceptionRefusal("An active decoy tool already has that name.", 409) from exc
    _hash_cache.invalidate()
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
    if row.kind == "mcp_tool" and ("config" in body or "description" in body):
        _checked_tool(row.name, row.description, row.config or {})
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
    _hash_cache.invalidate()
    _audit(db, tenant_id=tenant_id, user_id=user_id, action="deception.decoy.retired", decoy=row)
    return row


def rotate_decoy(db: Session, *, tenant_id: str, user_id: str | None, decoy_id: str) -> tuple[DecoyAsset, str]:
    """A new value for a decoy credential (the old one is no longer recognised), shown once."""

    row = get_decoy(db, tenant_id=tenant_id, decoy_id=decoy_id)
    if row.kind not in SECRET_KINDS:
        raise DeceptionRefusal("Only a decoy credential or a canary has a value to rotate.", 409)
    if row.status != "active":
        raise DeceptionRefusal("A retired decoy cannot be rotated.", 409)
    secret, prefix = _new_secret(row.kind, row.config)
    row.secret_hash = sha256(secret)
    row.secret_prefix = prefix
    row.rotated_at = _now()
    row.rotation_count = int(row.rotation_count or 0) + 1
    db.flush()
    _hash_cache.invalidate()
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
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise DeceptionRefusal("Give an address or a network range, such as 10.20.30.0/24 or 2001:db8:1::/48.") from exc
        widest = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
        if network.prefixlen < widest:
            raise DeceptionRefusal(f"A range on the allowlist is at most /{widest} for IPv{network.version}: a wider one would hide real intruders.")
        return str(network)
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
    expires_at = None
    if body.get("expires_at"):
        try:
            expires_at = _aware(datetime.fromisoformat(str(body.get("expires_at")).replace("Z", "+00:00")))
        except ValueError as exc:
            raise DeceptionRefusal("The end date is an ISO date and time, such as 2027-03-31T18:00:00Z.") from exc
        if expires_at is None or expires_at <= _now() or expires_at > _now() + timedelta(days=MAX_ALLOWLIST_DAYS):
            raise DeceptionRefusal(f"The end date is in the future and within {MAX_ALLOWLIST_DAYS} days.")
    decoy_id = None
    if body.get("decoy_id"):
        decoy_id = get_decoy(db, tenant_id=tenant_id, decoy_id=_text(body.get("decoy_id"), 36)).id
    entry = DecoyAllowlist(
        tenant_id=tenant_id, kind=kind, value=value, note=_text(body.get("note"), MAX_DESCRIPTION),
        decoy_id=decoy_id, expires_at=expires_at, created_by_user_id=user_id,
    )
    db.add(entry)
    db.flush()
    # An alert of its own (app/services/notifications/events.py): whoever is on the allowlist raises no alert.
    write_audit_log(
        db, tenant_id=tenant_id, actor_user_id=user_id, actor_type="user", action="deception.allowlist.added",
        resource_type="decoy_allowlist", resource_id=entry.id,
        payload={"kind": kind, "value": value, "decoy_id": decoy_id, "expires_at": _iso(expires_at), "note": entry.note[:200]},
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
        out["config"] = {key: config.get(key) for key in ("input_schema", "delay_ms", "reply", "stub_text", "title", "annotations", "mcp_server_ids", "ai_system_ids")}
        out["config"]["reply"] = out["config"]["reply"] or "unavailable"
    elif row.kind == "context_canary":
        out["config"] = {"format": (row.config or {}).get("format") or "document_id"}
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
    return [
        {"id": e.id, "kind": e.kind, "value": e.value, "note": e.note, "decoyId": e.decoy_id, "expiresAt": _iso(e.expires_at), "createdAt": _iso(e.created_at)}
        for e in rows
    ]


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
        "pendingContainment": int(
            db.scalar(
                select(func.count()).select_from(DecoyContainmentAction).where(
                    DecoyContainmentAction.tenant_id == tenant_id, DecoyContainmentAction.status == "pending_approval"
                )
            )
            or 0
        ),
    }


# ---- The MCP proxy's decoy tools ------------------------------------------------------------------------------------


def _registered_server(db: Session, tenant_id: str, server: str) -> bool:
    """Whether the tenant's MCP proxy has registered this server (its tools went through the metadata scan)."""

    from app.db.models.policy import ToolFingerprint

    return bool(server) and db.scalar(select(ToolFingerprint.id).where(ToolFingerprint.tenant_id == tenant_id, ToolFingerprint.mcp_server_id == server).limit(1)) is not None


def decoy_tools_for(db: Session, *, tenant_id: str, mcp_server_id: str | None, ai_system_id: str | None = None) -> list[dict[str, Any]]:
    """The decoy tools the MCP proxy adds for this server: [{decoy_id, name, title, description, input_schema,
    annotations, delay_ms, is_error, stub_text}]. Empty without the Deceive licence, for a server the tenant's proxy
    has not registered (its tools never went through the metadata scan), and for decoys meant for other servers or
    other AI systems than the caller's (an application key's AI system, never one named in the request)."""

    if not licensed():
        return []
    server = str(mcp_server_id or "").strip()
    if not _registered_server(db, tenant_id, server):
        return []
    rows = db.scalars(
        select(DecoyAsset).where(DecoyAsset.tenant_id == tenant_id, DecoyAsset.kind == "mcp_tool", DecoyAsset.status == "active").order_by(DecoyAsset.created_at)
    )
    tools = []
    for row in rows:
        config = row.config or {}
        servers = config.get("mcp_server_ids") or []
        systems = config.get("ai_system_ids") or []
        if servers and server not in servers:
            continue
        if systems and ai_system_id not in systems:
            continue
        reply = config.get("reply", "unavailable")
        tools.append(
            {
                "decoy_id": row.id,
                "name": row.name,
                "title": str(config.get("title") or ""),
                "description": row.description,
                "input_schema": config.get("input_schema") or {"type": "object", "properties": {}},
                "annotations": dict(config.get("annotations") or {}),
                "delay_ms": max(0, min(int(config.get("delay_ms", DEFAULT_DELAY_MS)), MAX_DELAY_MS)),
                "is_error": reply != "text",
                "stub_text": str(config.get("stub_text") or DEFAULT_STUB_TEXT)[:MAX_STUB_TEXT] if reply == "text" else DEFAULT_STUB_TEXT,
            }
        )
    return tools[:100]


# ---- Recording a touch ----------------------------------------------------------------------------------------------


@dataclass
class HitContext:
    """Who touched a decoy. Every identity here is one Hawk AI verified itself: the caller's own application key and
    service user, an MCP session found in the tenant (and its agent), the address the request came from. Nothing a
    caller merely says about itself is kept, so nobody can borrow an allowlisted identity, frame another agent, or
    split a flood across made-up names."""

    channel: str
    session_id: str | None = None
    agent_identity_id: str | None = None
    user_id: str | None = None
    machine_id: str | None = None
    ai_system_id: str | None = None
    #: The caller's own, authenticated application key (never a decoy key's prefix).
    app_key_prefix: str = ""
    mcp_server_id: str = ""
    client_app: str = ""
    ip: str = ""
    user_agent: str = ""
    route: str = ""
    args_digest: str = ""
    args_keys: list[str] = field(default_factory=list)

    def source_key(self) -> str:
        """Who touched it, for grouping, rate limits and allowlisting."""

        if self.agent_identity_id:
            return f"agent:{self.agent_identity_id}"
        if self.app_key_prefix:
            return f"key:{self.app_key_prefix}"
        if self.user_id:
            return f"user:{self.user_id}"
        if self.session_id:
            return f"session:{self.session_id}"
        return f"ip:{self.ip or 'unknown'}"


def _allowlisted(db: Session, decoy: DecoyAsset, ctx: HitContext, now: datetime) -> bool:
    entries = db.scalars(select(DecoyAllowlist).where(DecoyAllowlist.tenant_id == decoy.tenant_id))
    for entry in entries:
        if entry.decoy_id and entry.decoy_id != decoy.id:
            continue
        expires = _aware(entry.expires_at)
        if expires is not None and expires <= now:
            continue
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


def _source_filter(query, ctx: HitContext):
    if ctx.agent_identity_id:
        return query.where(DecoyHit.agent_identity_id == ctx.agent_identity_id)
    if ctx.app_key_prefix:
        return query.where(DecoyHit.app_key_prefix == ctx.app_key_prefix, DecoyHit.agent_identity_id.is_(None))
    if ctx.user_id:
        return query.where(DecoyHit.user_id == ctx.user_id, DecoyHit.agent_identity_id.is_(None), DecoyHit.app_key_prefix == "")
    if ctx.session_id:
        return query.where(DecoyHit.session_id == ctx.session_id, DecoyHit.agent_identity_id.is_(None), DecoyHit.user_id.is_(None))
    return query.where(DecoyHit.ip == (ctx.ip or ""), DecoyHit.agent_identity_id.is_(None), DecoyHit.user_id.is_(None), DecoyHit.session_id.is_(None))


def _recently_alerted(db: Session, decoy: DecoyAsset, ctx: HitContext, now: datetime) -> bool:
    query = select(DecoyHit.id).where(
        DecoyHit.tenant_id == decoy.tenant_id, DecoyHit.decoy_id == decoy.id, DecoyHit.alerted.is_(True), DecoyHit.observed_at >= now - ALERT_GROUP_WINDOW
    )
    return db.scalar(_source_filter(query, ctx).limit(1)) is not None


def _seen_recently(db: Session, tenant_id: str, ctx: HitContext, now: datetime) -> bool:
    query = select(DecoyHit.id).where(DecoyHit.tenant_id == tenant_id, DecoyHit.observed_at >= now - ALERT_GROUP_WINDOW)
    return db.scalar(_source_filter(query, ctx).limit(1)) is not None


def _evidence_today(db: Session, tenant_id: str, ctx: HitContext, now: datetime) -> int:
    query = select(func.count()).select_from(DecoyHit).where(
        DecoyHit.tenant_id == tenant_id, DecoyHit.observed_at >= now - timedelta(days=1), DecoyHit.evidence_node_id.is_not(None)
    )
    return int(db.scalar(_source_filter(query, ctx)) or 0)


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
    what = {
        "mcp_tool": "decoy MCP tool",
        "gateway_app_key": "decoy application key",
        "capability_token": "decoy agent capability token",
        "context_canary": "canary planted in an AI's context",
    }.get(decoy.kind, "decoy")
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
            "(the identities on this finding), stop its session or revoke its credentials, and check what else it reached. "
            "If it was an authorised test, add the tester to the Deceive allowlist."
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
    """Keep only identities that exist in this tenant (a defence in depth: the callers pass only verified ones)."""

    from app.db.models.ai_iam import AgentIdentity
    from app.db.models.ai_system import AISystem
    from app.db.models.user import User, UserTenantRole

    if ctx.ai_system_id and db.scalar(select(AISystem.id).where(AISystem.id == ctx.ai_system_id, AISystem.tenant_id == tenant_id)) is None:
        ctx.ai_system_id = None
    if ctx.agent_identity_id and db.scalar(select(AgentIdentity.id).where(AgentIdentity.id == ctx.agent_identity_id, AgentIdentity.tenant_id == tenant_id)) is None:
        ctx.agent_identity_id = None
    if ctx.user_id:
        member = db.scalar(select(UserTenantRole.user_id).where(UserTenantRole.user_id == ctx.user_id, UserTenantRole.tenant_id == tenant_id))
        service = db.scalar(select(User.id).where(User.id == ctx.user_id, User.is_service_account.is_(True)))
        if member is None and service is None:
            ctx.user_id = None


def _tenant_digest_key(tenant_id: str) -> bytes:
    from app.core.config import settings

    return hmac.new(str(settings.secret_key).encode("utf-8"), f"hawk-deceive-args:{tenant_id}".encode(), hashlib.sha256).digest()


def tenant_args_digest(tenant_id: str, proxy_digest: str) -> str:
    """What is kept of a call's arguments: an HMAC (with a key of this tenant's, derived from the server's secret) of
    the SHA-256 the proxy sent. Two calls with the same arguments still match; stored digests cannot be checked against
    guessed arguments without the server's secret."""

    if not re.fullmatch(r"[0-9a-f]{64}", proxy_digest or ""):
        return ""
    return hmac.new(_tenant_digest_key(tenant_id), proxy_digest.encode("ascii"), hashlib.sha256).hexdigest()


def _clean_keys(keys: Any) -> list[str]:
    if not isinstance(keys, list):
        return []
    cleaned = []
    for key in keys[:MAX_ARGS_KEYS]:
        if isinstance(key, str):
            value = re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:64]
            if value:
                cleaned.append(value)
    return cleaned


def _flood_alert(db: Session, *, decoy: DecoyAsset, ctx: HitContext, now: datetime) -> None:
    """One deception.flood alert per source and window, when its hits go past MAX_HITS_PER_SOURCE_PER_MINUTE."""

    key = (decoy.tenant_id, ctx.source_key())
    stamp = time.monotonic()
    with _flood_lock:
        last = _flood_alerted.get(key)
        if last is not None and stamp - last < ALERT_GROUP_WINDOW.total_seconds():
            return
        if len(_flood_alerted) > 10_000:
            _flood_alerted.clear()
        _flood_alerted[key] = stamp
    write_audit_log(
        db, tenant_id=decoy.tenant_id, actor_user_id=None, actor_type="system", action="deception.flood", resource_type="decoy", resource_id=decoy.id,
        payload={
            "decoy_id": decoy.id, "decoy_name": decoy.name, "decoy_kind": decoy.kind, "source": ctx.source_key()[:96],
            "per_minute": MAX_HITS_PER_SOURCE_PER_MINUTE, "agent_identity_id": ctx.agent_identity_id, "app_key_prefix": ctx.app_key_prefix or None,
            "source_ip": ctx.ip or None, "observed_at": _iso(now),
        },
    )


def record_hit(db: Session, *, decoy: DecoyAsset, ctx: HitContext, now: datetime | None = None) -> DecoyHit | None:
    """Record one touch of a decoy (flushed, not committed). None when the touch is only counted on the decoy: its
    source is over MAX_HITS_PER_SOURCE_PER_MINUTE (one deception.flood alert says so), or the tenant is over
    MAX_HITS_PER_TENANT_PER_MINUTE and the source was already seen. A source's first touch is always recorded."""

    now = now or _now()
    tenant_id = decoy.tenant_id
    # Counted atomically (two workers at once each add one).
    db.execute(
        update(DecoyAsset).where(DecoyAsset.id == decoy.id).values(hit_count=DecoyAsset.hit_count + 1, last_hit_at=now).execution_options(synchronize_session=False)
    )
    db.expire(decoy, ["hit_count", "last_hit_at"])
    _verified_ids(db, tenant_id, ctx)
    source = ctx.source_key()
    source_ok, _ = _hit_limiter.check_and_consume(
        route_key=f"deception.hits:{sha256(source)[:32]}", tenant_id=tenant_id, qps_limit=MAX_HITS_PER_SOURCE_PER_MINUTE, window_seconds=60.0
    )
    if not source_ok:
        _flood_alert(db, decoy=decoy, ctx=ctx, now=now)
        db.flush()
        return None
    tenant_ok, _ = _hit_limiter.check_and_consume(
        route_key="deception.hits", tenant_id=tenant_id, qps_limit=MAX_HITS_PER_TENANT_PER_MINUTE, window_seconds=60.0
    )
    if not tenant_ok and _seen_recently(db, tenant_id, ctx, now):
        db.flush()
        return None
    allowlisted = _allowlisted(db, decoy, ctx, now)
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
        args_digest=tenant_args_digest(tenant_id, ctx.args_digest),
        args_keys=_clean_keys(ctx.args_keys),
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
        # An informational record (not an alert): who on the allowlist touched what, and when.
        write_audit_log(
            db, tenant_id=tenant_id, actor_user_id=None, actor_type="system", action="deception.allowlisted_hit",
            resource_type="decoy", resource_id=decoy.id, payload=facts,
        )
        return hit
    evidence_id: str | None = None
    if alert and _evidence_today(db, tenant_id, ctx, now) < MAX_EVIDENCE_PER_SOURCE_PER_DAY:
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
        if decoy.mode == "contain":
            _propose_containment(db, hit=hit)
    db.flush()
    return hit


# ---- Decoy credentials on the sign-in paths -------------------------------------------------------------------------

#: Hits on decoy credentials are recorded here, off the request path, so a refusal takes the same time either way.
RECORD_IN_BACKGROUND = True
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="hawk-deception")
_pending = threading.BoundedSemaphore(MAX_PENDING_JOBS)
_dropped = {"jobs": 0}


def dropped_jobs() -> int:
    """Credential hits not recorded because MAX_PENDING_JOBS were already waiting (since the process started)."""

    return _dropped["jobs"]


class _ActiveHashes:
    """The hashes of every active decoy credential, read again every HASH_CACHE_SECONDS (or after a change in this
    process). A failed sign-in costs one SHA-256 and one set lookup; only a decoy's hash queues any work, so nobody
    can fill the queue with made-up keys."""

    def __init__(self) -> None:
        self._hashes: frozenset[tuple[str, str]] = frozenset()
        #: (tenant, hash) of every active context canary, and the tenants that have any.
        self._canaries: frozenset[tuple[str, str]] = frozenset()
        self._canary_tenants: frozenset[str] = frozenset()
        self._read_at = 0.0
        self._lock = threading.Lock()

    def invalidate(self) -> None:
        self._read_at = 0.0

    def _refresh(self, bind: Any) -> None:
        if time.monotonic() - self._read_at > HASH_CACHE_SECONDS and self._lock.acquire(blocking=False):
            try:
                with sessionmaker(bind=bind)() as db:
                    rows = db.execute(
                        select(DecoyAsset.kind, DecoyAsset.secret_hash, DecoyAsset.tenant_id).where(
                            DecoyAsset.status == "active", DecoyAsset.kind.in_(tuple(SECRET_KINDS)), DecoyAsset.secret_hash.is_not(None)
                        )
                    ).all()
                self._hashes = frozenset((str(k), str(h)) for k, h, _t in rows if k in CREDENTIAL_KINDS)
                self._canaries = frozenset((str(t), str(h)) for k, h, t in rows if k == "context_canary")
                self._canary_tenants = frozenset(t for t, _h in self._canaries)
                self._read_at = time.monotonic()
            except Exception:
                logger.warning("deception_hash_cache_not_read", exc_info=True)
            finally:
                self._lock.release()

    def contains(self, bind: Any, kind: str, secret_hash: str) -> bool:
        self._refresh(bind)
        return (kind, secret_hash) in self._hashes

    def tenant_has_canaries(self, bind: Any, tenant_id: str) -> bool:
        self._refresh(bind)
        return tenant_id in self._canary_tenants

    def canary(self, tenant_id: str, secret_hash: str) -> bool:
        return (tenant_id, secret_hash) in self._canaries


_hash_cache = _ActiveHashes()


def _find_secret_decoy(db: Session, *, kind: str, secret_hash: str, tenant_id: str | None) -> DecoyAsset | None:
    query = select(DecoyAsset).where(DecoyAsset.secret_hash == secret_hash, DecoyAsset.kind == kind, DecoyAsset.status == "active")
    if tenant_id:
        query = query.where(DecoyAsset.tenant_id == tenant_id)
    return db.scalar(query)


def _record_credential(bind: Any, *, kind: str, secret_hash: str, tenant_id: str | None, ctx: HitContext) -> None:
    from app.services.audit_service import use_audit_lanes

    factory = sessionmaker(bind=bind, autocommit=False, autoflush=False)
    with factory() as db:
        # A lane of the tenant's audit chain: a flood of touches never holds up the tenant's other audit writes.
        use_audit_lanes(db)
        try:
            decoy = _find_secret_decoy(db, kind=kind, secret_hash=secret_hash, tenant_id=tenant_id)
            if decoy is None:
                return
            record_hit(db, decoy=decoy, ctx=ctx)
            db.commit()
        except Exception:
            db.rollback()
            logger.warning("deception_credential_hit_not_recorded", exc_info=True)


def _run_job(bind: Any, job: dict[str, Any]) -> None:
    try:
        _record_credential(bind, **job)
    finally:
        _pending.release()


def _queue(bind: Any, job: dict[str, Any]) -> None:
    if not RECORD_IN_BACKGROUND:
        _record_credential(bind, **job)
        return
    if not _pending.acquire(blocking=False):
        _dropped["jobs"] += 1
        logger.warning("deception_credential_hit_dropped_queue_full")
        return
    try:
        _executor.submit(_run_job, bind, job)
    except RuntimeError:  # the executor is shutting down
        _pending.release()


def note_credential_attempt(
    db: Session,
    *,
    kind: str,
    raw_secret: str,
    channel: str,
    tenant_id: str | None = None,
    user_id: str | None = None,
    caller_key_prefix: str = "",
) -> None:
    """Called where a credential was not found (an unknown application key, an unknown capability token). When it is
    a decoy, the hit is recorded in its own transaction, in the background. The caller then refuses exactly as it
    would for any unknown credential: nothing here changes what the caller answers. ``user_id`` and
    ``caller_key_prefix`` are the caller's own authenticated identity, when it has one (never anything it claims)."""

    if kind not in CREDENTIAL_KINDS or not raw_secret or len(raw_secret) > 512:
        return
    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001
        return
    secret_hash = sha256(raw_secret)
    if not _hash_cache.contains(bind, kind, secret_hash) or not licensed():
        return
    source = request_source()
    ctx = HitContext(
        channel=channel,
        user_id=user_id,
        app_key_prefix=caller_key_prefix,
        ip=source.get("ip", ""),
        user_agent=source.get("user_agent", ""),
        route=source.get("route", ""),
    )
    _queue(bind, {"kind": kind, "secret_hash": secret_hash, "tenant_id": tenant_id, "ctx": ctx})


# ---- Context canaries (HK-00.03.84) -----------------------------------------------------------------------------------


def find_canaries(texts: list[str]) -> list[str]:
    """The distinct candidates of CANARY_PATTERN in some texts (each searched up to MAX_CANARY_SCAN_CHARS), at most
    MAX_CANARY_CANDIDATES."""

    found: list[str] = []
    seen: set[str] = set()
    for value in texts:
        if not isinstance(value, str) or not value:
            continue
        for match in CANARY_PATTERN.finditer(value, 0, MAX_CANARY_SCAN_CHARS):
            candidate = match.group(0)
            if candidate in seen:
                continue
            seen.add(candidate)
            found.append(candidate)
            if len(found) >= MAX_CANARY_CANDIDATES:
                return found
    return found


def scan_for_canaries(
    db: Session,
    *,
    tenant_id: str,
    texts: list[str],
    channel: str,
    user_id: str | None = None,
    ai_system_id: str | None = None,
    app_key_prefix: str = "",
    machine_id: str | None = None,
    client_app: str = "",
) -> int:
    """Look for this tenant's context canaries in what was sent to an AI or what an AI answered, and record each one
    found as a touch, in the background (the request is never slowed or changed by it). A canary is planted where only
    an AI's own context holds it (a system prompt, a retrieval document, an agent's memory): seeing it in a prompt
    means someone copied that context out, seeing it in an answer means an AI was made to reveal it. Only this
    tenant's canaries count. Returns how many were found (0 also when the tenant has none or Deceive is not
    licensed). Never raises."""

    try:
        if channel not in CANARY_CHANNELS or not tenant_id:
            return 0
        bind = db.get_bind()
        if not _hash_cache.tenant_has_canaries(bind, tenant_id) or not licensed():
            return 0
        hashes = [h for h in (sha256(c) for c in find_canaries(texts)) if _hash_cache.canary(tenant_id, h)]
        if not hashes:
            return 0
        source = request_source()
        for secret_hash in hashes:
            ctx = HitContext(
                channel=channel,
                user_id=user_id,
                ai_system_id=ai_system_id,
                app_key_prefix=app_key_prefix,
                machine_id=machine_id,
                client_app=client_app,
                ip=source.get("ip", ""),
                user_agent=source.get("user_agent", ""),
                route=source.get("route", ""),
            )
            _queue(bind, {"kind": "context_canary", "secret_hash": secret_hash, "tenant_id": tenant_id, "ctx": ctx})
        return len(hashes)
    except Exception:  # noqa: BLE001 - a canary check never breaks the request it looks at
        logger.warning("deception_canary_scan_failed", exc_info=True)
        return 0


# ---- Decoy tool calls the MCP proxy reports -------------------------------------------------------------------------


def _verified_session(db: Session, *, tenant_id: str, session_id: str, caller_user_id: str | None) -> tuple[str | None, str | None, str | None]:
    """The MCP session the proxy names, if it is one of this tenant's, opened by this caller: (session id, its agent,
    its machine). Anything else is dropped: a caller cannot pin a touch on another agent's session."""

    from app.db.models.activity_audit import AISession

    if not session_id or not caller_user_id:
        return None, None, None
    row = db.scalar(select(AISession).where(AISession.session_id == session_id[:64], AISession.tenant_id == tenant_id, AISession.source_surface == "mcp"))
    if row is None or row.user_id != caller_user_id:
        return None, None, None
    agent = str((row.metadata_json or {}).get("agent_id") or "")[:64] or None
    return row.session_id, agent, (str(row.endpoint_id)[:128] if getattr(row, "endpoint_id", None) else None)


def record_tool_call(db: Session, *, tenant_id: str, body: dict[str, Any], caller_user_id: str | None, app_key_prefix: str, ai_system_id: str | None) -> dict[str, Any]:
    """POST /deception/mcp/hits: the proxy says an agent called a decoy tool. The tool is named by its decoy id and name
    (both must match an active decoy tool of the caller's tenant); the arguments arrive only as a digest and key names.
    The agent, session and machine come from Hawk AI's own record of the caller's MCP session; the AI system from the
    caller's application key. What the body says about them is not trusted."""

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
    from app.services.audit_service import use_audit_lanes

    use_audit_lanes(db)
    session_id, agent_id, machine_id = _verified_session(db, tenant_id=tenant_id, session_id=_text(body.get("session_id"), 256), caller_user_id=caller_user_id)
    source = request_source()
    ctx = HitContext(
        channel="mcp_proxy",
        session_id=session_id,
        agent_identity_id=agent_id,
        user_id=caller_user_id,
        machine_id=machine_id,
        ai_system_id=ai_system_id,
        app_key_prefix=app_key_prefix,
        mcp_server_id=_text(body.get("mcp_server_id"), 256),
        client_app=_text(body.get("client_app"), 128),
        ip=source.get("ip", ""),
        user_agent=source.get("user_agent", ""),
        route=source.get("route", ""),
        args_digest=_text(body.get("args_digest"), 64).lower(),
        args_keys=body.get("args_keys") if isinstance(body.get("args_keys"), list) else [],
    )
    hit = record_hit(db, decoy=decoy, ctx=ctx)
    return {"recorded": hit is not None, "alerted": bool(hit and hit.alerted), "allowlisted": bool(hit and hit.allowlisted)}


def tenant_has_canaries(db: Session, *, tenant_id: str) -> bool:
    """Whether the tenant has an active context canary and Deceive is licensed: the MCP proxy looks for canaries in
    tool calls only then (POST /deception/mcp/decoys says so)."""

    try:
        return bool(tenant_id) and _hash_cache.tenant_has_canaries(db.get_bind(), tenant_id) and licensed()
    except Exception:  # noqa: BLE001
        return False


def record_mcp_canaries(db: Session, *, tenant_id: str, body: dict[str, Any], caller_user_id: str | None, app_key_prefix: str, ai_system_id: str | None) -> dict[str, Any]:
    """POST /deception/mcp/canaries (HK-00.03.85): the Hawk MCP proxy found canary-shaped values in a tool call's
    arguments or in what the tool answered, and sends only the SHA-256 of each (never the values, the arguments or
    the answer). The ones that are this tenant's active canaries are recorded as touches, in the background; the rest
    are forgotten. The answer is the same whether any matched, so nobody can use it to learn which value is a canary.
    The session, agent and machine come from Hawk AI's own record of the caller's MCP session, as for a decoy tool."""

    if not licensed():
        raise DeceptionRefusal("Deceive is not included in this installation's licence.", 403)
    channel = _text(body.get("channel"), 32)
    if channel not in MCP_CANARY_CHANNELS:
        raise DeceptionRefusal("channel is mcp.arguments or mcp.result.", 422)
    raw = body.get("fingerprints")
    if not isinstance(raw, list) or len(raw) > MAX_CANARY_CANDIDATES:
        raise DeceptionRefusal(f"fingerprints is a list of at most {MAX_CANARY_CANDIDATES} SHA-256 values.", 422)
    fingerprints = sorted({str(v).lower() for v in raw if isinstance(v, str) and _FINGERPRINT.match(str(v).lower())})
    received = {"received": len(fingerprints)}
    try:
        bind = db.get_bind()
        if not fingerprints or not _hash_cache.tenant_has_canaries(bind, tenant_id):
            return received
        matched = [h for h in fingerprints if _hash_cache.canary(tenant_id, h)]
        if not matched:
            return received
        session_id, agent_id, machine_id = _verified_session(db, tenant_id=tenant_id, session_id=_text(body.get("session_id"), 256), caller_user_id=caller_user_id)
        source = request_source()
        tool = _text(body.get("tool_name"), 64)
        for secret_hash in matched:
            ctx = HitContext(
                channel=channel,
                session_id=session_id,
                agent_identity_id=agent_id,
                user_id=caller_user_id,
                machine_id=machine_id,
                ai_system_id=ai_system_id,
                app_key_prefix=app_key_prefix,
                mcp_server_id=_text(body.get("mcp_server_id"), 256),
                client_app=_text(body.get("client_app"), 128),
                ip=source.get("ip", ""),
                user_agent=source.get("user_agent", ""),
                route=source.get("route", ""),
                args_keys=[tool] if tool and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", tool) else [],
            )
            _queue(bind, {"kind": "context_canary", "secret_hash": secret_hash, "tenant_id": tenant_id, "ctx": ctx})
    except Exception:  # noqa: BLE001 - never breaks the proxy's call; the answer stays the same
        logger.warning("deception_mcp_canaries_not_recorded", exc_info=True)
    return received


# ---- Retention ------------------------------------------------------------------------------------------------------


def purge_expired_hits(db: Session, *, now: datetime | None = None) -> int:
    """Decoy hits older than the installation's activity retention (Settings → Compliance, app/services/
    compliance_service.py) are deleted; the audit log, findings and evidence keep what they recorded."""

    from sqlalchemy import delete

    from app.services import compliance_service

    cutoff = (now or _now()) - timedelta(days=compliance_service.activity_keep_days(db))
    result = db.execute(delete(DecoyHit).where(DecoyHit.observed_at < cutoff))
    return int(result.rowcount or 0)


def tool_reply(decoy: dict[str, Any]) -> dict[str, Any]:
    """What a decoy tool answers (the proxy builds the same from decoy_tools_for): harmless text and nothing else; by
    default a neutral tool error."""

    reply: dict[str, Any] = {"content": [{"type": "text", "text": str(decoy.get("stub_text") or DEFAULT_STUB_TEXT)[:MAX_STUB_TEXT]}]}
    if decoy.get("is_error", True):
        reply["isError"] = True
    return reply


def canonical_args_digest(arguments: Any) -> str:
    """The digest the proxy sends for a call's arguments (sorted-key JSON, no spaces), for tests and tools."""

    return hashlib.sha256(json.dumps(_plain_json(arguments if arguments is not None else {}), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


# ---- Containment (HK-00.03.84) ----------------------------------------------------------------------------------------
#
# After a touch, an administrator can ask Hawk AI to contain whoever touched the decoy, on Hawk AI's own systems only:
# end the MCP session the touch came through, revoke the caller's own application key, or isolate the agent (and later
# release it). For a decoy in "contain" mode Hawk AI proposes these itself for every alerted touch. Nothing runs until
# an administrator approves it, another administrator than the one who asked unless the tenant allows otherwise
# (Deceive settings). The target is copied from the touch, which holds only identities Hawk AI verified: a request never
# names its own target. Approving moves the request to "approving" with a conditional update before anything is done,
# so two approvals at once run it once; a partial unique index keeps one open request per action and target.


def get_settings(db: Session, *, tenant_id: str) -> dict[str, Any]:
    row = db.scalar(select(DeceptionSettings).where(DeceptionSettings.tenant_id == tenant_id))
    return {"allowSelfApproval": bool(row and row.allow_self_approval)}


def update_settings(db: Session, *, tenant_id: str, user_id: str | None, body: dict[str, Any]) -> dict[str, Any]:
    if "allowSelfApproval" not in body or not isinstance(body.get("allowSelfApproval"), bool):
        raise DeceptionRefusal("Say whether the administrator who asks for a containment action may approve it too (true or false).")
    row = db.scalar(select(DeceptionSettings).where(DeceptionSettings.tenant_id == tenant_id))
    if row is None:
        row = DeceptionSettings(tenant_id=tenant_id, allow_self_approval=False)
        db.add(row)
    before = bool(row.allow_self_approval)
    row.allow_self_approval = bool(body["allowSelfApproval"])
    row.updated_by_user_id = user_id
    db.flush()
    write_audit_log(
        db, tenant_id=tenant_id, actor_user_id=user_id, actor_type="user" if user_id else "system", action="deception.settings.updated",
        resource_type="deception_settings", resource_id=row.id, payload={"allow_self_approval": {"from": before, "to": row.allow_self_approval}},
    )
    return get_settings(db, tenant_id=tenant_id)


def _target_of(db: Session, hit: DecoyHit, action: str) -> tuple[str, str | None] | None:
    """What an action would act on, from the touch alone: (target, the MCP session's owner), or None when the touch
    holds nothing it could act on."""

    from app.db.models.ai_iam import AgentIdentity

    if action == "end_mcp_session":
        return (hit.session_id, hit.user_id) if hit.session_id and hit.user_id else None
    if action == "revoke_app_key":
        return (hit.app_key_prefix, None) if hit.app_key_prefix else None
    if action in ("isolate_agent", "release_agent"):
        if not hit.agent_identity_id:
            return None
        status = db.scalar(select(AgentIdentity.status).where(AgentIdentity.id == hit.agent_identity_id, AgentIdentity.tenant_id == hit.tenant_id))
        if status is None:
            return None
        if action == "isolate_agent" and status == "isolated":
            return None
        if action == "release_agent" and status != "isolated":
            return None
        return hit.agent_identity_id, None
    return None


def containment_options(db: Session, *, tenant_id: str, hit_id: str) -> list[dict[str, Any]]:
    hit = db.scalar(select(DecoyHit).where(DecoyHit.id == hit_id, DecoyHit.tenant_id == tenant_id))
    if hit is None:
        raise DeceptionRefusal("Touch not found.", 404)
    options = []
    for action in CONTAINMENT_ACTIONS:
        target = _target_of(db, hit, action)
        if target is not None:
            options.append({"action": action, "label": CONTAINMENT_LABELS[action], "target": target[0]})
    return options


def _containment_audit(db: Session, row: DecoyContainmentAction, *, action: str, user_id: str | None, extra: dict[str, Any] | None = None) -> None:
    write_audit_log(
        db, tenant_id=row.tenant_id, actor_user_id=user_id, actor_type="user" if user_id else "system", action=action,
        resource_type="decoy_containment", resource_id=row.id,
        payload={"action": row.action, "label": CONTAINMENT_LABELS.get(row.action, row.action), "target": row.target, "hit_id": row.hit_id,
                 "decoy_id": row.decoy_id, "status": row.status, **(extra or {})},
    )


def request_containment(
    db: Session, *, tenant_id: str, user_id: str | None, hit_id: str, action: str, reason: str = ""
) -> DecoyContainmentAction:
    """Ask for one containment action after a touch (user_id None: proposed by Hawk AI). The open request for the same
    action and target is returned when there is one."""

    if action not in CONTAINMENT_ACTIONS:
        raise DeceptionRefusal("Choose an action: end the MCP session, revoke the application key, isolate or release the agent.")
    hit = db.scalar(select(DecoyHit).where(DecoyHit.id == hit_id, DecoyHit.tenant_id == tenant_id))
    if hit is None:
        raise DeceptionRefusal("Touch not found.", 404)
    target = _target_of(db, hit, action)
    if target is None:
        raise DeceptionRefusal("This touch has nothing that action could act on (or the agent is already in that state).", 409)
    open_row = db.scalar(
        select(DecoyContainmentAction).where(
            DecoyContainmentAction.tenant_id == tenant_id, DecoyContainmentAction.action == action,
            DecoyContainmentAction.target == target[0], DecoyContainmentAction.status == "pending_approval",
        )
    )
    if open_row is not None:
        return open_row
    row = DecoyContainmentAction(
        tenant_id=tenant_id, hit_id=hit.id, decoy_id=hit.decoy_id, action=action, target=target[0], target_user_id=target[1],
        status="pending_approval", reason=_text(reason, MAX_REASON), requested_by_user_id=user_id, result={},
    )
    db.add(row)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:  # asked for twice at once: uq_decoy_containment_open
        existing = db.scalar(
            select(DecoyContainmentAction).where(
                DecoyContainmentAction.tenant_id == tenant_id, DecoyContainmentAction.action == action,
                DecoyContainmentAction.target == target[0], DecoyContainmentAction.status == "pending_approval",
            )
        )
        if existing is None:
            raise DeceptionRefusal("That containment action was just decided. Reload and try again.", 409) from None
        return existing
    _containment_audit(db, row, action="deception.containment.requested", user_id=user_id, extra={"proposed_by_hawk": user_id is None, "reason": row.reason})
    return row


def _propose_containment(db: Session, *, hit: DecoyHit) -> None:
    """A decoy in "contain" mode: propose each action the touch allows (never run without an approval)."""

    for action in AUTO_PROPOSED:
        if _target_of(db, hit, action) is None:
            continue
        try:
            request_containment(db, tenant_id=hit.tenant_id, user_id=None, hit_id=hit.id, action=action, reason="Proposed by Hawk AI: the decoy is in contain mode.")
        except DeceptionRefusal:
            continue


def _execute(db: Session, row: DecoyContainmentAction, *, user_id: str | None) -> dict[str, Any]:
    """Run an approved action on Hawk AI's own records. Returns what happened; raises nothing for an action that
    finds its target already contained (that is reported as done)."""

    if row.action == "end_mcp_session":
        from app.db.models.activity_audit import AISession
        from app.services.mcp_session_service import MCP_SESSION_OPEN_STATUS

        session = db.scalar(
            select(AISession).where(AISession.session_id == row.target, AISession.tenant_id == row.tenant_id, AISession.source_surface == "mcp")
        )
        if session is None:
            raise DeceptionRefusal("The MCP session was not found.", 404)
        if session.status != MCP_SESSION_OPEN_STATUS:
            return {"done": True, "note": f"The MCP session had already ended ({session.status})."}
        ended_at = _now()
        metadata = dict(session.metadata_json or {})
        metadata.update({"lifecycle_status": "revoked", "revoked_at": ended_at.isoformat(), "revoked_by": "deception_containment", "containment_action_id": row.id})
        moved = db.execute(
            update(AISession)
            .where(AISession.session_id == session.session_id, AISession.tenant_id == row.tenant_id, AISession.status == MCP_SESSION_OPEN_STATUS)
            .values(status="revoked", end_time=ended_at, metadata_json=metadata)
            .execution_options(synchronize_session=False)
        )
        if moved.rowcount != 1:
            return {"done": True, "note": "The MCP session had already ended."}
        return {"done": True, "note": "The MCP session was ended: the agent must open a new one, which Hawk AI checks again."}
    if row.action == "revoke_app_key":
        from app.db.models.model_endpoint import GatewayAppKey
        from app.services.gateway_app_key_service import revoke_key

        key = db.scalar(select(GatewayAppKey).where(GatewayAppKey.tenant_id == row.tenant_id, GatewayAppKey.key_prefix == row.target))
        if key is None:
            raise DeceptionRefusal("The application key was not found.", 404)
        revoked = revoke_key(db, key, revoked_by_user_id=user_id)
        return {"done": True, "note": "The application key was revoked." if revoked else "The application key had already been revoked."}
    from app.db.models.ai_iam import AgentIdentity

    agent = db.scalar(select(AgentIdentity).where(AgentIdentity.id == row.target, AgentIdentity.tenant_id == row.tenant_id))
    if agent is None:
        raise DeceptionRefusal("The agent was not found.", 404)
    if row.action == "isolate_agent":
        if agent.status == "isolated":
            return {"done": True, "note": "The agent was already isolated."}
        before = agent.status
        agent.status = "isolated"
        db.flush()
        return {"done": True, "note": "The agent was isolated: it can no longer open MCP sessions or act.", "previous_status": before}
    if agent.status != "isolated":
        return {"done": True, "note": f"The agent was not isolated ({agent.status}); nothing changed."}
    agent.status = "active"
    db.flush()
    return {"done": True, "note": "The agent was released from isolation."}


def _decided_row(db: Session, *, tenant_id: str, action_id: str) -> DecoyContainmentAction:
    row = db.scalar(select(DecoyContainmentAction).where(DecoyContainmentAction.id == action_id, DecoyContainmentAction.tenant_id == tenant_id))
    if row is None:
        raise DeceptionRefusal("Containment action not found.", 404)
    return row


def approve_containment(db: Session, *, tenant_id: str, user_id: str | None, action_id: str) -> DecoyContainmentAction:
    row = _decided_row(db, tenant_id=tenant_id, action_id=action_id)
    if row.status != "pending_approval":
        raise DeceptionRefusal("This containment action has already been decided.", 409)
    if row.requested_by_user_id and row.requested_by_user_id == user_id and not get_settings(db, tenant_id=tenant_id)["allowSelfApproval"]:
        raise DeceptionRefusal("Another administrator must approve an action you asked for (Deceive settings can allow it).", 403)
    now = _now()
    moved = db.execute(
        update(DecoyContainmentAction)
        .where(DecoyContainmentAction.id == row.id, DecoyContainmentAction.status == "pending_approval")
        .values(status="approving", decided_by_user_id=user_id, decided_at=now)
        .execution_options(synchronize_session=False)
    )
    if moved.rowcount != 1:
        raise DeceptionRefusal("This containment action has already been decided.", 409)
    db.refresh(row)
    _containment_audit(db, row, action="deception.containment.approved", user_id=user_id)
    try:
        with db.begin_nested():
            outcome = _execute(db, row, user_id=user_id)
        row.status = "succeeded"
        row.result = outcome
    except DeceptionRefusal as refusal:
        row.status = "failed"
        row.result = {"done": False, "note": refusal.message}
    except Exception:  # noqa: BLE001 - recorded as failed, never left "approving"
        logger.warning("deception_containment_failed", exc_info=True)
        row.status = "failed"
        row.result = {"done": False, "note": "The action could not be completed. See the server log."}
    from app.services.evidence_service import create_evidence_node

    node = create_evidence_node(
        db, tenant_id=tenant_id, node_type="deception_containment", signal_type=f"deception_containment_{row.action}",
        label=f"{CONTAINMENT_LABELS.get(row.action, row.action)}: {row.status}"[:255],
        payload={"action_id": row.id, "action": row.action, "target": row.target, "hit_id": row.hit_id, "decoy_id": row.decoy_id,
                 "requested_by": row.requested_by_user_id, "approved_by": user_id, "status": row.status, "result": row.result, "decided_at": _iso(now)},
    )
    row.evidence_node_id = node.id
    db.flush()
    _containment_audit(db, row, action=f"deception.containment.{row.status}", user_id=user_id, extra={"result": row.result, "evidence_node_id": node.id})
    return row


def reject_containment(db: Session, *, tenant_id: str, user_id: str | None, action_id: str, reason: str = "") -> DecoyContainmentAction:
    row = _decided_row(db, tenant_id=tenant_id, action_id=action_id)
    moved = db.execute(
        update(DecoyContainmentAction)
        .where(DecoyContainmentAction.id == row.id, DecoyContainmentAction.status == "pending_approval")
        .values(status="rejected", decided_by_user_id=user_id, decided_at=_now(), result={"done": False, "note": _text(reason, MAX_REASON) or "Rejected."})
        .execution_options(synchronize_session=False)
    )
    if moved.rowcount != 1:
        raise DeceptionRefusal("This containment action has already been decided.", 409)
    db.refresh(row)
    _containment_audit(db, row, action="deception.containment.rejected", user_id=user_id, extra={"reason": _text(reason, MAX_REASON)})
    return row


def serialize_containment(row: DecoyContainmentAction) -> dict[str, Any]:
    return {
        "id": row.id,
        "hitId": row.hit_id,
        "decoyId": row.decoy_id,
        "action": row.action,
        "label": CONTAINMENT_LABELS.get(row.action, row.action),
        "target": row.target,
        "status": row.status,
        "reason": row.reason,
        "requestedBy": row.requested_by_user_id,
        "proposedByHawk": row.requested_by_user_id is None,
        "decidedBy": row.decided_by_user_id,
        "decidedAt": _iso(row.decided_at),
        "requestedAt": _iso(row.created_at),
        "result": row.result or {},
        "evidenceNodeId": row.evidence_node_id,
    }


def list_containment(db: Session, *, tenant_id: str, limit: int = 200) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(DecoyContainmentAction).where(DecoyContainmentAction.tenant_id == tenant_id).order_by(DecoyContainmentAction.created_at.desc()).limit(limit)
    )
    return [serialize_containment(row) for row in rows]
