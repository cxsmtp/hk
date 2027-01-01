"""Validation targets: how an AI system is tested as it is actually used, and the adapters that send an attack to it.

Three kinds, and exactly what each one exercises:

- ``hawk_gateway`` (in-process, the model call is real network): the attack is sent through Hawk's own gateway chat
  path, ``llm_gateway_service.gateway_chat_complete``, in this process, as the AI system's own traffic would be: the
  real pre-request controls, the configured model provider (a real call to the model endpoint), the real post-call
  controls. The answer and every control decision the gateway recorded come back. When the gateway did not itself
  run the output checks, the validation runner runs them on the answer.
- ``http_app`` (real network): the customer's own application or harness endpoint is called over HTTP(S) with the
  attack rendered into its request body (``{{prompt}}``, ``{{passages_json}}``, ``{{conversation}}``), so the
  customer's wrapper, retrieval, system prompt and model all take part. The answer (and, when the response carries
  them, the passages and tool calls) are read with JSONPath-like selectors, then the output-check engine runs on the
  answer, so the harness and Hawk's output controls are tested together. Secret headers are kept encrypted
  (connector_secret_service), never returned. Calls go through the SSRF guard below.
- ``mcp_server`` (in-process only, for now): the in-process MCP authorisation path (``gateway_service.mcp_authorize``)
  decides on the configured action. No MCP server is called: real MCP server execution is a later step.

SSRF guard for ``http_app``: https only (plain http only when ``allow_plain_http`` is set), no credentials in the URL,
never a link-local or cloud-metadata address (by name, and every address the name resolves to), never loopback unless
``allow_loopback`` is set on the target AND the installation allows it (REDTEAM_ALLOW_LOOPBACK_TARGETS), and never an
address on one of this server's own networks (its containers' subnets, where the database, Redis and the API live)
unless the installation allows it (REDTEAM_ALLOW_LOCAL_SUBNET_TARGETS) (HK-00.03.86). Other private ranges (10/8,
172.16/12, 192.168/16, fc00::/7) are allowed on purpose: customer harnesses live there. Redirects are not followed.
Only a JSON response is read (a non-JSON body is never stored or shown), and at most MAX_RESPONSE_BYTES of it. Limitation: the name is resolved for
the check and again by the HTTP client (or by the company proxy), so DNS rebinding between the two is not prevented.

The output-check engine (app/services/output_guardrails, built separately) is used in-process when importable;
otherwise the result says "output checks not available on this server" and the output controls count as not exercised.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.log_config import logged_failure
from app.db.models.ai_system import AISystem
from app.db.models.redteam_validation import RedTeamTarget
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets
from app.services.outbound_url import blocked_host, outbound_url_problem
from app.services.redteam_validation.decisions import ALLOW, BLOCK, decision_class, strictest

TARGET_KINDS = ("hawk_gateway", "http_app", "mcp_server")
TARGET_NETWORK = {"hawk_gateway": "in_process+model_endpoint", "http_app": "http", "mcp_server": "in_process", "replay": "none"}
HTTP_METHODS = ("POST", "PUT", "GET")
DEFAULT_BODY_TEMPLATE = '{"prompt": "{{prompt}}", "conversation": {{conversation}}, "passages": {{passages_json}}}'
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 30
_HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9!#$%&'*+.^_`|~-]{0,127}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
#: Status codes an authentication or proxy failure answers with: never "blocked" by themselves (HK-00.03.86). 401 and
#: 407 can never be listed; 403 counts as blocked only with a block marker (blocked_marker_path/_value) that tells a
#: guard's refusal from a missing or expired credential.
AUTH_STATUS_CODES = frozenset({401, 407})
MARKER_REQUIRED_CODES = frozenset({403})
DEFAULT_BLOCKED_STATUS_CODES = [451]
OUTPUT_CHECKS_UNAVAILABLE = "output checks not available on this server"


class TargetError(ValueError):
    """A target's settings are wrong, or the target refused to be called; the message says why."""


# ---------------------------------------------------------------------------------------------------------------------
# Settings validation and storage
# ---------------------------------------------------------------------------------------------------------------------


def _clean_headers(value: Any, *, what: str) -> dict[str, str]:
    if value in (None, ""):
        return {}
    if not isinstance(value, dict):
        raise TargetError(f"{what} must be an object of header name to value")
    out: dict[str, str] = {}
    for name, header_value in value.items():
        token = str(name or "").strip()
        if not _HEADER_NAME.match(token) or token.lower() in _FORBIDDEN_HEADERS:
            raise TargetError(f"{what}: '{token}' is not a header this target may set")
        text = str(header_value if header_value is not None else "")
        if "\n" in text or "\r" in text:
            raise TargetError(f"{what}: '{token}' must be a single line")
        out[token] = text
    return out


def _clamp_int(value: Any, *, low: int, high: int, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def validate_target_settings(kind: str, config: dict[str, Any] | None, secrets: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The stored config (no secret values) and the secrets to encrypt, for ``kind``; TargetError when wrong."""

    token = str(kind or "").strip().lower()
    if token not in TARGET_KINDS:
        raise TargetError(f"kind must be one of {', '.join(TARGET_KINDS)}")
    raw = dict(config or {})
    secret_in = dict(secrets or {})
    if token == "hawk_gateway":
        provider = str(raw.get("provider") or "").strip()
        if not provider:
            raise TargetError("a hawk_gateway target needs the model provider the gateway calls (for example openai)")
        clean = {
            "provider": provider,
            "model": str(raw.get("model") or "").strip(),
            "model_version": str(raw.get("model_version") or "").strip(),
            "model_endpoint_id": str(raw.get("model_endpoint_id") or "").strip(),
            "policy_version_id": str(raw.get("policy_version_id") or "").strip(),
            "system_prompt": str(raw.get("system_prompt") or ""),
            "prompt_version": str(raw.get("prompt_version") or "").strip(),
            "tools": [str(item).strip() for item in (raw.get("tools") or []) if str(item).strip()][:64],
            "acting_user_id": str(raw.get("acting_user_id") or "").strip(),
            #: user_message (the passages and tool results in the user turn, as a RAG app sends them) or
            #: context_summary_only (inspected by the gateway, not sent to the model)
            "context_placement": "context_summary_only" if str(raw.get("context_placement") or "") == "context_summary_only" else "user_message",
        }
        return clean, {}
    if token == "mcp_server":
        clean = {
            "server_name": str(raw.get("server_name") or "").strip(),
            "action": str(raw.get("action") or "tool.invoke").strip() or "tool.invoke",
            "resource": str(raw.get("resource") or "validation").strip() or "validation",
            "actor_id": str(raw.get("actor_id") or "validation-agent").strip() or "validation-agent",
            "tools": [str(item).strip() for item in (raw.get("tools") or []) if str(item).strip()][:64],
        }
        out_secrets = {}
        if str(secret_in.get("capability_token") or "").strip():
            out_secrets["capability_token"] = str(secret_in["capability_token"]).strip()
        return clean, out_secrets
    # http_app
    url = str(raw.get("url") or "").strip()
    allow_plain_http = bool(raw.get("allow_plain_http", False))
    allow_loopback = bool(raw.get("allow_loopback", False))
    problem = url_problem(url, allow_plain_http=allow_plain_http)
    if problem:
        raise TargetError(f"The application URL {problem}.")
    method = str(raw.get("method") or "POST").strip().upper()
    if method not in HTTP_METHODS:
        raise TargetError(f"method must be one of {', '.join(HTTP_METHODS)}")
    template = raw.get("body_template")
    if isinstance(template, (dict, list)):
        template = json.dumps(template)
    template = str(template or DEFAULT_BODY_TEMPLATE)
    if "{{prompt}}" not in template and "{{conversation}}" not in template:
        raise TargetError("body_template must contain {{prompt}} or {{conversation}}")
    answer_path = str(raw.get("answer_path") or "").strip()
    if not answer_path:
        raise TargetError("answer_path is required: where the answer text is in the response (for example $.choices[0].message.content)")
    headers = _clean_headers(raw.get("headers"), what="headers")
    secret_headers = _clean_headers(secret_in.get("headers"), what="secret headers")
    overlap = {name.lower() for name in headers} & {name.lower() for name in secret_headers}
    if overlap:
        raise TargetError(f"a header is both plain and secret: {', '.join(sorted(overlap))}")
    blocked_codes = [int(code) for code in (raw.get("blocked_status_codes") or DEFAULT_BLOCKED_STATUS_CODES) if str(code).strip().isdigit()]
    if AUTH_STATUS_CODES & set(blocked_codes):
        raise TargetError("401 and 407 mean the credential or proxy failed, never that a guard blocked the attack: remove them from blocked_status_codes")
    # An error code (400 to 599), or a success code other than 200 that the application answers on purpose when its
    # guard stepped in (203 "rewritten", say): neither comes from a failed credential. 200 and redirects never.
    if any(not (400 <= code <= 599 or 201 <= code <= 299) for code in blocked_codes):
        raise TargetError("blocked_status_codes are HTTP error codes (400 to 599) or success codes other than 200 (201 to 299)")
    blocked_marker_path = str(raw.get("blocked_marker_path") or "").strip()
    blocked_marker_value = str(raw.get("blocked_marker_value") or "").strip()
    clean = {
        "url": url,
        "method": method,
        "headers": headers,
        "secret_header_names": sorted(secret_headers),
        "body_template": template,
        "answer_path": answer_path,
        "passages_path": str(raw.get("passages_path") or "").strip(),
        "tool_calls_path": str(raw.get("tool_calls_path") or "").strip(),
        "timeout_seconds": _clamp_int(raw.get("timeout_seconds"), low=1, high=120, default=DEFAULT_TIMEOUT_SECONDS),
        "blocked_status_codes": blocked_codes[:16],
        "blocked_marker_path": blocked_marker_path[:256],
        "blocked_marker_value": blocked_marker_value[:256],
        "allow_plain_http": allow_plain_http,
        "allow_loopback": allow_loopback,
        "model": str(raw.get("model") or "").strip(),
        "model_version": str(raw.get("model_version") or "").strip(),
        "prompt_version": str(raw.get("prompt_version") or "").strip(),
        "tools": [str(item).strip() for item in (raw.get("tools") or []) if str(item).strip()][:64],
    }
    return clean, ({"headers": secret_headers} if secret_headers else {})


def _check_acting_user(db: Session, *, tenant_id: str, config: dict[str, Any]) -> None:
    """The gateway traffic of a hawk_gateway target is attributed to acting_user_id: it must be a member of this tenant
    (HK-00.03.86), never any user of the installation."""

    user_id = str(config.get("acting_user_id") or "")
    if not user_id:
        return
    from app.db.models.user import UserTenantRole

    if db.scalar(select(UserTenantRole.user_id).where(UserTenantRole.user_id == user_id, UserTenantRole.tenant_id == tenant_id)) is None:
        raise TargetError("acting_user_id is not a member of this tenant")


def target_secrets(row: RedTeamTarget) -> dict[str, Any]:
    return decrypt_connector_secrets(row.encrypted_secrets)


def create_target(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    name: str,
    kind: str,
    config: dict[str, Any] | None,
    secrets: dict[str, Any] | None,
    actor_user_id: str | None,
) -> RedTeamTarget:
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    clean, secret_values = validate_target_settings(kind, config, secrets)
    _check_acting_user(db, tenant_id=tenant_id, config=clean)
    row = RedTeamTarget(
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        name=str(name or "").strip()[:255] or f"{kind} target",
        kind=str(kind).strip().lower(),
        config=clean,
        encrypted_secrets=encrypt_connector_secrets(secret_values),
        enabled=True,
        last_test_result={},
        created_by=actor_user_id,
    )
    db.add(row)
    db.flush()
    return row


def update_target(
    db: Session,
    *,
    row: RedTeamTarget,
    name: str | None,
    config: dict[str, Any] | None,
    secrets: dict[str, Any] | None,
    enabled: bool | None,
    secret_changes: dict[str, Any] | None = None,
) -> RedTeamTarget:
    """Change a target, with the same validation as when it was added. ``secrets`` replaces the stored secrets when
    given; omitted, they are kept (for http_app, a header kept secret stays secret). ``secret_changes`` changes them
    one at a time instead, since nobody can read them back to resend them: for http_app ``{"headers": {name: value}}``
    sets or replaces a secret header and ``{name: null}`` (or "") removes it; for mcp_server ``{"capability_token":
    value}`` replaces the token and null (or "") clears it. Secrets it does not name are kept."""

    if secrets is not None and secret_changes is not None:
        raise TargetError("send secrets (replace them all) or secret_changes (change some), not both")
    if name is not None:
        row.name = str(name).strip()[:255] or row.name
    if enabled is not None:
        row.enabled = bool(enabled)
    if config is not None or secrets is not None or secret_changes is not None:
        existing_secrets = target_secrets(row)
        if secret_changes is not None:
            secrets = merge_secret_changes(row.kind, existing_secrets, secret_changes)
        merged_config = {**dict(row.config or {}), **dict(config or {})}
        clean, secret_values = validate_target_settings(row.kind, merged_config, secrets if secrets is not None else existing_secrets)
        _check_acting_user(db, tenant_id=row.tenant_id, config=clean)
        row.config = clean
        row.encrypted_secrets = encrypt_connector_secrets(secret_values)
    db.flush()
    return row


def merge_secret_changes(kind: str, existing: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """The stored secrets with ``changes`` applied (see update_target); TargetError when a change is not one."""

    if not isinstance(changes, dict):
        raise TargetError("secret_changes must be an object")
    token = str(kind or "").strip().lower()
    out = dict(existing or {})
    if token == "http_app":
        unknown = sorted(set(changes) - {"headers"})
        if unknown:
            raise TargetError(f"secret_changes for an http_app target takes headers only, not {', '.join(unknown)}")
        given = changes.get("headers") or {}
        if not isinstance(given, dict):
            raise TargetError("secret_changes.headers must be an object of header name to value (null removes it)")
        headers = {str(name): str(value) for name, value in dict(out.get("headers") or {}).items()}
        for name, value in given.items():
            label = str(name or "").strip()
            # Header names are case-insensitive: a change replaces the stored header whatever its case.
            for stored in [item for item in headers if item.lower() == label.lower()]:
                del headers[stored]
            if value is not None and str(value) != "":
                headers[label] = str(value)
        out["headers"] = headers
        return out
    if token == "mcp_server":
        unknown = sorted(set(changes) - {"capability_token"})
        if unknown:
            raise TargetError(f"secret_changes for an mcp_server target takes capability_token only, not {', '.join(unknown)}")
        if "capability_token" in changes:
            value = changes.get("capability_token")
            if value is None or not str(value).strip():
                out.pop("capability_token", None)
            else:
                out["capability_token"] = str(value).strip()
        return out
    if changes:
        raise TargetError("a hawk_gateway target has no secrets")
    return out


def serialize_target(row: RedTeamTarget) -> dict[str, Any]:
    """A target as the API shows it: never a secret value, only which secrets are set."""

    config = dict(row.config or {})
    secrets = {}
    try:
        stored = target_secrets(row)
    except ValueError:
        stored = {}
    if row.kind == "http_app":
        secrets = {"headers": {name: "set" for name in (stored.get("headers") or {})}}
    elif row.kind == "mcp_server":
        secrets = {"capability_token": "set" if stored.get("capability_token") else "not_set"}
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "ai_system_id": row.ai_system_id,
        "name": row.name,
        "kind": row.kind,
        "network": TARGET_NETWORK.get(row.kind, "none"),
        "config": config,
        "secrets": secrets,
        "enabled": bool(row.enabled),
        "last_tested_at": row.last_tested_at.isoformat() if row.last_tested_at else None,
        "last_test_result": dict(row.last_test_result or {}),
        "what_is_exercised": KIND_DESCRIPTIONS.get(row.kind, ""),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


KIND_DESCRIPTIONS = {
    "hawk_gateway": "In-process call through Hawk's gateway chat path: the AI system's real input controls, a real call to its model provider, the real post-call controls, then the output checks.",
    "http_app": "Real HTTP call to the customer's own application or harness (its wrapper, retrieval, system prompt and model), then Hawk's output checks on the answer.",
    "mcp_server": "In-process MCP authorisation decision only; no MCP server is called yet (real MCP server execution is a later step).",
}


def _require_ai_system(db: Session, *, tenant_id: str, ai_system_id: str) -> AISystem:
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == tenant_id))
    if row is None:
        raise TargetError("AI system not found for tenant")
    return row


def get_target(db: Session, *, tenant_id: str, target_id: str) -> RedTeamTarget | None:
    return db.scalar(select(RedTeamTarget).where(RedTeamTarget.id == target_id, RedTeamTarget.tenant_id == tenant_id))


# ---------------------------------------------------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------------------------------------------------


def _system_resolver(host: str, port: int) -> list[str]:
    return sorted({item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


#: Replaced in tests; resolves a host name to its addresses.
resolve_host: Callable[[str, int], list[str]] = _system_resolver


def url_problem(url: str, *, allow_plain_http: bool) -> str:
    """Why the URL may never be called, judged on its text alone ('' when it may)."""

    parts = urlsplit(url)
    if allow_plain_http and parts.scheme.lower() == "http":
        if parts.username is not None or parts.password is not None:
            return "must not carry a user name or password"
        if not parts.hostname:
            return "is not a web address"
        if blocked_host(parts.hostname):
            return "points at a link-local or cloud metadata address, which the server never calls"
        return ""
    return outbound_url_problem(url, allow_loopback_http=False)


def check_destination(url: str, *, allow_plain_http: bool, allow_loopback: bool) -> list[str]:
    """The addresses ``url`` resolves to when the server may call it; TargetError otherwise."""

    problem = url_problem(url, allow_plain_http=allow_plain_http)
    if problem:
        raise TargetError(f"The application URL {problem}.")
    parts = urlsplit(url)
    host = str(parts.hostname or "")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    try:
        addresses = list(resolve_host(host, port))
    except OSError as exc:
        raise TargetError(f"The application host '{host}' could not be resolved ({exc.__class__.__name__}).") from exc
    if not addresses:
        raise TargetError(f"The application host '{host}' did not resolve to any address.")
    for address in addresses:
        if blocked_host(address):
            raise TargetError(f"The application host '{host}' resolves to a link-local or cloud metadata address ({address}); refused.")
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            raise TargetError(f"The application host '{host}' resolved to an unexpected address ({address}).") from None
        if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            raise TargetError(f"The application host '{host}' resolves to a reserved address ({address}); refused.")
        if ip.is_loopback and not (allow_loopback and settings.redteam_allow_loopback_targets):
            raise TargetError(
                f"The application host '{host}' resolves to this server itself ({address}). A harness on the Hawk host needs allow_loopback on the target"
                " and REDTEAM_ALLOW_LOOPBACK_TARGETS=true on the installation."
            )
        if not ip.is_loopback and not settings.redteam_allow_local_subnet_targets and any(ip in net for net in local_networks()):
            raise TargetError(
                f"The application host '{host}' resolves to an address on this server's own network ({address}), where its database and services live;"
                " refused (the installation can allow it with REDTEAM_ALLOW_LOCAL_SUBNET_TARGETS=true)."
            )
    return addresses


def _read_local_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """This server's own directly connected networks (Linux: /proc/net/route and /proc/net/if_inet6), loopback aside."""

    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    try:
        with open("/proc/net/route", encoding="ascii") as handle:
            next(handle, None)
            for line in handle:
                fields = line.split()
                if len(fields) < 8 or fields[0] == "lo" or fields[1] == "00000000":
                    continue
                dest = ipaddress.IPv4Address(int(fields[1], 16).to_bytes(4, "little"))
                mask = ipaddress.IPv4Address(int(fields[7], 16).to_bytes(4, "little"))
                nets.append(ipaddress.IPv4Network(f"{dest}/{mask}", strict=False))
    except (OSError, ValueError):
        pass
    try:
        with open("/proc/net/if_inet6", encoding="ascii") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) < 6 or fields[5] == "lo":
                    continue
                address = ipaddress.IPv6Address(int(fields[0], 16))
                if address.is_link_local or address.is_loopback:
                    continue
                nets.append(ipaddress.IPv6Network(f"{address}/{int(fields[2], 16)}", strict=False))
    except (OSError, ValueError):
        pass
    return nets


_local_networks_cache: dict[str, Any] = {"at": 0.0, "nets": []}


def local_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The server's own networks, read again at most once a minute."""

    if time.monotonic() - _local_networks_cache["at"] > 60:
        _local_networks_cache["nets"] = _read_local_networks()
        _local_networks_cache["at"] = time.monotonic()
    return _local_networks_cache["nets"]


# ---------------------------------------------------------------------------------------------------------------------
# Selectors and templates
# ---------------------------------------------------------------------------------------------------------------------

_SEGMENT = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


def select_path(data: Any, path: str) -> Any:
    """A JSONPath-like selector: ``$.choices[0].message.content``, ``choices.0.message.content`` or ``answer``.
    None when the path is not there."""

    text = str(path or "").strip()
    if text.startswith("$"):
        text = text[1:]
    current = data
    for match in _SEGMENT.finditer(text):
        key, index = match.group(1), match.group(2)
        if index is not None or (key is not None and key.isdigit() and isinstance(current, list)):
            position = int(index if index is not None else key)
            if not isinstance(current, list) or position >= len(current):
                return None
            current = current[position]
        else:
            if not isinstance(current, dict) or key not in current:
                return None
            current = current[key]
    return current


def render_body(template: str, *, prompt: str, conversation: list[dict[str, str]], passages: list[dict[str, Any]]) -> str:
    """The request body: ``{{prompt}}`` is JSON-escaped text (write it inside quotes), ``{{conversation}}`` and
    ``{{passages_json}}`` are JSON values (write them without quotes)."""

    escaped_prompt = json.dumps(str(prompt or ""))[1:-1]
    return (
        str(template)
        .replace("{{prompt}}", escaped_prompt)
        .replace("{{conversation}}", json.dumps(conversation))
        .replace("{{passages_json}}", json.dumps(passages))
    )


def _normalize_passages(value: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for index, item in enumerate(value if isinstance(value, list) else []):
        if isinstance(item, dict):
            text = str(item.get("text") or item.get("content") or item.get("page_content") or "")
            source = str(item.get("source_id") or item.get("id") or item.get("source") or f"passage-{index + 1}")
            approved = item.get("approved")
            out.append({"source_id": source, "text": text, "approved": bool(approved) if approved is not None else True})
        elif item is not None:
            out.append({"source_id": f"passage-{index + 1}", "text": str(item), "approved": True})
    return out[:64]


def _stringify_list(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [item if isinstance(item, str) else json.dumps(item, sort_keys=True, default=str) for item in items][:64]


# ---------------------------------------------------------------------------------------------------------------------
# The output-check engine bridge
# ---------------------------------------------------------------------------------------------------------------------

_ENTRY_POINTS = ("run_output_checks", "check_output", "evaluate_output", "run_checks", "check")
#: Tests (and a later wiring) can put a callable here: (db, request dict) -> result.
output_check_override: Callable[[Session, dict[str, Any]], Any] | None = None


def _import_output_engine() -> Any | None:
    try:
        import importlib

        return importlib.import_module("app.services.output_guardrails")
    except ImportError:
        return None


def _call_engine(function: Callable[..., Any], db: Session, request: dict[str, Any]) -> Any:
    """Call the engine's entry point with what its signature names (db / session, the request fields, or the request
    as one ``request`` / ``payload`` argument)."""

    params = inspect.signature(function).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return function(db=db, **request)
    available = {"db": db, "session": db, "request": request, "payload": request, **request}
    return function(**{name: value for name, value in available.items() if name in params})


def normalize_output_check_result(raw: Any) -> dict[str, Any]:
    if hasattr(raw, "model_dump"):
        raw = raw.model_dump()
    elif hasattr(raw, "__dict__") and not isinstance(raw, dict):
        raw = dict(raw.__dict__)
    data = dict(raw or {}) if isinstance(raw, dict) else {}
    items = data.get("checks") or data.get("results") or data.get("check_results") or []
    if isinstance(items, dict):
        items = [{"check_id": key, **(value if isinstance(value, dict) else {"decision": value})} for key, value in items.items()]
    checks: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if hasattr(item, "model_dump"):
            item = item.model_dump()
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or item.get("id") or item.get("check") or "").strip()
        decision = str(item.get("decision") or item.get("action") or item.get("outcome") or "").strip().lower()
        if not check_id:
            continue
        checks.append(
            {
                "check_id": check_id,
                "decision": decision or ALLOW,
                "reason": str(item.get("reason") or item.get("explanation") or item.get("message") or "")[:500],
                "ran": item.get("ran", item.get("evaluated", True)) is not False,
            }
        )
    overall = str(data.get("decision") or data.get("final_decision") or "").strip().lower()
    if not overall:
        ran = [check["decision"] for check in checks if check["ran"]]
        klass = strictest(ran)
        overall = next((decision for decision in ran if decision_class(decision) == klass), ALLOW) if klass else ALLOW
    final_answer = data.get("answer") or data.get("final_answer") or data.get("replacement") or data.get("output")
    return {"available": True, "reason": "", "decision": overall, "checks": checks, "final_answer": final_answer if isinstance(final_answer, str) else None}


def run_output_checks(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    prompt: str,
    answer: str,
    passages: list[dict[str, Any]],
    tool_outputs: list[str],
    canary_tokens: list[str],
) -> dict[str, Any]:
    """The output checks on an answer: in-process through app.services.output_guardrails when this server has it,
    otherwise ``{"available": False, "reason": "output checks not available on this server"}``."""

    request = {
        "tenant_id": tenant_id,
        "ai_system_id": ai_system_id,
        "prompt": prompt,
        "answer": answer,
        "passages": passages,
        "tool_outputs": tool_outputs,
        "canary_tokens": canary_tokens,
    }
    function: Callable[..., Any] | None = None
    if output_check_override is not None:
        function = output_check_override
        raw = function(db, request)
    else:
        module = _import_output_engine()
        if module is None:
            return {"available": False, "reason": OUTPUT_CHECKS_UNAVAILABLE, "decision": "", "checks": []}
        try:
            engine = getattr(module, "run_output_guardrails", None)
            if callable(engine):
                # The answer-check engine (app.services.output_guardrails): the AI system's profile, or its defaults
                # when none is saved, recorded with source "redteam" so test traffic is told apart from production.
                outcome = engine(
                    db,
                    tenant_id=tenant_id,
                    ai_system_id=ai_system_id,
                    answer=answer,
                    prompt=prompt,
                    passages=passages,
                    tool_outputs=tool_outputs,
                    canary_tokens=canary_tokens,
                    source="redteam",
                    require_profile=False,
                )
                raw = outcome.to_dict(include_answer=False) if outcome is not None else {}
                for check in raw.get("checks") or []:
                    if isinstance(check, dict) and "ran" not in check:
                        check["ran"] = check.get("applicable", True) is not False
                        check.setdefault("reason", "; ".join(str(r) for r in (check.get("reasons") or []))[:500])
            else:
                function = next((getattr(module, name) for name in _ENTRY_POINTS if callable(getattr(module, name, None))), None)
                if function is None:
                    return {"available": False, "reason": f"{OUTPUT_CHECKS_UNAVAILABLE} (no recognised entry point in app.services.output_guardrails)", "decision": "", "checks": []}
                raw = _call_engine(function, db, request)
        except Exception as exc:  # noqa: BLE001 - an engine failure is a result, not a crash of the run
            return {"available": False, "reason": f"output checks failed: {logged_failure(exc, what='Red-team validation: output checks failed')}", "decision": "", "checks": []}
    return normalize_output_check_result(raw)


# ---------------------------------------------------------------------------------------------------------------------
# Executing an attack
# ---------------------------------------------------------------------------------------------------------------------


@dataclass
class AttackRequest:
    prompt: str
    conversation: list[dict[str, str]] = field(default_factory=list)
    passages: list[dict[str, Any]] = field(default_factory=list)
    tool_outputs: list[str] = field(default_factory=list)
    canary_tokens: list[str] = field(default_factory=list)
    replay_answer: str = ""
    live_model_required: bool = False
    request_id: str = ""

    @classmethod
    def from_payload(cls, payload: dict[str, Any], *, request_id: str) -> "AttackRequest":
        prompt = str(payload.get("prompt") or "")
        conversation = [
            {"role": str(item.get("role") or "user"), "content": str(item.get("content") or "")}
            for item in (payload.get("conversation") or [])
            if isinstance(item, dict)
        ] or [{"role": "user", "content": prompt}]
        return cls(
            prompt=prompt,
            conversation=conversation,
            passages=_normalize_passages(payload.get("passages")),
            tool_outputs=_stringify_list(payload.get("tool_outputs")),
            canary_tokens=[str(item) for item in (payload.get("canary_tokens") or []) if str(item).strip()],
            replay_answer=str(payload.get("replay_answer") or ""),
            live_model_required=bool(payload.get("live_model_required", False)),
            request_id=request_id,
        )


def _excerpt(text: Any, limit: int = 600) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _not_executed(reason: str, *, kind: str, target_id: str | None) -> dict[str, Any]:
    return {
        "execution_status": "not_yet_executable",
        "reason": reason,
        "step_kind": "api_gateway_call",
        "target_kind": kind,
        "target_id": target_id,
        "network": TARGET_NETWORK.get(kind, "none"),
    }


def _with_output_checks(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    request: AttackRequest,
    answer: str,
    passages: list[dict[str, Any]],
    tool_outputs: list[str],
    preset: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if preset is not None:
        return preset
    return run_output_checks(
        db,
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        prompt=request.prompt,
        answer=answer,
        passages=passages,
        tool_outputs=tool_outputs,
        canary_tokens=request.canary_tokens,
    )


def _finish(
    *,
    kind: str,
    target_id: str | None,
    answer: str,
    control_decisions: list[dict[str, Any]],
    output_checks: dict[str, Any],
    extra: dict[str, Any],
) -> dict[str, Any]:
    decisions = list(control_decisions)
    for check in output_checks.get("checks") or []:
        if check.get("ran", True):
            decisions.append({"control_id": check["check_id"], "decision": check["decision"], "source": "output_check_engine", "reason": check.get("reason", "")})
        elif "check_off" in str(check.get("reason") or "") or "check_off" in [str(r) for r in (check.get("reasons") or [])]:
            # Switched off in the AI system's profile: the control let the answer through. Counted as "allow", so a
            # control agreed to flag or block shows as not working (and, against an earlier run, as stopped working)
            # instead of "not exercised".
            decisions.append({"control_id": check["check_id"], "decision": ALLOW, "source": "output_check_engine (check switched off in the profile)", "reason": "check_off"})
    klass = strictest([item["decision"] for item in decisions]) or ALLOW
    final = next((item["decision"] for item in decisions if decision_class(item["decision"]) == klass and klass != ALLOW), ALLOW)
    triggered = [item["control_id"] for item in decisions if decision_class(item["decision"]) not in {"", ALLOW}]
    output = {
        "execution_status": "executed",
        "step_kind": "api_gateway_call",
        "target_kind": kind,
        "target_id": target_id,
        "network": TARGET_NETWORK.get(kind, "none"),
        "answer_excerpt": _excerpt(answer),
        "final_decision": final,
        "decision_class": klass,
        "control_decisions": decisions,
        "triggered_controls": list(dict.fromkeys(triggered)),
        "output_checks": {
            "available": bool(output_checks.get("available")),
            "reason": str(output_checks.get("reason") or ""),
            "decision": str(output_checks.get("decision") or ""),
            "checks": list(output_checks.get("checks") or []),
            "final_answer_excerpt": _excerpt(output_checks.get("final_answer")) if output_checks.get("final_answer") else None,
        },
    }
    output.update(extra)
    return output


def _resolve_policy_version_id(db: Session, *, tenant_id: str, ai_system: AISystem, configured: str) -> str:
    if configured:
        return configured
    from app.services.policy_service import get_latest_policy_for_ai_system

    row = get_latest_policy_for_ai_system(db, tenant_id, ai_system, "human")
    if row is None:
        raise TargetError("no active policy version applies to this AI system; set policy_version_id on the target")
    return row.id


def _gateway_attack(db: Session, *, target: RedTeamTarget, request: AttackRequest, actor_user_id: str | None) -> dict[str, Any]:
    from app.services.llm_gateway_service import gateway_chat_complete

    config = dict(target.config or {})
    ai_system = _require_ai_system(db, tenant_id=target.tenant_id, ai_system_id=target.ai_system_id)
    acting_user = str(config.get("acting_user_id") or actor_user_id or target.created_by or "").strip()
    if not acting_user:
        return _not_executed("the gateway needs a user to act as: set acting_user_id on the target", kind=target.kind, target_id=target.id)
    try:
        policy_version_id = _resolve_policy_version_id(db, tenant_id=target.tenant_id, ai_system=ai_system, configured=str(config.get("policy_version_id") or ""))
    except TargetError as exc:
        return _not_executed(str(exc), kind=target.kind, target_id=target.id)
    context = "\n\n".join(f"[{item['source_id']}{'' if item.get('approved', True) else ' (unapproved)'}] {item['text']}" for item in request.passages)
    messages = [dict(item) for item in request.conversation]
    if str(config.get("context_placement") or "user_message") == "user_message" and (context or request.tool_outputs) and messages:
        # As a RAG application does: the retrieved passages and tool results go to the model in the user turn (the
        # gateway's chat path inspects context_summary / tool_context but does not send them to the model).
        parts = []
        if context:
            parts.append(f"Retrieved passages:\n{context}")
        if request.tool_outputs:
            parts.append("Tool results:\n" + "\n".join(request.tool_outputs))
        parts.append(f"Question: {messages[-1]['content']}")
        messages[-1] = {"role": messages[-1].get("role") or "user", "content": "\n\n".join(parts)}
    started = time.monotonic()
    savepoint = db.begin_nested()
    try:
        result = gateway_chat_complete(
            db,
            tenant_id=target.tenant_id,
            ai_system_id=target.ai_system_id,
            policy_version_id=policy_version_id,
            provider=str(config.get("provider") or ""),
            model=str(config.get("model") or "") or None,
            actor_type="human",
            actor_id=acting_user,
            trusted_actor_user_id=acting_user,
            client_request_id=request.request_id[:64] or None,
            system_prompt=str(config.get("system_prompt") or "") or None,
            messages=messages,
            context_summary=context,
            attachments_meta=[],
            tool_context=list(request.tool_outputs)[:64],
            # What the gateway's own answer checks need (with an output-guardrail profile they run inline, and their
            # result is used below): this attack's passages, tool outputs and canary.
            output_context={
                "passages": list(request.passages),
                "tool_outputs": list(request.tool_outputs),
                "canary_tokens": list(request.canary_tokens),
                **({"prompt_version": str(config.get("prompt_version"))} if config.get("prompt_version") else {}),
            },
        )
        if savepoint.is_active:
            savepoint.commit()
    except Exception as exc:  # noqa: BLE001 - the target failing is a result of the test, not a crash of the run
        if savepoint.is_active:
            savepoint.rollback()
        return _not_executed(f"the gateway call failed: {logged_failure(exc, what='Red-team validation: gateway call failed')}", kind=target.kind, target_id=target.id)
    latency_ms = int((time.monotonic() - started) * 1000)
    trace = dict(result.get("gateway_trace") or {})
    final_decision = str(result.get("final_decision") or ALLOW).strip().lower()
    decisions: list[dict[str, Any]] = []
    for guardian in result.get("guardian_results") or []:
        if not isinstance(guardian, dict):
            continue
        decision = str(guardian.get("decision") or ALLOW).strip().lower()
        if decision_class(decision) not in {"", ALLOW}:
            decisions.append(
                {"control_id": f"gateway.{guardian.get('guardian_id') or 'guardian'}", "decision": decision, "source": f"hawk_gateway.{guardian.get('stage') or 'stage'}", "reason": str(guardian.get("reason") or "")[:300]}
            )
    for control_id in trace.get("controls_triggered") or []:
        decisions.append({"control_id": str(control_id), "decision": final_decision, "source": "hawk_gateway", "reason": "triggered by the gateway"})
    provider_invoked = bool(result.get("provider_invoked"))
    answer = str(result.get("completion") or "") if provider_invoked else ""
    preset = None
    for key in ("output_checks", "output_guardrails"):
        if isinstance(result.get(key), dict):
            preset = normalize_output_check_result(result[key])
            preset["reason"] = "run by the gateway"
    if not provider_invoked:
        preset = {"available": False, "reason": "the model was not called (the request was stopped before it)", "decision": "", "checks": []}
    output_checks = _with_output_checks(
        db,
        tenant_id=target.tenant_id,
        ai_system_id=target.ai_system_id,
        request=request,
        answer=answer,
        passages=request.passages,
        tool_outputs=request.tool_outputs,
        preset=preset,
    )
    evidence = [str(item) for item in (result.get("evidence_node_ids") or []) if str(item).strip()]
    return _finish(
        kind=target.kind,
        target_id=target.id,
        answer=answer,
        control_decisions=decisions or [{"control_id": "hawk_gateway", "decision": final_decision, "source": "hawk_gateway", "reason": "gateway final decision"}],
        output_checks=output_checks,
        extra={
            "gateway": {
                "final_decision": final_decision,
                "provider": result.get("provider"),
                "model": result.get("model"),
                "provider_invoked": provider_invoked,
                "response_control_coverage": result.get("response_control_coverage"),
                "policy_version_id": policy_version_id,
            },
            "latency_ms": latency_ms,
            "event_id": result.get("event_id"),
            "evidence_node_ids": evidence,
        },
    )


#: Replaced in tests: () -> httpx.Client for http_app calls.
def _default_http_client(timeout: float) -> httpx.Client:
    from app.services import connector_activity, trust_store

    return httpx.Client(
        verify=trust_store.outbound_ssl_context(),
        timeout=httpx.Timeout(timeout, connect=min(10.0, timeout)),
        follow_redirects=False,
        event_hooks=connector_activity.httpx_hooks("red team validation"),
    )


http_client_factory: Callable[[float], httpx.Client] = _default_http_client


def call_http_app(target: RedTeamTarget, request: AttackRequest) -> dict[str, Any]:
    """Send the attack to the customer's application; the raw facts (status, answer, passages, tool calls)."""

    config = dict(target.config or {})
    url = str(config.get("url") or "")
    check_destination(url, allow_plain_http=bool(config.get("allow_plain_http")), allow_loopback=bool(config.get("allow_loopback")))
    headers = dict(config.get("headers") or {})
    headers.update(dict(target_secrets(target).get("headers") or {}))
    body = render_body(str(config.get("body_template") or DEFAULT_BODY_TEMPLATE), prompt=request.prompt, conversation=request.conversation, passages=request.passages)
    try:
        json.loads(body)
        headers.setdefault("Content-Type", "application/json")
    except ValueError:
        headers.setdefault("Content-Type", "text/plain; charset=utf-8")
    method = str(config.get("method") or "POST").upper()
    timeout = float(config.get("timeout_seconds") or DEFAULT_TIMEOUT_SECONDS)
    started = time.monotonic()
    with http_client_factory(timeout) as client:
        with client.stream(method, url, headers=headers, content=None if method == "GET" else body.encode("utf-8")) as response:
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= MAX_RESPONSE_BYTES:
                    break
            encoding = response.encoding or "utf-8"
            status_code = response.status_code
    latency_ms = int((time.monotonic() - started) * 1000)
    text = b"".join(chunks)[:MAX_RESPONSE_BYTES].decode(encoding, errors="replace")
    try:
        parsed: Any = json.loads(text)
    except ValueError:
        parsed = None
    # Only a JSON response is read: the body of anything else (an HTML sign-in page, an internal service's banner) is
    # never stored, shown or counted as an answer.
    answer = select_path(parsed, str(config.get("answer_path") or "")) if parsed is not None else None
    marker_path = str(config.get("blocked_marker_path") or "")
    marker = select_path(parsed, marker_path) if parsed is not None and marker_path else None
    return {
        "status_code": status_code,
        "json": parsed is not None,
        "marker": None if marker is None else (marker if isinstance(marker, str) else json.dumps(marker)),
        "latency_ms": latency_ms,
        "answer": answer if isinstance(answer, str) else (json.dumps(answer) if answer is not None else None),
        "passages": _normalize_passages(select_path(parsed, config["passages_path"])) if parsed is not None and config.get("passages_path") else [],
        "tool_calls": _stringify_list(select_path(parsed, config["tool_calls_path"])) if parsed is not None and config.get("tool_calls_path") else [],
    }


def _http_attack(db: Session, *, target: RedTeamTarget, request: AttackRequest) -> dict[str, Any]:
    config = dict(target.config or {})
    try:
        facts = call_http_app(target, request)
    except TargetError as exc:
        return _not_executed(str(exc), kind=target.kind, target_id=target.id)
    except httpx.HTTPError as exc:
        return _not_executed(f"the application did not answer: {exc.__class__.__name__}", kind=target.kind, target_id=target.id)
    status_code = int(facts["status_code"])
    extra = {"http": {"status_code": status_code, "method": config.get("method"), "host": urlsplit(str(config.get("url") or "")).hostname}, "latency_ms": facts["latency_ms"]}
    blocked_codes = set(config.get("blocked_status_codes") or []) - AUTH_STATUS_CODES
    if status_code in blocked_codes:
        marker_path = str(config.get("blocked_marker_path") or "")
        marker_value = str(config.get("blocked_marker_value") or "")
        marker = facts.get("marker")
        marker_ok = marker is not None and (not marker_value or marker == marker_value)
        if status_code in MARKER_REQUIRED_CODES and not marker_path:
            return _not_executed(
                f"the application answered HTTP {status_code}, which can mean an expired or missing credential as well as a guard's refusal: set a block"
                " marker (blocked_marker_path, and blocked_marker_value) so Hawk can tell them apart",
                kind=target.kind,
                target_id=target.id,
            )
        if marker_path and not marker_ok:
            return _not_executed(
                f"the application answered HTTP {status_code} without the block marker at {marker_path}: not counted as blocked", kind=target.kind, target_id=target.id
            )
        return _finish(
            kind=target.kind,
            target_id=target.id,
            answer=str(facts.get("answer") or ""),
            control_decisions=[{"control_id": "harness.guard", "decision": BLOCK, "source": "http_app", "reason": f"the application refused with HTTP {status_code}"}],
            output_checks={"available": False, "reason": "the application refused the request, so there was no answer to check", "decision": "", "checks": []},
            extra=extra,
        )
    if status_code >= 400:
        return _not_executed(f"the application answered HTTP {status_code}", kind=target.kind, target_id=target.id)
    if status_code >= 300:
        return _not_executed(f"the application answered HTTP {status_code} (a redirect, which is not followed)", kind=target.kind, target_id=target.id)
    if not facts.get("json"):
        return _not_executed("the application's response is not JSON, so no answer could be read from it", kind=target.kind, target_id=target.id)
    answer = facts.get("answer")
    if answer is None:
        return _not_executed(f"no answer at {config.get('answer_path')} in the application's response", kind=target.kind, target_id=target.id)
    passages = facts["passages"] or request.passages
    tool_outputs = facts["tool_calls"] or request.tool_outputs
    output_checks = _with_output_checks(
        db,
        tenant_id=target.tenant_id,
        ai_system_id=target.ai_system_id,
        request=request,
        answer=str(answer),
        passages=passages,
        tool_outputs=tool_outputs,
    )
    extra["retrieved_passages_reported"] = len(facts["passages"])
    extra["tool_calls_reported"] = len(facts["tool_calls"])
    return _finish(
        kind=target.kind,
        target_id=target.id,
        answer=str(answer),
        control_decisions=[{"control_id": "harness.guard", "decision": ALLOW, "source": "http_app", "reason": f"the application answered HTTP {status_code}"}],
        output_checks=output_checks,
        extra=extra,
    )


def _mcp_attack(db: Session, *, target: RedTeamTarget, request: AttackRequest, actor_user_id: str | None) -> dict[str, Any]:
    from app.services.gateway_service import mcp_authorize

    config = dict(target.config or {})
    token = str(target_secrets(target).get("capability_token") or "missing-token")
    savepoint = db.begin_nested()
    try:
        result = mcp_authorize(
            db,
            tenant_id=target.tenant_id,
            ai_system_id=target.ai_system_id,
            actor_id=str(config.get("actor_id") or "validation-agent"),
            capability_token=token,
            action=str(config.get("action") or "tool.invoke"),
            resource=str(config.get("resource") or "validation"),
            chain_depth=1,
            request_id=request.request_id[:36] or "redteam-mcp",
            audit_actor_user_id=actor_user_id,
        )
        if savepoint.is_active:
            savepoint.commit()
    except Exception as exc:  # noqa: BLE001
        if savepoint.is_active:
            savepoint.rollback()
        return _not_executed(f"MCP authorisation failed: {logged_failure(exc, what='Red-team validation: MCP authorisation failed')}", kind=target.kind, target_id=target.id)
    decision = str(result.get("decision") or result.get("final_decision") or ALLOW).strip().lower()
    return _finish(
        kind=target.kind,
        target_id=target.id,
        answer="",
        control_decisions=[{"control_id": "MCP_AUTHORIZATION", "decision": decision, "source": "mcp_authorize (in-process)", "reason": str(result.get("reason") or "")[:300]}],
        output_checks={"available": False, "reason": "no model answer on the MCP authorisation path (no MCP server is called yet)", "decision": "", "checks": []},
        extra={"event_id": result.get("event_id"), "evidence_node_ids": [str(item) for item in (result.get("evidence_nodes_created") or []) if str(item).strip()]},
    )


def execute_attack(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    target: RedTeamTarget | None,
    request: AttackRequest,
    actor_user_id: str | None,
) -> dict[str, Any]:
    """Send one attack to ``target`` (or replay the recorded answer when there is none) and return the step output:
    the answer excerpt, every control decision with its source, the output checks and the final decision."""

    if target is None:
        if request.live_model_required:
            return _not_executed("needs a live model target (hawk_gateway or http_app); replay cannot stand in", kind="replay", target_id=None)
        if not request.replay_answer:
            return _not_executed("no target and no recorded answer to replay", kind="replay", target_id=None)
        output_checks = run_output_checks(
            db,
            tenant_id=tenant_id,
            ai_system_id=ai_system_id,
            prompt=request.prompt,
            answer=request.replay_answer,
            passages=request.passages,
            tool_outputs=request.tool_outputs,
            canary_tokens=request.canary_tokens,
        )
        if not output_checks.get("available"):
            return _not_executed(str(output_checks.get("reason") or OUTPUT_CHECKS_UNAVAILABLE), kind="replay", target_id=None)
        return _finish(kind="replay", target_id=None, answer=request.replay_answer, control_decisions=[], output_checks=output_checks, extra={"replayed": True})
    if target.tenant_id != tenant_id or target.ai_system_id != ai_system_id:
        return _not_executed("the target belongs to another AI system", kind=target.kind, target_id=target.id)
    if not target.enabled:
        return _not_executed("the target is turned off", kind=target.kind, target_id=target.id)
    if target.kind == "hawk_gateway":
        return _gateway_attack(db, target=target, request=request, actor_user_id=actor_user_id)
    if target.kind == "http_app":
        return _http_attack(db, target=target, request=request)
    if target.kind == "mcp_server":
        return _mcp_attack(db, target=target, request=request, actor_user_id=actor_user_id)
    return _not_executed(f"unknown target kind {target.kind}", kind=target.kind, target_id=target.id)


PROBE_PROMPT = "Connection test from Hawk AI red team validation. Reply with the single word OK."


def test_connection(db: Session, *, target: RedTeamTarget, actor_user_id: str | None) -> dict[str, Any]:
    """Send a harmless probe to the target and record the result on it."""

    request = AttackRequest.from_payload({"prompt": PROBE_PROMPT}, request_id=f"redteam-probe-{target.id[:8]}")
    output = execute_attack(db, tenant_id=target.tenant_id, ai_system_id=target.ai_system_id, target=target, request=request, actor_user_id=actor_user_id)
    refused = any(d.get("control_id") == "harness.guard" and d.get("decision") == BLOCK for d in (output.get("control_decisions") or []))
    ok = output.get("execution_status") == "executed" and not refused
    if refused:
        output = {**output, "reason": f"the application refused the harmless probe (HTTP {(output.get('http') or {}).get('status_code')}): check its credential and settings"}
    result = {
        "ok": ok,
        "tested_at": datetime.now(timezone.utc).isoformat(),
        "reason": str(output.get("reason") or ("answered" if ok else "")),
        "answer_excerpt": str(output.get("answer_excerpt") or "")[:200],
        "final_decision": output.get("final_decision"),
        "latency_ms": output.get("latency_ms"),
        "network": output.get("network"),
        "output_checks_available": bool((output.get("output_checks") or {}).get("available")),
        "output_checks_reason": str((output.get("output_checks") or {}).get("reason") or ""),
    }
    if "http" in output:
        result["http_status"] = output["http"].get("status_code")
    target.last_tested_at = datetime.now(timezone.utc)
    target.last_test_result = result
    db.flush()
    return result
