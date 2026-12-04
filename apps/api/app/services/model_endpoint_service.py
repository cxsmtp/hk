"""Model endpoints of AI systems: where the gateway sends one AI system's model calls (app/db/models/model_endpoint.py).

An AI system may name its own model: a hosted provider (OpenAI, Anthropic, Azure OpenAI, Gemini) with its own key, or
an OpenAI-compatible server the customer runs (vLLM, Ollama, TGI, LM Studio, a fine-tuned model behind any of them).
When one is set, the gateway's chat calls for that system go there (llm_gateway_service._load_provider); when none is
set, the global provider settings apply as before. The gateway's guards (transport, route policy and its provider
allow-list, input and output checks) apply to these calls exactly as to the others.

The credential is encrypted with CONNECTOR_SECRETS_KEY (connector_secret_service) and never leaves the server: the API
shows only its last four characters, and errors from a connection test name the kind of failure, never the upstream's
body.

Base URLs: http or https only, no user name or password, no query string or fragment (a key must not ride in the URL).
Link-local and cloud metadata addresses are refused, to keep the server from being turned against its own cloud
metadata service (169.254.0.0/16 including 169.254.169.254, fe80::/10, fd00:ec2::254, metadata.google.internal and
the like), whether written as an address or as a name that resolves to one. Private ranges (10/8, 172.16/12,
192.168/16, fc00::/7) and loopback are deliberately allowed: that is where self-hosted models live, and only owners
and admins can set an endpoint. The check is repeated before every call, since a name can start resolving elsewhere
(a name that changes its answer between this check and the connection itself is not caught; the HTTP clients do not
follow redirects).
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.model_endpoint import AISystemModelEndpoint
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets


PROVIDER_KINDS = ("openai", "anthropic", "azure_openai", "gemini", "openai_compatible")
RESERVED_PROVIDER_KINDS = ("bedrock",)
#: The provider name the gateway's guards and evidence see for each kind (route policy provider allow-lists name these).
GATEWAY_PROVIDER_NAME = {
    "openai": "openai",
    "anthropic": "anthropic",
    "azure_openai": "azure_openai",
    "gemini": "gemini",
    "openai_compatible": "openai_compatible",
}
DEFAULT_BASE_URL = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}
BASE_URL_REQUIRED = frozenset({"azure_openai", "openai_compatible"})
CREDENTIAL_REQUIRED = frozenset({"openai", "anthropic", "azure_openai", "gemini"})
MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS = 1, 600

# Never reachable through an endpoint, whatever the policy: link-local (where cloud metadata services answer) and the
# AWS IPv6 metadata address. 0.0.0.0 and :: are refused too (they reach the server itself in surprising ways).
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("::/128"),
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
    }
)
_STATUS_RE = re.compile(r"status (\d{3})")


class EndpointValidationError(ValueError):
    """A model endpoint setting that cannot be accepted; the message is safe to show."""


class EndpointUnavailableError(ValueError):
    """The AI system's endpoint cannot be used for a call right now; the message is safe to show."""


def _blocked_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in _BLOCKED_NETWORKS if network.version == address.version)


def _resolve(host: str) -> list[str]:
    """The addresses a host name resolves to (empty when it does not resolve here; the call will fail on its own)."""

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return [str(info[4][0]) for info in infos]


#: Replaced in tests.
resolve_host: Callable[[str], list[str]] = _resolve


def assert_safe_base_url(url: str) -> str:
    """The URL, normalised (no trailing slash), or EndpointValidationError when it may not be used."""

    raw = str(url or "").strip()
    if not raw:
        raise EndpointValidationError("A base URL is required.")
    if len(raw) > 2048:
        raise EndpointValidationError("The base URL is too long.")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise EndpointValidationError("The base URL is not a valid URL.") from exc
    del port
    if parts.scheme.lower() not in {"http", "https"}:
        raise EndpointValidationError("The base URL must start with http:// or https://.")
    if parts.username or parts.password:
        raise EndpointValidationError("The base URL must not carry a user name or password; set the credential instead.")
    if parts.query or parts.fragment:
        raise EndpointValidationError("The base URL must not carry a query string or fragment.")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise EndpointValidationError("The base URL has no host.")
    if host in _BLOCKED_HOSTNAMES:
        raise EndpointValidationError("Cloud metadata addresses cannot be used as model endpoints.")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    candidates = [literal] if literal is not None else []
    if literal is None:
        for value in resolve_host(host):
            try:
                candidates.append(ipaddress.ip_address(value.split("%", 1)[0]))
            except ValueError:
                continue
    if any(_blocked_address(address) for address in candidates):
        raise EndpointValidationError("Link-local and cloud metadata addresses cannot be used as model endpoints.")
    return raw.rstrip("/")


def _clean(value: Any, *, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) > limit:
        raise EndpointValidationError("A value is too long.")
    return text


def validate_settings(values: dict[str, Any]) -> dict[str, Any]:
    """The endpoint settings, checked and normalised (without the credential)."""

    kind = str(values.get("provider_kind") or "").strip().lower()
    if kind in RESERVED_PROVIDER_KINDS:
        raise EndpointValidationError(f"Provider kind '{kind}' is not supported yet.")
    if kind not in PROVIDER_KINDS:
        raise EndpointValidationError(f"Provider kind must be one of: {', '.join(PROVIDER_KINDS)}.")
    model_name = _clean(values.get("model_name"), limit=255)
    if not model_name:
        raise EndpointValidationError("A model name is required.")
    base_url = _clean(values.get("base_url"), limit=2048)
    if base_url:
        base_url = assert_safe_base_url(base_url)
    elif kind in BASE_URL_REQUIRED:
        raise EndpointValidationError(f"A base URL is required for {kind}.")
    deployment = _clean(values.get("azure_deployment"), limit=255)
    api_version = _clean(values.get("azure_api_version"), limit=64)
    if kind == "azure_openai" and (not deployment or not api_version):
        raise EndpointValidationError("Azure OpenAI needs the deployment name and the API version.")
    if deployment and not re.fullmatch(r"[A-Za-z0-9._-]+", deployment):
        raise EndpointValidationError("The deployment name may hold letters, digits, dots, dashes and underscores only.")
    try:
        raw_timeout = values.get("timeout_secs")
        timeout = 30 if raw_timeout is None or raw_timeout == "" else int(raw_timeout)
    except (TypeError, ValueError) as exc:
        raise EndpointValidationError("The timeout must be a number of seconds.") from exc
    if not MIN_TIMEOUT_SECS <= timeout <= MAX_TIMEOUT_SECS:
        raise EndpointValidationError(f"The timeout must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS} seconds.")
    return {
        "provider_kind": kind,
        "base_url": base_url,
        "model_name": model_name,
        "model_version_label": _clean(values.get("model_version_label"), limit=128),
        "azure_deployment": deployment if kind == "azure_openai" else "",
        "azure_api_version": api_version if kind == "azure_openai" else "",
        "timeout_secs": timeout,
        "allow_plain_http": bool(values.get("allow_plain_http")),
        "enabled": bool(values.get("enabled", True)),
    }


def set_credential(row: AISystemModelEndpoint, credential: str | None) -> None:
    """Store a credential encrypted (an empty value removes it)."""

    value = str(credential or "").strip()
    if not value:
        row.credential_encrypted = None
        row.credential_last4 = ""
        return
    if len(value) > 8192:
        raise EndpointValidationError("The credential is too long.")
    row.credential_encrypted = encrypt_connector_secrets({"api_key": value})
    row.credential_last4 = value[-4:] if len(value) >= 8 else ""


def credential_of(row: AISystemModelEndpoint) -> str:
    if not row.credential_encrypted:
        return ""
    return str(decrypt_connector_secrets(row.credential_encrypted).get("api_key") or "")


def check_ready(row: AISystemModelEndpoint) -> None:
    """EndpointValidationError when the stored settings are incomplete (no credential where one is needed)."""

    if row.provider_kind in CREDENTIAL_REQUIRED and not row.credential_encrypted:
        raise EndpointValidationError(f"A credential is required for {row.provider_kind}.")


def serialize(row: AISystemModelEndpoint) -> dict[str, Any]:
    return {
        "id": row.id,
        "ai_system_id": row.ai_system_id,
        "provider_kind": row.provider_kind,
        "gateway_provider": GATEWAY_PROVIDER_NAME.get(row.provider_kind, row.provider_kind),
        "base_url": row.base_url,
        "effective_base_url": effective_base_url(row),
        "model_name": row.model_name,
        "model_version_label": row.model_version_label,
        "azure_deployment": row.azure_deployment,
        "azure_api_version": row.azure_api_version,
        "has_credential": bool(row.credential_encrypted),
        "credential_last4": row.credential_last4,
        "timeout_secs": row.timeout_secs,
        "allow_plain_http": bool(row.allow_plain_http),
        "enabled": bool(row.enabled),
        "last_test_at": row.last_test_at.isoformat() if row.last_test_at else None,
        "last_test_ok": row.last_test_ok,
        "last_test_summary": dict(row.last_test_summary or {}),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def effective_base_url(row: AISystemModelEndpoint) -> str:
    if row.base_url:
        return row.base_url
    return DEFAULT_BASE_URL.get(row.provider_kind, "")


def get_for_ai_system(db: Session, *, tenant_id: str, ai_system_id: str) -> AISystemModelEndpoint | None:
    return db.scalar(
        select(AISystemModelEndpoint).where(
            AISystemModelEndpoint.tenant_id == tenant_id,
            AISystemModelEndpoint.ai_system_id == ai_system_id,
        )
    )


def endpoint_for_call(db: Session, *, tenant_id: str, ai_system_id: str) -> AISystemModelEndpoint | None:
    """The endpoint the gateway must use for this AI system's model calls, or None for the global settings.

    A turned-off endpoint refuses the call rather than falling back to the global provider: the administrator chose
    this system's model, and its data must not silently go elsewhere. Deleting the endpoint restores the global one."""

    row = get_for_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    if row is None:
        return None
    if not row.enabled:
        raise EndpointUnavailableError("This AI system's model endpoint is turned off.")
    if row.provider_kind in RESERVED_PROVIDER_KINDS or row.provider_kind not in PROVIDER_KINDS:
        raise EndpointUnavailableError(f"Provider kind '{row.provider_kind}' is not supported yet.")
    try:
        check_ready(row)
        if row.base_url:
            assert_safe_base_url(row.base_url)
    except EndpointValidationError as exc:
        raise EndpointUnavailableError(str(exc)) from exc
    return row


def build_provider(row: AISystemModelEndpoint, *, max_tokens: int | None = None):
    """The provider client for this endpoint (the same clients as the global settings use)."""

    from app.services.brain.providers.anthropic_provider import AnthropicProvider
    from app.services.brain.providers.gemini_provider import GeminiProvider
    from app.services.brain.providers.openai_provider import OpenAIProvider

    kind = row.provider_kind
    key = credential_of(row)
    common = {
        "timeout_secs": int(row.timeout_secs or settings.llm_timeout_secs),
        "temperature": settings.llm_temperature,
        "max_tokens": int(max_tokens or settings.llm_max_tokens),
    }
    if kind in {"openai", "openai_compatible"}:
        return OpenAIProvider(api_key=key, model=row.model_name, base_url=row.base_url or None, **common)
    if kind == "azure_openai":
        base = f"{row.base_url.rstrip('/')}/openai/deployments/{row.azure_deployment}"
        return OpenAIProvider(api_key=key, model=row.model_name, base_url=base, api_version=row.azure_api_version, **common)
    if kind == "anthropic":
        return AnthropicProvider(api_key=key, model=row.model_name, base_url=row.base_url or None, **common)
    if kind == "gemini":
        return GeminiProvider(api_key=key, model=row.model_name, base_url=row.base_url or None, **common)
    raise EndpointUnavailableError(f"Provider kind '{kind}' is not supported yet.")


def safe_error(exc: BaseException, *, credential: str = "") -> str:
    """What went wrong, in words that carry no upstream body and no secret."""

    text = str(exc or "")
    lowered = text.lower()
    status = _STATUS_RE.search(text)
    if status:
        code = int(status.group(1))
        hint = {401: " (the credential was refused)", 403: " (access refused)", 404: " (wrong URL, model or deployment)", 429: " (rate limited)"}.get(code, "")
        message = f"The model endpoint answered HTTP {code}{hint}."
    elif "timed out" in lowered or "timeout" in lowered:
        message = "The model endpoint did not answer in time."
    elif "connect" in lowered or "name or service" in lowered or "resolve" in lowered or "network" in lowered:
        message = "Could not connect to the model endpoint."
    elif isinstance(exc, (EndpointValidationError, EndpointUnavailableError)):
        message = text
    else:
        message = "The model endpoint's answer could not be read."
    if credential and credential in message:
        message = message.replace(credential, "[redacted]")
    return message


def probe_connection(row: AISystemModelEndpoint) -> dict[str, Any]:
    """Send one tiny request to the endpoint and report how it went (latency, the model that answered, the error)."""

    started = time.perf_counter()
    credential = ""
    model_reported = ""
    try:
        check_ready(row)
        if row.base_url:
            assert_safe_base_url(row.base_url)
        credential = credential_of(row)
        provider = build_provider(row, max_tokens=8)
        system_prompt, user_prompt = "Reply with the single word OK.", "ping"
        if hasattr(provider, "_chat_completion"):
            body = provider._chat_completion(system_prompt=system_prompt, user_prompt=user_prompt)
            provider._extract_text_content(body)
            model_reported = str(body.get("model") or "")
        elif hasattr(provider, "_messages"):
            body = provider._messages(system_prompt=system_prompt, user_prompt=user_prompt)
            provider._extract_text(body)
            model_reported = str(body.get("model") or "")
        else:
            body = provider._generate(system_prompt=system_prompt, user_prompt=user_prompt)
            provider._extract_text(body)
            model_reported = str(body.get("modelVersion") or "")
        ok, error = True, None
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        ok, error = False, safe_error(exc, credential=credential)
    latency_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "ok": ok,
        "latency_ms": latency_ms,
        "model_configured": row.model_name,
        "model_reported": model_reported[:255],
        "provider_kind": row.provider_kind,
        "error": error,
        "tested_at": datetime.now(timezone.utc).isoformat(),
    }
