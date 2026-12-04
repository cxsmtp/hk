"""Application keys for the gateway (app/db/models/model_endpoint.py GatewayAppKey).

An application calls the gateway with a key of its own instead of a person's sign-in:

    Authorization: Bearer hk_app_<12 hex>_<secret>      or      X-Hawk-App-Key: hk_app_<12 hex>_<secret>

A key belongs to one tenant and one AI system (and optionally one policy version). The AI system and policy version
of each call come from the key: values in the body must match them or be left out. The key reaches only the gateway's
call routes (APP_KEY_ROUTE_SCOPES), narrowed further by the scopes it was given; every other route refuses it, before
any route code runs (app/main.py app_key_route_fence, then app/core/tenant.py require_tenant). It is stored as a
SHA-256 hash, the whole key is shown once when it is made, and only its prefix afterwards. It can expire and be revoked,
records when it was last used and has a per-key rate limit (calls per minute, per API process).

Calls made with a key act on the authority of the person who made it, who must still be an active member of the tenant
holding gateway.operate; the gateway's evidence names the key as the actor's claim.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.model_endpoint import GatewayAppKey
from app.services.rate_limit_service import TenantRateLimiter


APP_KEY_PREFIX = "hk_app_"
APP_KEY_HEADER = "X-Hawk-App-Key"

#: The only routes an application key reaches (POST only), and the scope each needs.
APP_KEY_ROUTE_SCOPES: dict[str, str] = {
    "/openai-compatible/v1/chat/completions": "chat_completions",
    "/llm-gateway/v1/chat/completions": "chat_completions",
    "/llm-gateway/chat/complete": "llm_gateway",
    "/llm-gateway/request": "llm_gateway",
    "/llm-gateway/response": "llm_gateway",
    "/output-guardrails/check": "output_guardrails",
}
APP_KEY_SCOPES = ("chat_completions", "llm_gateway", "output_guardrails")
#: What a key's context holds: nothing beyond using the gateway.
APP_KEY_PERMISSIONS = frozenset({"gateway.operate"})
DEFAULT_RATE_LIMIT_PER_MINUTE = 120
MAX_RATE_LIMIT_PER_MINUTE = 6000
_LAST_USED_RESOLUTION = timedelta(seconds=60)

app_key_rate_limiter = TenantRateLimiter()


@dataclass(frozen=True)
class AppKeyPrincipal:
    key_id: str
    key_prefix: str
    tenant_id: str
    ai_system_id: str
    policy_version_id: str | None
    created_by_user_id: str
    scopes: tuple[str, ...]


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def new_key() -> tuple[str, str]:
    """A new key and its public prefix."""

    public = secrets.token_hex(6)
    prefix = f"{APP_KEY_PREFIX}{public}"
    return f"{prefix}_{secrets.token_urlsafe(32)}", prefix


def credential_from_request(request: Request) -> str | None:
    """The application key the request carries, if any (header first, then a bearer token that looks like one)."""

    header = str(request.headers.get(APP_KEY_HEADER) or "").strip()
    if header:
        return header
    authorization = str(request.headers.get("Authorization") or "").strip()
    scheme, _, value = authorization.partition(" ")
    value = value.strip()
    if scheme.lower() == "bearer" and value.startswith(APP_KEY_PREFIX):
        return value
    return None


def route_scope(method: str, path: str) -> str | None:
    if str(method or "").upper() != "POST":
        return None
    normalized = path.rstrip("/") or "/"
    return APP_KEY_ROUTE_SCOPES.get(normalized)


def normalize_scopes(scopes: list[str] | None) -> list[str]:
    if not scopes:
        return list(APP_KEY_SCOPES)
    out: list[str] = []
    for scope in scopes:
        value = str(scope or "").strip().lower()
        if value not in APP_KEY_SCOPES:
            raise ValueError(f"Unknown scope '{value}'. Scopes: {', '.join(APP_KEY_SCOPES)}.")
        if value not in out:
            out.append(value)
    return out


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def serialize(row: GatewayAppKey, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    expires_at = _aware(row.expires_at)
    state = "revoked" if row.revoked_at else ("expired" if expires_at and expires_at <= now else "active")
    return {
        "id": row.id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "ai_system_id": row.ai_system_id,
        "policy_version_id": row.policy_version_id,
        "scopes": list(row.scopes or []),
        "rate_limit_per_minute": row.rate_limit_per_minute,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "revoked_at": _aware(row.revoked_at).isoformat() if row.revoked_at else None,
        "last_used_at": _aware(row.last_used_at).isoformat() if row.last_used_at else None,
        "created_by_user_id": row.created_by_user_id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "state": state,
    }


def create_key(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    policy_version_id: str | None,
    name: str,
    scopes: list[str] | None,
    expires_at: datetime | None,
    rate_limit_per_minute: int | None,
    created_by_user_id: str,
) -> tuple[GatewayAppKey, str]:
    clean_name = str(name or "").strip()
    if not clean_name or len(clean_name) > 255:
        raise ValueError("A name of 1 to 255 characters is required.")
    expires = _aware(expires_at)
    if expires is not None and expires <= datetime.now(timezone.utc):
        raise ValueError("The expiry must be in the future.")
    limit = int(rate_limit_per_minute or DEFAULT_RATE_LIMIT_PER_MINUTE)
    if not 1 <= limit <= MAX_RATE_LIMIT_PER_MINUTE:
        raise ValueError(f"The rate limit must be between 1 and {MAX_RATE_LIMIT_PER_MINUTE} calls per minute.")
    raw_key, prefix = new_key()
    row = GatewayAppKey(
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        policy_version_id=policy_version_id or None,
        name=clean_name,
        key_prefix=prefix,
        key_hash=hash_key(raw_key),
        scopes=normalize_scopes(scopes),
        rate_limit_per_minute=limit,
        expires_at=expires,
        created_by_user_id=created_by_user_id,
    )
    db.add(row)
    db.flush()
    return row, raw_key


def _refuse(code: str, message: str, status_code: int = status.HTTP_401_UNAUTHORIZED, headers: dict[str, str] | None = None):
    return HTTPException(status_code=status_code, detail={"code": code, "message": message}, headers=headers)


def authenticate(db: Session, *, raw_key: str, method: str, path: str, x_tenant_id: str | None) -> tuple[AppKeyPrincipal, GatewayAppKey]:
    """The key's principal, or an HTTPException (401 unknown/expired/revoked, 403 out of scope, 429 over its limit)."""

    scope = route_scope(method, path)
    if scope is None:
        raise _refuse("app_key_route_not_allowed", "Application keys can only call the gateway's model routes.", status.HTTP_403_FORBIDDEN)
    if not raw_key.startswith(APP_KEY_PREFIX) or len(raw_key) > 256:
        raise _refuse("invalid_app_key", "Invalid application key.")
    row = db.scalar(select(GatewayAppKey).where(GatewayAppKey.key_hash == hash_key(raw_key)))
    if row is None:
        raise _refuse("invalid_app_key", "Invalid application key.")
    now = datetime.now(timezone.utc)
    if row.revoked_at is not None:
        raise _refuse("app_key_revoked", "This application key has been revoked.")
    expires = _aware(row.expires_at)
    if expires is not None and expires <= now:
        raise _refuse("app_key_expired", "This application key has expired.")
    if x_tenant_id and x_tenant_id != row.tenant_id:
        raise _refuse("tenant_mismatch", "X-Tenant-ID does not match the application key's tenant.", status.HTTP_403_FORBIDDEN)
    if scope not in (row.scopes or []):
        raise _refuse("app_key_scope", f"This application key does not have the '{scope}' scope.", status.HTTP_403_FORBIDDEN)
    allowed, retry_after = app_key_rate_limiter.check_and_consume(
        route_key="gateway_app_key",
        tenant_id=row.id,
        qps_limit=int(row.rate_limit_per_minute or DEFAULT_RATE_LIMIT_PER_MINUTE),
        window_seconds=60.0,
    )
    if not allowed:
        raise _refuse(
            "app_key_rate_limited",
            "This application key is over its rate limit.",
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(max(1, int(retry_after + 0.999)))},
        )
    last_used = _aware(row.last_used_at)
    if last_used is None or now - last_used >= _LAST_USED_RESOLUTION:
        row.last_used_at = now
        db.commit()
    principal = AppKeyPrincipal(
        key_id=row.id,
        key_prefix=row.key_prefix,
        tenant_id=row.tenant_id,
        ai_system_id=row.ai_system_id,
        policy_version_id=row.policy_version_id,
        created_by_user_id=row.created_by_user_id,
        scopes=tuple(row.scopes or []),
    )
    return principal, row


def principal_of(ctx: Any) -> AppKeyPrincipal | None:
    value = getattr(ctx, "app_key", None)
    return value if isinstance(value, AppKeyPrincipal) else None


def bind_ids(ctx: Any, *, ai_system_id: str | None, policy_version_id: str | None, tenant_id: str | None = None) -> tuple[str, str]:
    """The AI system and policy version of a call. With an application key they come from the key, and values the
    caller sent must match (403 otherwise); without one, the caller's values are returned unchanged.

    For other gateway routes that accept application keys (e.g. /output-guardrails/check)."""

    principal = principal_of(ctx)
    ai_value = str(ai_system_id or "").strip()
    policy_value = str(policy_version_id or "").strip()
    if principal is None:
        return ai_value, policy_value
    if tenant_id and str(tenant_id).strip() and str(tenant_id).strip() != principal.tenant_id:
        raise _refuse("app_key_binding_mismatch", "tenant_id does not match the application key.", status.HTTP_403_FORBIDDEN)
    if ai_value and ai_value != principal.ai_system_id:
        raise _refuse("app_key_binding_mismatch", "ai_system_id does not match the application key.", status.HTTP_403_FORBIDDEN)
    if principal.policy_version_id:
        if policy_value and policy_value != principal.policy_version_id:
            raise _refuse("app_key_binding_mismatch", "policy_version_id does not match the application key.", status.HTTP_403_FORBIDDEN)
        policy_value = principal.policy_version_id
    return principal.ai_system_id, policy_value


def check_body_binding(ctx: Any, body: dict[str, Any]) -> None:
    """Refuse a body whose ids (top level or OpenAI-style metadata) differ from the key's."""

    if principal_of(ctx) is None or not isinstance(body, dict):
        return
    metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
    for source in (body, metadata):
        bind_ids(
            ctx,
            ai_system_id=_str_or_none(source.get("ai_system_id")),
            policy_version_id=_str_or_none(source.get("policy_version_id")),
            tenant_id=_str_or_none(source.get("tenant_id")),
        )


def _str_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)
