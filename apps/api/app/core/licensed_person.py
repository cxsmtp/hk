"""Counting the people who use AI through Hawk AI, and refusing them when the licence is full
(app/services/licence_usage_service.py, https://docs.cyquake.com/t/licence).

Dependencies for the routes where a person uses AI:

- ``browser_ai_use("browser" | "desktop")``: the extension's telemetry and prompt checks (and the desktop guard's).
  The person is the signed-in user; for a service identity (a device), the ``user_email`` the client sends. The
  extension's own lifecycle events (installed, heartbeat, policy sync) are not AI use: never counted or refused.
- ``gateway_ai_use``: LLM gateway calls. The person is the signed-in user; with an application key, the person the
  call names (``actor_id`` / ``user_id``, or ``metadata.actor_id`` / ``metadata.user_id``, when it is an email and the
  actor type is human). A call made for no person (the key's service identity) is not counted.

When the licence is full (after the grace period) the request is refused with 403
``{"detail": {"licensed": false, "reason": "licence_full", "message": "..."}}``.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.tenant import TenantContext, require_tenant
from app.db.session import get_db
from app.services import licence_usage_service


def _refused(decision: licence_usage_service.Decision) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={"licensed": False, "reason": decision.reason, "message": decision.message},
    )


async def _body(request: Request) -> dict[str, Any]:
    try:
        raw = await request.body()
        value = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _email_like(value: Any) -> str:
    text = str(value or "").strip()
    return text if "@" in text and len(text) <= 320 else ""


def _who(ctx: TenantContext) -> tuple[bool, str, str | None, str]:
    """Who the context's user is, read off the event loop: after the tenant context's commit the user and tenant are
    reloaded from the database on first use, and that must not block every other request (load test, HK-00.03.66)."""
    user = ctx.user
    tenant_id = ctx.tenant.id
    if licence_usage_service.is_person(user):
        return True, user.email, user.id, tenant_id
    return False, "", None, tenant_id


def _count(db: Session, *, email: str, user_id: str | None, tenant_id: str, source: str) -> None:
    licence_usage_service.admit_or_refuse(db, email=email, user_id=user_id, tenant_id=tenant_id, source=source, on_refused=_refused)
    db.commit()


def browser_ai_use(source: str):
    async def counted(request: Request, ctx: TenantContext = Depends(require_tenant), db: Session = Depends(get_db)) -> None:
        body = await _body(request)
        if str(body.get("event_type") or "").strip().lower() in licence_usage_service.ROUTINE_EVENTS:
            return
        person, email, user_id, tenant_id = await run_in_threadpool(_who, ctx)
        if not person:
            email, user_id = _email_like(body.get("user_email")), None
        if not email and not user_id:
            return
        await run_in_threadpool(_count, db, email=email, user_id=user_id, tenant_id=tenant_id, source=source)

    return counted


async def gateway_ai_use(request: Request, ctx: TenantContext = Depends(require_tenant), db: Session = Depends(get_db)) -> None:
    if request.method != "POST":
        return
    person, email, user_id, tenant_id = await run_in_threadpool(_who, ctx)
    if getattr(ctx, "app_key", None) is not None or not person:
        body = await _body(request)
        metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
        actor_type = str(body.get("actor_type") or metadata.get("actor_type") or "human").strip().lower()
        if actor_type != "human":
            return
        email = next(
            (
                found
                for found in (
                    _email_like(body.get("actor_id")),
                    _email_like(body.get("user_id")),
                    _email_like(metadata.get("actor_id")),
                    _email_like(metadata.get("user_id")),
                    _email_like(body.get("user")),
                )
                if found
            ),
            "",
        )
        user_id = None
        if not email:
            return
    await run_in_threadpool(_count, db, email=email, user_id=user_id, tenant_id=tenant_id, source="gateway")


def extension_licence(db: Session, user: Any) -> dict[str, Any]:
    """What the extension's policy sync says about the licence for the person signed in to it: {licensed, reason,
    message, inert, modules}. Nobody is counted here (a sync is not AI use)."""
    from app.services import activation_service

    try:
        modules = activation_service.licensed_modules()
    except Exception:  # noqa: BLE001
        modules = dict(activation_service.ALL_MODULES)
    decision = licence_usage_service.LICENSED
    if licence_usage_service.is_person(user):
        try:
            decision = licence_usage_service.check(db, email=getattr(user, "email", ""), user_id=getattr(user, "id", None))
        except Exception:  # noqa: BLE001 - the count unreadable: never cut people off for it
            db.rollback()
    return {
        **decision.as_dict(),
        "inert": not modules.get("browser", False),
        "modules": {module: bool(modules.get(module, False)) for module in activation_service.MODULES},
    }
