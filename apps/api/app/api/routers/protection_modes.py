"""Protection modes: Monitor / Mask / Block company-wide, per AI app, and per-app policies created from traffic.

- GET/PUT /protection/mode: the company-wide mode (old discovery / enforce accepted and mapped).
- GET /protection/apps: one row per known AI app and per app with a policy, with what was observed.
- PUT /protection/apps/{app}: an app's mode ("inherit" follows the company-wide one) and access
  (any / company_only / blocked).
- GET /protection/apps/{app}/suggestion: a policy pre-filled from what was observed (nothing saved).
- POST /protection/apps/{app}/from-traffic: save that suggestion (fields given in the body take precedence).

``{app}`` is a known app id (claude, perplexity...) or a domain.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.user import User
from app.db.session import get_db
from app.services.app_protection_service import (
    AppPolicyError,
    known_app_rows,
    set_app_policy,
    suggest_app_policy,
)
from app.services.audit_service import write_audit_log
from app.services.platform_mode_service import (
    DEFAULT_NEW_TENANT_PROTECTION_MODE,
    PROTECTION_MODE_DESCRIPTIONS,
    PROTECTION_MODES,
    get_tenant_protection_mode,
    is_protection_mode_value,
    legacy_platform_mode,
    normalize_protection_mode,
    set_tenant_protection_mode,
)


router = APIRouter(prefix="/protection", tags=["protection"])

AppModeValue = Literal["inherit", "monitor", "mask", "block", "discovery", "enforce"]
AppAccessValue = Literal["any", "company_only", "blocked"]


class ProtectionModeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str


class AppPolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: AppModeValue | None = None
    access: AppAccessValue | None = None


def _mode_payload(db: Session, tenant_id: str) -> dict[str, Any]:
    mode = get_tenant_protection_mode(db, tenant_id=tenant_id)
    return {
        "tenant_id": tenant_id,
        "mode": mode,
        "platform_mode": legacy_platform_mode(mode),
        "default_mode": DEFAULT_NEW_TENANT_PROTECTION_MODE,
        "modes": [{"id": item, **PROTECTION_MODE_DESCRIPTIONS[item]} for item in PROTECTION_MODES],
    }


@router.get("/mode")
def read_protection_mode(
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _mode_payload(db, ctx.tenant.id)


@router.put("/mode")
def write_protection_mode(
    body: ProtectionModeBody,
    ctx: TenantContext = Depends(require_permission("settings.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not is_protection_mode_value(body.mode):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="mode must be monitor, mask or block")
    mode = normalize_protection_mode(body.mode)
    set_tenant_protection_mode(db, tenant_id=ctx.tenant.id, protection_mode=mode)
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=current_user.id,
        actor_type="human",
        action="system.platform_mode.update",
        resource_type="tenant",
        resource_id=ctx.tenant.id,
        payload={"platform_mode": mode, "protection_mode": mode},
    )
    db.commit()
    return _mode_payload(db, ctx.tenant.id)


@router.get("/apps")
def read_app_policies(
    ctx: TenantContext = Depends(require_permission("policies.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return {
        "company_mode": get_tenant_protection_mode(db, tenant_id=ctx.tenant.id),
        "apps": known_app_rows(db, tenant_id=ctx.tenant.id),
    }


@router.put("/apps/{app}")
def write_app_policy(
    app: str,
    body: AppPolicyBody,
    ctx: TenantContext = Depends(require_permission("policies.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        policy = set_app_policy(
            db,
            tenant_id=ctx.tenant.id,
            app=app,
            mode=body.mode,
            access=body.access,
            actor_user_id=current_user.id,
            actor_email=str(getattr(current_user, "email", "") or ""),
        )
        db.commit()
    except AppPolicyError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    return policy


@router.get("/apps/{app}/suggestion")
def read_app_policy_suggestion(
    app: str,
    ctx: TenantContext = Depends(require_permission("policies.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return suggest_app_policy(db, tenant_id=ctx.tenant.id, app=app)
    except AppPolicyError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None


@router.post("/apps/{app}/from-traffic")
def create_app_policy_from_traffic(
    app: str,
    body: AppPolicyBody | None = None,
    ctx: TenantContext = Depends(require_permission("policies.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        suggestion = suggest_app_policy(db, tenant_id=ctx.tenant.id, app=app)
        mode = (body.mode if body and body.mode else None) or suggestion["suggested"]["mode"]
        access = (body.access if body and body.access else None) or suggestion["suggested"]["access"]
        policy = set_app_policy(
            db,
            tenant_id=ctx.tenant.id,
            app=suggestion["app"],
            mode=mode,
            access=access,
            actor_user_id=current_user.id,
            actor_email=str(getattr(current_user, "email", "") or ""),
            source="observed_traffic",
        )
        db.commit()
    except AppPolicyError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    return {"policy": policy, "suggestion": suggestion}
