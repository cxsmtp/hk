"""Integrations → Microsoft 365: agent access & permission controls for OneDrive / SharePoint
(app/services/m365_agent_access_service.py).

Reads need ``monitoring.view`` (as the connectors list on /integrations); connecting, syncing and every change need
``monitoring.manage`` (as creating and bootstrapping connectors). Credentials go in, never out: no answer carries a
secret, a certificate key or a token.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import m365_agent_access_service as service


router = APIRouter(prefix="/integrations/m365", tags=["integrations"])

ActionName = Literal["revoke_delegated_grant", "remove_app_role_assignment", "disable_service_principal"]


class ConnectionIn(BaseModel):
    display_name: str = Field(default="", max_length=255)
    directory_tenant_id: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=64)
    credential_type: Literal["client_secret", "certificate"] = "client_secret"
    client_secret: str | None = Field(default=None, max_length=1024)
    certificate_pem: str | None = Field(default=None, max_length=20000)
    private_key_pem: str | None = Field(default=None, max_length=20000)
    sync_interval_minutes: int | None = Field(default=None, ge=60, le=10080)
    unused_days: int | None = Field(default=None, ge=1, le=3650)


class ActionPreviewIn(BaseModel):
    action: ActionName


class ActionExecuteIn(BaseModel):
    action: ActionName
    preview_id: str = Field(min_length=1, max_length=36)
    confirm: bool = False


def _fail(exc: service.AgentAccessError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=str(exc))


def _actor(ctx: TenantContext) -> tuple[str | None, str]:
    user = ctx.user
    return (user.id if user is not None else None, str(getattr(user, "email", "") or "") if user is not None else "")


@router.get("/setup")
def m365_setup(ctx: TenantContext = Depends(require_permission("monitoring.view"))):
    del ctx
    return service.setup_guide()


@router.get("/connections")
def list_m365_connections(ctx: TenantContext = Depends(require_permission("monitoring.view")), db: Session = Depends(get_db)):
    return {"items": [service.connection_view(row) for row in service.list_connections(db, ctx.tenant.id)]}


@router.post("/connections")
def save_m365_connection(payload: ConnectionIn, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    return _save(payload, ctx, db, connection_id=None)


@router.put("/connections/{connection_id}")
def update_m365_connection(connection_id: str, payload: ConnectionIn, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    return _save(payload, ctx, db, connection_id=connection_id)


def _save(payload: ConnectionIn, ctx: TenantContext, db: Session, *, connection_id: str | None):
    actor_id, _ = _actor(ctx)
    try:
        row = service.save_connection(
            db,
            tenant_id=ctx.tenant.id,
            actor_user_id=actor_id,
            directory_tenant_id=payload.directory_tenant_id,
            client_id=payload.client_id,
            credential_type=payload.credential_type,
            client_secret=payload.client_secret,
            certificate_pem=payload.certificate_pem,
            private_key_pem=payload.private_key_pem,
            display_name=payload.display_name,
            connection_id=connection_id,
            sync_interval_minutes=payload.sync_interval_minutes,
            unused_days=payload.unused_days,
        )
    except service.AgentAccessError as exc:
        db.rollback()
        raise _fail(exc) from None
    db.commit()
    db.refresh(row)
    return service.connection_view(row)


@router.delete("/connections/{connection_id}")
def delete_m365_connection(connection_id: str, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    actor_id, _ = _actor(ctx)
    try:
        service.delete_connection(db, tenant_id=ctx.tenant.id, connection_id=connection_id, actor_user_id=actor_id)
    except service.AgentAccessError as exc:
        db.rollback()
        raise _fail(exc) from None
    db.commit()
    return {"deleted": True}


@router.post("/connections/{connection_id}/test")
def test_m365_connection(connection_id: str, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    actor_id, _ = _actor(ctx)
    try:
        result = service.check_connection(db, tenant_id=ctx.tenant.id, connection_id=connection_id, actor_user_id=actor_id)
    except service.AgentAccessError as exc:
        db.rollback()
        raise _fail(exc) from None
    db.commit()
    return result


@router.post("/connections/{connection_id}/sync")
def sync_m365_connection(connection_id: str, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    """Sync now: runs in the request (bounded by Graph timeouts), so it works without a Celery worker."""

    actor_id, _ = _actor(ctx)
    try:
        result = service.sync_connection(db, tenant_id=ctx.tenant.id, connection_id=connection_id, actor_user_id=actor_id)
    except service.AgentAccessError as exc:
        db.commit()  # keep the failed-sync state and its audit entry
        raise _fail(exc) from None
    db.commit()
    return result


@router.get("/grants")
def list_m365_grants(
    connection_id: str | None = None,
    ai_only: bool = False,
    risk: Literal["critical", "high", "medium", "low"] | None = None,
    grant_type: Literal["delegated", "application"] | None = None,
    status: Literal["active", "revoked", "gone", "all"] = "active",
    q: str | None = Query(default=None, max_length=200),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    rows = service.list_grants(db, ctx.tenant.id, connection_id=connection_id, ai_only=ai_only, risk=risk, grant_type=grant_type, status=status, query=q)
    everything = service.list_grants(db, ctx.tenant.id, connection_id=connection_id, status="active")
    return {"items": [service.grant_view(row) for row in rows], "summary": service.inventory_summary(everything)}


@router.get("/grants/{grant_id}/actions")
def list_m365_grant_actions(grant_id: str, ctx: TenantContext = Depends(require_permission("monitoring.view")), db: Session = Depends(get_db)):
    return {"items": service.list_actions(db, ctx.tenant.id, grant_id=grant_id)}


@router.get("/actions")
def list_m365_actions(limit: int = Query(default=100, ge=1, le=500), ctx: TenantContext = Depends(require_permission("monitoring.view")), db: Session = Depends(get_db)):
    return {"items": service.list_actions(db, ctx.tenant.id, limit=limit)}


@router.post("/grants/{grant_id}/actions/preview")
def preview_m365_action(grant_id: str, payload: ActionPreviewIn, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    actor_id, actor_email = _actor(ctx)
    try:
        result = service.preview_action(db, tenant_id=ctx.tenant.id, grant_id=grant_id, action=payload.action, actor_user_id=actor_id, actor_email=actor_email)
    except service.AgentAccessError as exc:
        db.rollback()
        raise _fail(exc) from None
    db.commit()
    return result


@router.post("/grants/{grant_id}/actions/execute")
def execute_m365_action(grant_id: str, payload: ActionExecuteIn, ctx: TenantContext = Depends(require_permission("monitoring.manage")), db: Session = Depends(get_db)):
    actor_id, actor_email = _actor(ctx)
    try:
        result = service.execute_action(
            db,
            tenant_id=ctx.tenant.id,
            grant_id=grant_id,
            action=payload.action,
            preview_id=payload.preview_id,
            confirm=payload.confirm,
            actor_user_id=actor_id,
            actor_email=actor_email,
        )
    except service.AgentAccessError as exc:
        if exc.status_code == 502:
            db.commit()  # Microsoft refused: keep the failed action and its audit entry
        else:
            db.rollback()
        raise _fail(exc) from None
    db.commit()
    return result
