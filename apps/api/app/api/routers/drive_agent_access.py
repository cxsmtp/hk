"""Agent access & permission controls for Google Drive and Zoho WorkDrive (Pillar 3), under /integrations.

Reads need monitoring.view (as the connector list does); connecting, testing, syncing and revoking need
monitoring.manage (as creating and pulling connectors does). Credentials are accepted on save and never returned.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import drive_agent_access_connections as connections
from app.services import google_drive_agent_access_service as gdrive
from app.services import zoho_workdrive_service as zoho
from app.services.agent_access_http import ProviderHttpError


router = APIRouter(prefix="/integrations", tags=["integrations", "agent-access"])

_SLUGS = {"google-drive": gdrive.PROVIDER, "zoho-workdrive": zoho.PROVIDER}


def _actor(ctx: TenantContext) -> str | None:
    return ctx.user.id if ctx.user is not None else None


class GoogleDriveConnectionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    admin_email: str = Field(min_length=3, max_length=320)
    customer_id: str = Field(default="my_customer", max_length=64)
    # Optional on update: the stored key is kept when omitted.
    service_account_json: str | None = Field(default=None, max_length=20000)
    sync_interval_minutes: int | None = Field(default=None, ge=60, le=10080)
    enabled: bool = True


class ZohoConnectionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data_centre: str = Field(default="us", max_length=8)
    client_id: str | None = Field(default=None, max_length=200)
    client_secret: str | None = Field(default=None, max_length=200)
    grant_code: str | None = Field(default=None, max_length=500)
    refresh_token: str | None = Field(default=None, max_length=500)
    team_id: str | None = Field(default=None, max_length=64)
    sync_interval_minutes: int | None = Field(default=None, ge=60, le=10080)
    enabled: bool = True


class RevokePreviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # None or empty: every user holding a token for the app.
    user_ids: list[str] | None = Field(default=None, max_length=5000)


class RevokeExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preview_id: str = Field(min_length=1, max_length=36)
    confirm: bool = False


def _connection_or_404(db: Session, ctx: TenantContext, provider: str):
    row = connections.get_connection(db, tenant_id=ctx.tenant.id, provider=provider)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not connected.")
    return row


# --- Shared by both providers ----------------------------------------------------------------------------------------


def _provider(slug: str) -> str:
    provider = _SLUGS.get(slug)
    if provider is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown drive provider.")
    return provider


@router.get("/{slug}/agent-access/setup")
def setup(slug: Literal["google-drive", "zoho-workdrive"], ctx: TenantContext = Depends(require_permission("monitoring.view"))) -> dict[str, Any]:
    del ctx
    return connections.setup_guide(_provider(slug))


@router.get("/{slug}/agent-access/connection")
def get_connection(
    slug: Literal["google-drive", "zoho-workdrive"],
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    provider = _provider(slug)
    return connections.public_view(connections.get_connection(db, tenant_id=ctx.tenant.id, provider=provider), provider=provider)


@router.delete("/{slug}/agent-access/connection")
def delete_connection(
    slug: Literal["google-drive", "zoho-workdrive"],
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    provider = _provider(slug)
    if not connections.delete_connection(db, tenant_id=ctx.tenant.id, provider=provider, actor_user_id=_actor(ctx)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not connected.")
    db.commit()
    return {"deleted": True}


@router.post("/{slug}/agent-access/connection/test")
def test_connection(
    slug: Literal["google-drive", "zoho-workdrive"],
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _connection_or_404(db, ctx, _provider(slug))
    result = connections.check_connection(db, row=row, actor_user_id=_actor(ctx))
    db.commit()
    return result


@router.post("/{slug}/agent-access/sync")
def sync_now(
    slug: Literal["google-drive", "zoho-workdrive"],
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _connection_or_404(db, ctx, _provider(slug))
    summary = connections.run_sync(db, row=row, actor_user_id=_actor(ctx))
    db.commit()
    return summary


@router.get("/{slug}/agent-access/grants")
def list_grants(
    slug: Literal["google-drive", "zoho-workdrive"],
    include_inactive: bool = False,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    provider = _provider(slug)
    items = gdrive.list_grants(db, tenant_id=ctx.tenant.id, provider=provider, include_inactive=include_inactive)
    out: dict[str, Any] = {"items": items, "total": len(items)}
    if provider == zoho.PROVIDER:
        row = connections.get_connection(db, tenant_id=ctx.tenant.id, provider=provider)
        out["app_grants_available"] = False
        out["manual_review"] = zoho.manual_review_checklist((row.config or {}).get("data_centre", "us") if row else "us")
    return out


# --- Google Drive: connect, revoke, block ----------------------------------------------------------------------------


@router.put("/google-drive/agent-access/connection")
def save_google_drive(
    body: GoogleDriveConnectionBody,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        row = connections.save_google(db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), payload=body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    db.commit()
    return connections.public_view(row, provider=gdrive.PROVIDER)


def _actor_email(ctx: TenantContext) -> str:
    return str(getattr(ctx.user, "email", "") or "") if ctx.user is not None else ""


def _grant_or_404(db: Session, ctx: TenantContext, grant_id: str):
    grant = gdrive.get_grant(db, tenant_id=ctx.tenant.id, grant_id=grant_id)
    if grant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Grant not found.")
    return grant


@router.post("/google-drive/agent-access/grants/{grant_id}/revoke/preview")
def preview_google_drive_revoke(
    grant_id: str,
    body: RevokePreviewBody,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    grant = _grant_or_404(db, ctx, grant_id)
    try:
        result = gdrive.preview_revoke(db, row=grant, user_ids=body.user_ids or None, actor_user_id=_actor(ctx), actor_email=_actor_email(ctx))
    except gdrive.AgentAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
    db.commit()
    return result


@router.post("/google-drive/agent-access/grants/{grant_id}/revoke/execute")
def execute_google_drive_revoke(
    grant_id: str,
    body: RevokeExecuteBody,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    grant = _grant_or_404(db, ctx, grant_id)
    row = connections.get_connection(db, tenant_id=ctx.tenant.id, provider=gdrive.PROVIDER)
    client = connections.build_client(row) if row is not None and body.confirm else None
    try:
        result = gdrive.execute_revoke(
            db, row=grant, client=client, preview_id=body.preview_id, confirm=body.confirm, actor_user_id=_actor(ctx), actor_email=_actor_email(ctx)
        )
    except gdrive.AgentAccessError as exc:
        db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None
    db.commit()
    return result


@router.get("/{slug}/agent-access/actions")
def list_actions(
    slug: Literal["google-drive", "zoho-workdrive"],
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return {"items": connections.list_actions(db, tenant_id=ctx.tenant.id, provider=_provider(slug))}


@router.get("/google-drive/agent-access/grants/{grant_id}/block-steps")
def google_drive_block_steps(
    grant_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return gdrive.block_steps(_grant_or_404(db, ctx, grant_id))


# --- Zoho WorkDrive: connect --------------------------------------------------------------------------------------------


@router.put("/zoho-workdrive/agent-access/connection")
def save_zoho_workdrive(
    body: ZohoConnectionBody,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        row = connections.save_zoho(db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), payload=body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    except ProviderHttpError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from None
    db.commit()
    return connections.public_view(row, provider=zoho.PROVIDER)
