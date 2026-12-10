"""Deployments → AI sites: the AI sites the browser extension inspects, and the custom ones administrators add
(app/services/extension_ai_sites_service.py, /deploy/ai-sites, /settings/guide/browser-extension-rollout#ai-sites).

Reading needs ``deployments.view``; every change needs ``deployments.manage`` (owners and admins), and a server-wide
change (``scope: "server"``, every workspace on this server) also ``settings.manage``. Every change is audited.

- GET    /extension/ai-sites              built-in and custom sites with their status, the catalogue version, the hosts
                                          for runtime_allowed_hosts
- POST   /extension/ai-sites              add a custom site {name, host_patterns, input_selectors?, send_selectors?,
                                          upload_selectors?, scope?}
- PATCH  /extension/ai-sites/{app_id}     change a custom site, or turn a site off or on {enabled}
- DELETE /extension/ai-sites/{app_id}     remove a custom site (or the row that turned a built-in site off)
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.rbac import holds, require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import extension_ai_sites_service as sites
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/extension/ai-sites", tags=["extension-ai-sites"])

viewer = require_permission("deployments.view")
manager = require_permission("deployments.manage")


def _by(ctx: TenantContext) -> str:
    return ctx.user.email if ctx.user else ""


def _scope(ctx: TenantContext, scope: str | None) -> str:
    value = scope or "workspace"
    if value not in sites.SCOPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="scope is workspace or server.")
    if value == "server" and not holds(ctx, "settings.manage"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="A change for every workspace on this server needs the Settings permission.")
    return value


def _audit(db: Session, ctx: TenantContext, *, action: str, app_id: str, scope: str, extra: dict[str, Any] | None = None) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=action,
        resource_type="extension_ai_site",
        resource_id=app_id[:128] or "-",
        payload={"outcome": "changed", "scope": scope, "actor_id": _by(ctx), **(extra or {})},
    )


def _refused(error: Exception) -> HTTPException:
    if isinstance(error, sites.SiteNotFound):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such AI site here.")
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error))


@router.get("")
def list_sites(response: Response, db: Session = Depends(get_db), ctx: TenantContext = Depends(viewer)):
    response.headers["Cache-Control"] = "no-store"
    answer = sites.view(db, ctx.tenant.id, can_manage_server=holds(ctx, "deployments.manage", "settings.manage"))
    answer["canManage"] = holds(ctx, "deployments.manage")
    return answer


@router.post("", status_code=status.HTTP_201_CREATED)
def add_site(body: dict[str, Any] = Body(...), db: Session = Depends(get_db), ctx: TenantContext = Depends(manager)):
    scope = _scope(ctx, body.pop("scope", None))
    try:
        site = sites.add_site(db, ctx.tenant.id, body, by=_by(ctx), scope=scope)
    except (sites.SiteError, sites.SiteNotFound) as error:
        db.rollback()
        raise _refused(error) from None
    _audit(db, ctx, action="extension.ai_site.added", app_id=site["appId"], scope=scope,
           extra={"name": site["name"], "host_patterns": site["hostPatterns"], "enabled": site["enabled"]})
    db.commit()
    return site


@router.patch("/{app_id}")
def update_site(app_id: str, body: dict[str, Any] = Body(...), db: Session = Depends(get_db), ctx: TenantContext = Depends(manager)):
    scope = _scope(ctx, body.pop("scope", None))
    try:
        site = sites.update_site(db, ctx.tenant.id, app_id[:40], body, by=_by(ctx), scope=scope)
    except (sites.SiteError, sites.SiteNotFound) as error:
        db.rollback()
        raise _refused(error) from None
    action = "extension.ai_site.changed"
    if set(body) == {"enabled"}:
        action = "extension.ai_site.enabled" if body["enabled"] else "extension.ai_site.disabled"
    _audit(db, ctx, action=action, app_id=site["appId"], scope=scope,
           extra={"kind": site["kind"], "enabled": site["enabled"], "fields": sorted(body)})
    db.commit()
    return site


@router.delete("/{app_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_site(app_id: str, scope: str | None = Query(default=None), db: Session = Depends(get_db), ctx: TenantContext = Depends(manager)):
    chosen = _scope(ctx, scope)
    try:
        sites.remove_site(db, ctx.tenant.id, app_id[:40], scope=chosen)
    except (sites.SiteError, sites.SiteNotFound) as error:
        db.rollback()
        raise _refused(error) from None
    _audit(db, ctx, action="extension.ai_site.removed", app_id=app_id[:40], scope=chosen)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
