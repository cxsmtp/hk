"""Silent rollout of the browser extension (app/services/extension_device_service.py, extension_rollout_scripts.py).

The extension (no sign-in):
- POST /extension/enroll: the managed policy's enrolment token and the device's facts, for a device credential.
- POST /extension/device/refresh: a new device credential (device credential only).
- POST /extension/heartbeat: the device checks in (device credential, or a signed-in person's session).

The console (Deployments → Browser devices and Silent rollout):
- GET /extension/devices, GET /extension/devices/export.csv: the devices, their person, status and AI apps/accounts.
- POST /extension/devices/{device_id}/revoke | /restore: remove a device (its credentials stop) or let it back.
- GET /extension/rollout: the per-OS scripts (token placeholder), the step-by-step guides and the token state.
- GET /extension/enrollment-tokens; POST /extension/enrollment-tokens (make or rotate: the token and the scripts carrying
  it, once); POST /extension/enrollment-tokens/{token_id}/revoke.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import extension_device_service as devices
from app.services import extension_downloads as ext
from app.services import extension_rollout_scripts as rollout


router = APIRouter(tags=["extension-devices"])


class DeviceFacts(BaseModel):
    model_config = ConfigDict(extra="ignore")

    endpoint_id: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    serial_number: str | None = Field(default=None, max_length=128)
    asset_tag: str | None = Field(default=None, max_length=128)
    os_type: str | None = Field(default=None, max_length=32)
    os_version: str | None = Field(default=None, max_length=128)
    os_user: str | None = Field(default=None, max_length=128)
    device_type: str | None = Field(default=None, max_length=32)
    browser_type: str | None = Field(default=None, max_length=32)
    browser_version: str | None = Field(default=None, max_length=64)
    browser_profile: str | None = Field(default=None, max_length=128)
    extension_version: str | None = Field(default=None, max_length=64)
    profile_email: str | None = Field(default=None, max_length=320)
    identity_source: str | None = Field(default=None, max_length=32)
    hardware_source: str | None = Field(default=None, max_length=32)
    policy_version: str | None = Field(default=None, max_length=128)


class EnrollRequest(DeviceFacts):
    enrollment_token: str = Field(min_length=1, max_length=256)
    tenant_id: str | None = Field(default=None, max_length=64)


class HeartbeatRequest(DeviceFacts):
    reason: str | None = Field(default=None, max_length=32)


class TokenCreateRequest(BaseModel):
    label: str = Field(default="", max_length=128)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    rotate: bool = False


def _client(request: Request) -> str:
    return str(request.client.host) if request.client else "unknown"


def _device_principal(ctx: TenantContext) -> devices.DevicePrincipal | None:
    return getattr(ctx, "extension_device", None)


def _rollout_values(request: Request) -> dict[str, Any]:
    try:
        origin = ext.request_origin(request)
    except ext.DownloadUnavailable as error:
        raise HTTPException(status_code=error.status, detail=error.message) from error
    release = ext.load_release()
    signed = bool(release and release.signed and release.extension_id)
    return {
        "origin": origin,
        "extension_id": release.extension_id if signed and release else None,
        "version": release.version if release else None,
        "signed": signed,
        "update_url": origin.url(ext.UPDATES_PATH),
        "api_base_url": origin.api,
    }


def _scripts(values: dict[str, Any], tenant_id: str | None, token: str | None) -> dict[str, Any]:
    return rollout.scripts(
        extension_id=values["extension_id"],
        update_url=values["update_url"],
        api_base_url=values["api_base_url"],
        tenant_id=tenant_id,
        token=token,
    )


# ---- The extension ------------------------------------------------------------------------------------------------------


@router.post("/extension/enroll")
def enroll_device(request: Request, payload: EnrollRequest, db: Session = Depends(get_db)):
    answer = devices.enroll(db, payload=payload.model_dump(), client_address=_client(request))
    return JSONResponse(content=answer, headers={"Cache-Control": "no-store"})


@router.post("/extension/device/refresh")
def refresh_device_credential(
    ctx: TenantContext = Depends(require_permission("deployments.view")),
    db: Session = Depends(get_db),
):
    principal = _device_principal(ctx)
    if principal is None:
        raise HTTPException(status_code=400, detail="Only a device credential can be refreshed here.")
    return JSONResponse(content=devices.refresh(db, principal=principal), headers={"Cache-Control": "no-store"})


@router.post("/extension/heartbeat")
def device_heartbeat(
    payload: HeartbeatRequest,
    ctx: TenantContext = Depends(require_permission("deployments.view")),
    db: Session = Depends(get_db),
):
    principal = _device_principal(ctx)
    return devices.heartbeat(
        db,
        tenant_id=ctx.tenant.id,
        payload=payload.model_dump(),
        principal=principal,
        actor_user_id=None if principal is not None else (ctx.user.id if ctx.user else None),
    )


# ---- The console --------------------------------------------------------------------------------------------------------


@router.get("/extension/devices")
def list_extension_devices(
    status: str | None = Query(default=None, max_length=16),
    os: str | None = Query(default=None, max_length=32),
    browser: str | None = Query(default=None, max_length=32),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=1000, ge=1, le=5000),
    ctx: TenantContext = Depends(require_permission("deployments.view")),
    db: Session = Depends(get_db),
):
    return devices.list_devices(db, tenant_id=ctx.tenant.id, status_filter=status, os_filter=os, browser_filter=browser, query=q, limit=limit)


@router.get("/extension/devices/export.csv")
def export_extension_devices(
    status: str | None = Query(default=None, max_length=16),
    os: str | None = Query(default=None, max_length=32),
    browser: str | None = Query(default=None, max_length=32),
    q: str | None = Query(default=None, max_length=200),
    ctx: TenantContext = Depends(require_permission("deployments.view")),
    db: Session = Depends(get_db),
):
    listing = devices.list_devices(db, tenant_id=ctx.tenant.id, status_filter=status, os_filter=os, browser_filter=browser, query=q, limit=5000)
    return Response(
        content=devices.devices_csv(listing),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="hawk-ai-browser-devices.csv"', "Cache-Control": "no-store"},
    )


@router.post("/extension/devices/{device_id}/revoke")
def revoke_extension_device(
    device_id: str,
    ctx: TenantContext = Depends(require_permission("deployments.manage")),
    db: Session = Depends(get_db),
):
    row = devices.set_device_revoked(db, tenant_id=ctx.tenant.id, endpoint_id=device_id, revoked=True, actor_user_id=ctx.user.id if ctx.user else None)
    return {"device_id": row.endpoint_id, "status": devices.device_status(row)}


@router.post("/extension/devices/{device_id}/restore")
def restore_extension_device(
    device_id: str,
    ctx: TenantContext = Depends(require_permission("deployments.manage")),
    db: Session = Depends(get_db),
):
    row = devices.set_device_revoked(db, tenant_id=ctx.tenant.id, endpoint_id=device_id, revoked=False, actor_user_id=ctx.user.id if ctx.user else None)
    return {"device_id": row.endpoint_id, "status": devices.device_status(row)}


@router.get("/extension/rollout")
def extension_rollout(
    request: Request,
    ctx: TenantContext = Depends(require_permission("deployments.view")),
    db: Session = Depends(get_db),
):
    values = _rollout_values(request)
    return {
        "tenantId": ctx.tenant.id,
        "apiBaseUrl": values["api_base_url"],
        "extensionId": values["extension_id"],
        "version": values["version"],
        "signed": values["signed"],
        "updateUrl": values["update_url"],
        "scripts": _scripts(values, ctx.tenant.id, None),
        "guides": rollout.guides(api_base_url=values["api_base_url"]),
        "tokens": devices.token_summary(db, tenant_id=ctx.tenant.id),
        "managedKeys": ["api_base_url", "tenant_id", "enrollment_token", "hostname", "serial_number", "asset_tag", "os_version", "os_user", "enterprise_managed", "policy_locked", "block_ai_sites_when_unprotected"],
        "notes": ([] if values["signed"] else [ext.UNSIGNED_MESSAGE + " The scripts name the extension ID as a placeholder until a signed release is installed."])
        + rollout.rollout_notes(api_base_url=values["api_base_url"], self_signed=ext.https_state()[1]),
    }


@router.get("/extension/enrollment-tokens")
def list_enrollment_tokens(
    ctx: TenantContext = Depends(require_permission("deployments.manage")),
    db: Session = Depends(get_db),
):
    return {"tokens": devices.list_tokens(db, tenant_id=ctx.tenant.id)}


@router.post("/extension/enrollment-tokens")
def create_enrollment_token(
    request: Request,
    payload: TokenCreateRequest,
    ctx: TenantContext = Depends(require_permission("deployments.manage")),
    db: Session = Depends(get_db),
):
    values = _rollout_values(request)
    row, raw, revoked = devices.create_token(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        label=payload.label,
        expires_in_days=payload.expires_in_days,
        rotate=payload.rotate,
    )
    db.commit()
    body = {
        "token": raw,
        "shownOnce": True,
        "enrollmentToken": devices.token_to_dict(db, row),
        "revokedPrefixes": revoked,
        "scripts": _scripts(values, ctx.tenant.id, raw),
    }
    # The token is in this answer only: never cached.
    return JSONResponse(content=body, headers={"Cache-Control": "no-store"})


@router.post("/extension/enrollment-tokens/{token_id}/revoke")
def revoke_enrollment_token(
    token_id: str,
    ctx: TenantContext = Depends(require_permission("deployments.manage")),
    db: Session = Depends(get_db),
):
    row = devices.revoke_token(db, tenant_id=ctx.tenant.id, token_id=token_id, actor_user_id=ctx.user.id if ctx.user else None)
    db.commit()
    return devices.token_to_dict(db, row)
