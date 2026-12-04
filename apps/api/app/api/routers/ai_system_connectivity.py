"""An AI system's model endpoint and application keys (owners and admins: gateway.manage).

- GET/PUT/DELETE /ai-systems/{id}/model-endpoint, POST /ai-systems/{id}/model-endpoint/test
  (app/services/model_endpoint_service.py): where the gateway sends this system's model calls. The credential is
  written, never read back: answers carry only whether one is set and its last four characters.
- GET/POST /ai-systems/{id}/app-keys, POST /ai-systems/{id}/app-keys/{key_id}/revoke
  (app/services/gateway_app_key_service.py): keys an application uses to call the gateway as this system. The whole key
  is in the answer that makes it, and nowhere else. Each key gets its own service principal (the identity its calls
  act as, listed with the key as ``service_principal``); revoking the key turns it off.

Every change is written to the audit log, without the credential or the key.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.ai_system import AISystem
from app.db.models.model_endpoint import AISystemModelEndpoint, GatewayAppKey
from app.db.models.policy import PolicyVersion
from app.db.session import get_db
from app.services import gateway_app_key_service as app_keys
from app.services import model_endpoint_service as endpoints
from app.services.audit_service import write_audit_log


router = APIRouter(prefix="/ai-systems", tags=["ai-systems"])


class ModelEndpointPayload(BaseModel):
    provider_kind: str = Field(description="openai | anthropic | azure_openai | gemini | openai_compatible")
    base_url: str = ""
    model_name: str
    model_version_label: str = ""
    azure_deployment: str = ""
    azure_api_version: str = ""
    timeout_secs: int = 30
    allow_plain_http: bool = False
    enabled: bool = True
    #: Set (or replace) the credential. Left out, the stored one is kept.
    credential: str | None = Field(default=None, max_length=8192)
    clear_credential: bool = False


class AppKeyCreatePayload(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    policy_version_id: str | None = None
    scopes: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None
    rate_limit_per_minute: int | None = None


def _ai_system(db: Session, ctx: TenantContext, ai_system_id: str) -> AISystem:
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")
    return row


def _actor(ctx: TenantContext) -> str | None:
    return ctx.user.id if ctx.user is not None else None


def _audit(db: Session, ctx: TenantContext, *, action: str, resource_type: str, resource_id: str, payload: dict[str, Any]) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=_actor(ctx),
        actor_type="human",
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload=payload,
    )


def _model_changed(ctx: TenantContext, ai_system_id: str, reason: str, db: Session) -> None:
    """The model an AI system answers with changed: its red-team validation schedules re-run (debounced). Never raises."""

    try:
        from app.services.redteam_validation.fingerprint import notify_ai_system_changed

        notify_ai_system_changed(ctx.tenant.id, ai_system_id, reason, db=db)
    except Exception:  # noqa: BLE001 - the endpoint change itself has already been saved
        pass


def _endpoint_audit_view(row: AISystemModelEndpoint) -> dict[str, Any]:
    view = endpoints.serialize(row)
    return {
        key: view[key]
        for key in (
            "ai_system_id",
            "provider_kind",
            "base_url",
            "model_name",
            "model_version_label",
            "azure_deployment",
            "azure_api_version",
            "has_credential",
            "timeout_secs",
            "allow_plain_http",
            "enabled",
        )
    }


@router.get("/{ai_system_id}/model-endpoint")
def get_model_endpoint(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    row = endpoints.get_for_ai_system(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    return {"ai_system_id": ai_system_id, "endpoint": endpoints.serialize(row) if row else None, "provider_kinds": list(endpoints.PROVIDER_KINDS)}


@router.put("/{ai_system_id}/model-endpoint")
def put_model_endpoint(
    ai_system_id: str,
    payload: ModelEndpointPayload,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    try:
        values = endpoints.validate_settings(payload.model_dump())
    except endpoints.EndpointValidationError as exc:
        raise HTTPException(status_code=422, detail={"code": "invalid_model_endpoint", "message": str(exc)}) from exc
    row = endpoints.get_for_ai_system(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    created = row is None
    if row is None:
        row = AISystemModelEndpoint(tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, created_by_user_id=_actor(ctx))
        db.add(row)
    for key, value in values.items():
        setattr(row, key, value)
    row.updated_by_user_id = _actor(ctx)
    credential_changed = False
    try:
        if payload.clear_credential:
            endpoints.set_credential(row, None)
            credential_changed = True
        elif payload.credential is not None and payload.credential.strip():
            endpoints.set_credential(row, payload.credential)
            credential_changed = True
        endpoints.check_ready(row)
    except endpoints.EndpointValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail={"code": "invalid_model_endpoint", "message": str(exc)}) from exc
    # A changed target invalidates the last connection test.
    row.last_test_at, row.last_test_ok, row.last_test_summary = None, None, {}
    db.flush()
    _audit(
        db,
        ctx,
        action="ai_system.model_endpoint.created" if created else "ai_system.model_endpoint.updated",
        resource_type="ai_system_model_endpoint",
        resource_id=row.id,
        payload={**_endpoint_audit_view(row), "credential_changed": credential_changed},
    )
    db.commit()
    db.refresh(row)
    _model_changed(ctx, ai_system_id, "model_endpoint_updated", db)
    return endpoints.serialize(row)


@router.delete("/{ai_system_id}/model-endpoint")
def delete_model_endpoint(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    row = endpoints.get_for_ai_system(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No model endpoint is set for this AI system")
    audit_view = _endpoint_audit_view(row)
    row_id = row.id
    db.delete(row)
    db.flush()
    _audit(db, ctx, action="ai_system.model_endpoint.deleted", resource_type="ai_system_model_endpoint", resource_id=row_id, payload=audit_view)
    db.commit()
    _model_changed(ctx, ai_system_id, "model_endpoint_deleted", db)
    return {"deleted": True, "ai_system_id": ai_system_id}


@router.post("/{ai_system_id}/model-endpoint/test")
def test_model_endpoint(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    row = endpoints.get_for_ai_system(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No model endpoint is set for this AI system")
    result = endpoints.probe_connection(row)
    row.last_test_at = datetime.now(timezone.utc)
    row.last_test_ok = bool(result["ok"])
    row.last_test_summary = {key: result[key] for key in ("ok", "latency_ms", "model_reported", "error")}
    _audit(
        db,
        ctx,
        action="ai_system.model_endpoint.tested",
        resource_type="ai_system_model_endpoint",
        resource_id=row.id,
        payload={"ok": result["ok"], "latency_ms": result["latency_ms"], "error": result["error"], "provider_kind": row.provider_kind},
    )
    db.commit()
    return result


@router.get("/{ai_system_id}/app-keys")
def list_app_keys(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    rows = db.scalars(
        select(GatewayAppKey)
        .where(GatewayAppKey.tenant_id == ctx.tenant.id, GatewayAppKey.ai_system_id == ai_system_id)
        .order_by(GatewayAppKey.created_at.desc())
    ).all()
    now = datetime.now(timezone.utc)
    return {"ai_system_id": ai_system_id, "items": [app_keys.serialize(row, now=now) for row in rows], "scopes": list(app_keys.APP_KEY_SCOPES)}


@router.post("/{ai_system_id}/app-keys")
def create_app_key(
    ai_system_id: str,
    payload: AppKeyCreatePayload,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    if ctx.user is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Application keys are made by a signed-in person")
    policy_version_id = str(payload.policy_version_id or "").strip() or None
    if policy_version_id is not None:
        found = db.scalar(select(PolicyVersion.id).where(PolicyVersion.id == policy_version_id, PolicyVersion.tenant_id == ctx.tenant.id))
        if found is None:
            raise HTTPException(status_code=422, detail={"code": "invalid_app_key", "message": "Policy version not found for tenant."})
    try:
        row, raw_key = app_keys.create_key(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=ai_system_id,
            policy_version_id=policy_version_id,
            name=payload.name,
            scopes=payload.scopes,
            expires_at=payload.expires_at,
            rate_limit_per_minute=payload.rate_limit_per_minute,
            created_by_user_id=ctx.user.id,
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail={"code": "invalid_app_key", "message": str(exc)}) from exc
    view = app_keys.serialize(row)
    _audit(
        db,
        ctx,
        action="ai_system.app_key.created",
        resource_type="gateway_app_key",
        resource_id=row.id,
        payload={key: view[key] for key in ("name", "key_prefix", "ai_system_id", "policy_version_id", "scopes", "rate_limit_per_minute", "expires_at")},
    )
    db.commit()
    db.refresh(row)
    # The only time the whole key is shown.
    return {"key": app_keys.serialize(row), "secret": raw_key}


@router.post("/{ai_system_id}/app-keys/{key_id}/revoke")
def revoke_app_key(
    ai_system_id: str,
    key_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
):
    _ai_system(db, ctx, ai_system_id)
    row = db.scalar(
        select(GatewayAppKey).where(
            GatewayAppKey.id == key_id,
            GatewayAppKey.tenant_id == ctx.tenant.id,
            GatewayAppKey.ai_system_id == ai_system_id,
        )
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application key not found")
    # Revoking the key also turns its service principal off.
    if app_keys.revoke_key(db, row, revoked_by_user_id=_actor(ctx)):
        _audit(
            db,
            ctx,
            action="ai_system.app_key.revoked",
            resource_type="gateway_app_key",
            resource_id=row.id,
            payload={
                "name": row.name,
                "key_prefix": row.key_prefix,
                "ai_system_id": ai_system_id,
                "service_principal": app_keys.service_actor_label(row.key_prefix),
            },
        )
        db.commit()
        db.refresh(row)
    return app_keys.serialize(row)
