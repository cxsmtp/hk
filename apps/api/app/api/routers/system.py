from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rbac import require_permission
from app.core.tenant import TenantContext, require_tenant
from app.db.session import get_db
from app.services.audit_service import write_audit_log
from app.services.control_plane_health_service import control_plane_module_status, evaluate_control_plane_health
from app.services.evidence_service import create_evidence_node
from app.services.platform_mode_service import (
    get_tenant_protection_mode,
    is_protection_mode_value,
    legacy_platform_mode,
    normalize_protection_mode,
    set_tenant_protection_mode,
)


router = APIRouter(prefix="/system", tags=["system"])


class ControlPlaneHealthResponse(BaseModel):
    governance_status: str
    enforcement_status: str
    iam_status: str
    auditor_status: str
    healthy: bool
    strict_mode: bool
    required_checks: list[str]
    checks: dict[str, dict]


class PlatformModeResponse(BaseModel):
    tenant_id: str
    # The old two-value mode, kept for older clients: "enforce" for Block, "discovery" for Monitor and Mask.
    platform_mode: str
    # Monitor / Mask / Block (GET/PUT /protection/mode is the full interface, with the per-app overrides).
    protection_mode: str = "block"


class PlatformModeUpdateRequest(BaseModel):
    # monitor / mask / block, or the old discovery (= monitor) / enforce (= block).
    platform_mode: str


@router.get("/control-plane-health", response_model=ControlPlaneHealthResponse)
def control_plane_health(
    ai_system_id: str | None = None,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    del ai_system_id, ctx
    report = evaluate_control_plane_health(db)
    status_payload = control_plane_module_status(report)
    return ControlPlaneHealthResponse(
        **status_payload,
        healthy=report.healthy,
        strict_mode=report.strict_mode,
        required_checks=report.required_checks,
        checks=report.to_dict()["checks"],
    )


@router.get("/platform-mode", response_model=PlatformModeResponse)
def get_platform_mode(
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    mode = get_tenant_protection_mode(db, tenant_id=ctx.tenant.id)
    return PlatformModeResponse(
        tenant_id=ctx.tenant.id,
        platform_mode=legacy_platform_mode(mode),
        protection_mode=mode,
    )


@router.post("/platform-mode", response_model=PlatformModeResponse)
def update_platform_mode(
    payload: PlatformModeUpdateRequest,
    ctx: TenantContext = Depends(require_permission("settings.manage")),
    db: Session = Depends(get_db),
):
    requested = str(payload.platform_mode or "").strip().lower()
    if not is_protection_mode_value(requested):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="platform_mode must be one of: monitor, mask, block (or the old discovery, enforce)",
        )
    mode = normalize_protection_mode(requested)

    row = set_tenant_protection_mode(
        db,
        tenant_id=ctx.tenant.id,
        protection_mode=mode,
    )

    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=None,
        actor_type="human",
        action="system.platform_mode.update",
        resource_type="tenant",
        resource_id=ctx.tenant.id,
        payload={"platform_mode": row.platform_mode},
    )
    create_evidence_node(
        db,
        tenant_id=ctx.tenant.id,
        node_type="platform_mode_change",
        signal_type="system.platform_mode.updated",
        label=f"Platform mode set to {row.platform_mode}",
        payload={"tenant_id": ctx.tenant.id, "platform_mode": row.platform_mode},
    )
    db.commit()
    return PlatformModeResponse(
        tenant_id=ctx.tenant.id,
        platform_mode=legacy_platform_mode(row.platform_mode),
        protection_mode=normalize_protection_mode(row.platform_mode),
    )


class FeaturesResponse(BaseModel):
    """The modules that are off unless the server turns them on. Their routes answer 404 while off, so the console
    asks here first and says "not turned on on this server" instead of calling them (and losing a section quietly)."""

    # Control Coverage (app/api/routers/control_coverage.py), off unless CONTROL_COVERAGE_API_ENABLED.
    control_coverage: bool
    # Discovery scans, targets and collectors (app/api/routers/discovery_scans.py and the routers that share its
    # gate), and the source connections: HMAIR_CORE.
    discovery_scans: bool
    # The enrolled-endpoint metadata inventory (app/api/routers/endpoint_agent.py): HMAIR_CORE and HMAIR_ENDPOINT.
    endpoint_metadata_inventory: bool
    # The Evidence Resolution Graph's ecosystems (app/api/routers/discovery_erg.py): CIE_CORE.
    evidence_resolution: bool
    # The Maturity Curve (app/api/routers/maturity_curve.py): the flag and this tenant in its rollout.
    maturity_curve: bool
    # The policy pack platform (app/api/routers/policy_pack_platform.py): the flag and this tenant in its rollout.
    policy_pack_platform: bool
    # Native control points and the capability matrix (app/api/routers/native_controls.py): NATIVE_CONTROL_FRAMEWORK.
    native_controls: bool


@router.get("/features", response_model=FeaturesResponse)
def get_features(ctx: TenantContext = Depends(require_tenant)):
    from app.api.routers.maturity_curve import maturity_curve_enabled_for
    from app.api.routers.policy_pack_platform import policy_pack_platform_enabled_for

    hmair_core = getattr(settings, "hmair_core", False) is True
    return FeaturesResponse(
        control_coverage=bool(settings.control_coverage_api_enabled),
        discovery_scans=hmair_core,
        endpoint_metadata_inventory=hmair_core and getattr(settings, "hmair_endpoint", False) is True,
        evidence_resolution=bool(settings.cie_core),
        maturity_curve=maturity_curve_enabled_for(ctx.tenant.id),
        policy_pack_platform=policy_pack_platform_enabled_for(ctx.tenant.id),
        native_controls=bool(settings.native_control_framework),
    )
