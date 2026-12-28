from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.envelopes import MAX_PAGE, MAX_PAGE_SIZE, ListEnvelope, paginate_query, paginate_rows
from app.core.rbac import holds, require_permission
from app.core.tenant import TenantContext
from app.db.models.ai_system import AISystem
from app.db.models.ai_system_approval import AISystemApprovalGrant
from app.db.session import get_db
from app.services import ai_system_approval_service as approvals
from app.services.audit_service import write_audit_log
from app.services.governance_resolution import ai_system_is_approved
from app.services.policy_service import get_latest_policy_for_ai_system
from app.services.remediation import propose_remediation_action
from app.services.simulation_scheduler_service import (
    APPROVED_STATUSES,
    schedule_for_ai_system_approved,
    schedule_for_high_risk_tier,
)


router = APIRouter(prefix="/ai-systems", tags=["ai-systems"])

HIGH_RISK_TIERS = {"HIGH", "CRITICAL", "RESTRICTED", "PROHIBITED"}
RISK_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4, "RESTRICTED": 5, "PROHIBITED": 6}


def _risk_rank(value: str | None) -> int:
    return RISK_RANK.get(str(value or "").strip().upper(), 0)


def _owner_assigned(ai_system: AISystem) -> bool:
    metadata = dict(ai_system.metadata_json or {})
    return bool(
        str(metadata.get("owner_user_id") or "").strip()
        or str(metadata.get("owner_department") or "").strip()
        or str(metadata.get("business_owner_user_id") or "").strip()
        or str(metadata.get("technical_owner_user_id") or "").strip()
    )


def _build_lifecycle_missing_requirements(
    *,
    db: Session,
    tenant_id: str,
    ai_system: AISystem,
) -> list[str]:
    missing: list[str] = []
    if not str(ai_system.risk_tier or "").strip():
        missing.append("risk_classification")
    if not _owner_assigned(ai_system):
        missing.append("ownership_assignment")
    policy = get_latest_policy_for_ai_system(db, tenant_id=tenant_id, ai_system=ai_system, actor_type="human")
    if policy is None:
        missing.append("policy_mapping")
    return missing


def _merge_remediation_requirements(metadata: dict, requirements: list[str]) -> list[str]:
    merged = {
        *(str(item).strip() for item in (metadata.get("remediation_requirements") or []) if str(item).strip()),
        *(str(item).strip() for item in requirements if str(item).strip()),
    }
    return sorted(merged)


def _governance_state_snapshot(ai_system: AISystem) -> dict:
    metadata = dict(ai_system.metadata_json or {})
    return {
        "status": str(ai_system.status or ""),
        "risk_tier": str(ai_system.risk_tier or ""),
        "lifecycle_state": str(metadata.get("lifecycle_state") or ""),
        "governance_state": str(metadata.get("governance_state") or ""),
        "ownership_state": str(metadata.get("ownership_state") or ""),
        "business_owner_user_id": str(metadata.get("business_owner_user_id") or metadata.get("owner_user_id") or ""),
        "technical_owner_user_id": str(metadata.get("technical_owner_user_id") or ""),
    }


class AISystemCreate(BaseModel):
    name: str
    description: str = ""
    risk_tier: str
    asset_type: str | None = None
    provider: str | None = None
    version: str | None = None
    owner_team: str | None = None
    deployment_surface: str | None = None
    status_classification: str | None = Field(default=None, description="approved|shadow|under_review|blocked|deprecated")
    supported_clients: list[str] = Field(default_factory=list)
    connected_tools: list[str] = Field(default_factory=list)
    connected_data_sources: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    oauth_scopes: list[str] = Field(default_factory=list)
    blast_radius_score: float | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class AISystemUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    risk_tier: str | None = None
    status: str | None = Field(default=None, description="draft|active|paused|retired")
    asset_type: str | None = None
    provider: str | None = None
    version: str | None = None
    owner_user_id: str | None = None
    owner_team: str | None = None
    deployment_surface: str | None = None
    status_classification: str | None = Field(default=None, description="approved|shadow|under_review|blocked|deprecated")
    supported_clients: list[str] | None = None
    connected_tools: list[str] | None = None
    connected_data_sources: list[str] | None = None
    permissions: list[str] | None = None
    oauth_scopes: list[str] | None = None
    blast_radius_score: float | None = None
    evidence_refs: list[str] | None = None


class ApprovalRequestBody(BaseModel):
    scope: str | None = Field(default=None, max_length=16, description="blanket|one_time|time_bound (within the tier's policy)")
    duration_hours: int | None = Field(default=None, ge=1, le=approvals.MAX_DURATION_HOURS)
    reason: str | None = Field(default=None, max_length=500)
    target_status: str | None = Field(default=None, max_length=16, description="approved (default) or active, once approved")
    guided_demo: bool = Field(default=False, description="The guided demo's own system: its first administrator approves it alone")


class AISystemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    name: str
    description: str
    risk_tier: str
    status: str
    asset_type: str | None = None
    provider: str | None = None
    version: str | None = None
    owner_user_id: str | None = None
    owner_team: str | None = None
    deployment_surface: str | None = None
    status_classification: str | None = None
    supported_clients: list[str] = Field(default_factory=list)
    connected_tools: list[str] = Field(default_factory=list)
    connected_data_sources: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    oauth_scopes: list[str] = Field(default_factory=list)
    blast_radius_score: float | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    metadata_json: dict = Field(default_factory=dict)


def _metadata_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        normalized = str(item or "").strip()
        if normalized and normalized not in out:
            out.append(normalized)
    return out


def _to_ai_system_response(row: AISystem) -> AISystemResponse:
    metadata = dict(row.metadata_json or {})
    return AISystemResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        name=row.name,
        description=row.description,
        risk_tier=row.risk_tier,
        status=row.status,
        asset_type=str(metadata.get("asset_type") or "").strip() or None,
        provider=str(metadata.get("provider") or "").strip() or None,
        version=str(metadata.get("version") or "").strip() or None,
        owner_user_id=str(metadata.get("owner_user_id") or "").strip() or None,
        owner_team=str(metadata.get("owner_team") or "").strip() or None,
        deployment_surface=str(metadata.get("deployment_surface") or "").strip() or None,
        status_classification=str(metadata.get("status_classification") or "").strip() or None,
        supported_clients=_metadata_list(metadata.get("supported_clients")),
        connected_tools=_metadata_list(metadata.get("connected_tools")),
        connected_data_sources=_metadata_list(metadata.get("connected_data_sources")),
        permissions=_metadata_list(metadata.get("permissions")),
        oauth_scopes=_metadata_list(metadata.get("oauth_scopes")),
        blast_radius_score=(
            float(metadata.get("blast_radius_score"))
            if metadata.get("blast_radius_score") is not None
            else None
        ),
        evidence_refs=_metadata_list(metadata.get("evidence_refs")),
        metadata_json=metadata,
    )


@router.get("", response_model=ListEnvelope[AISystemResponse])
def list_ai_systems(
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    include_samples: bool = Query(False, description="Also list the built-in sample test target (the red team page asks for it)."),
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
):
    from app.services.sample_target import without_samples

    query = select(AISystem).where(AISystem.tenant_id == ctx.tenant.id)
    if not include_samples:
        query = without_samples(query, AISystem)
    page_items, total, safe_page, safe_page_size = paginate_query(
        db,
        query,
        page=page,
        page_size=page_size,
        transform=lambda row: _to_ai_system_response(row),
    )
    return ListEnvelope[AISystemResponse](items=page_items, total=total, page=safe_page, page_size=safe_page_size)


@router.post("", response_model=AISystemResponse)
def create_ai_system(
    payload: AISystemCreate,
    ctx: TenantContext = Depends(require_permission("discovery.operate")),
    db: Session = Depends(get_db),
):
    metadata = {
        "asset_type": str(payload.asset_type or "").strip() or None,
        "provider": str(payload.provider or "").strip() or None,
        "version": str(payload.version or "").strip() or None,
        "owner_team": str(payload.owner_team or "").strip() or None,
        "deployment_surface": str(payload.deployment_surface or "").strip() or None,
        "status_classification": str(payload.status_classification or "").strip() or None,
        "supported_clients": _metadata_list(payload.supported_clients),
        "connected_tools": _metadata_list(payload.connected_tools),
        "connected_data_sources": _metadata_list(payload.connected_data_sources),
        "permissions": _metadata_list(payload.permissions),
        "oauth_scopes": _metadata_list(payload.oauth_scopes),
        "blast_radius_score": payload.blast_radius_score,
        "evidence_refs": _metadata_list(payload.evidence_refs),
    }
    row = AISystem(
        tenant_id=ctx.tenant.id,
        name=payload.name,
        description=payload.description,
        risk_tier=payload.risk_tier,
        status="draft",
        metadata_json=metadata,
    )
    db.add(row)
    db.flush()

    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=None,
        actor_type="human",
        action="ai_system.create",
        resource_type="ai_system",
        resource_id=row.id,
        payload={"name": row.name, "risk_tier": row.risk_tier},
    )
    db.commit()
    db.refresh(row)
    return _to_ai_system_response(row)


@router.get("/{ai_system_id}", response_model=AISystemResponse)
def get_ai_system(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
):
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")
    return _to_ai_system_response(row)


@router.patch("/{ai_system_id}", response_model=AISystemResponse)
def update_ai_system(
    ai_system_id: str,
    payload: AISystemUpdate,
    ctx: TenantContext = Depends(require_permission("discovery.operate")),
    db: Session = Depends(get_db),
):
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")

    previous_status = str(row.status or "").strip().lower()
    previous_risk_tier = str(row.risk_tier or "").strip().upper()
    metadata = dict(row.metadata_json or {})
    actor_user_id = str(ctx.user.id) if getattr(ctx, "user", None) is not None else None

    # An approved status comes only from the approval workflow (POST /ai-systems/{id}/approval-requests, then the
    # approvers' decisions): a direct write of one is refused unless the system holds a standing approval now.
    requested_status = str(payload.status).strip().lower() if payload.status is not None else None
    if requested_status in approvals.APPROVED_STATUSES and not ai_system_is_approved(row):
        # LIVE keeps its own answer when the lifecycle prerequisites are missing (below).
        if not (requested_status == "live" and _build_lifecycle_missing_requirements(db=db, tenant_id=ctx.tenant.id, ai_system=row)):
            pending = approvals.pending_request_for(db, ctx.tenant.id, row.id)
            message = (
                f"An AI system becomes {requested_status} only through an approval: ask for one with "
                f"POST /ai-systems/{row.id}/approval-requests and have it approved under the "
                f"{approvals.tier_of(row.risk_tier) or str(row.risk_tier).upper()} policy."
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=actor_user_id,
                actor_type="human",
                action="ai_system.approval.bypass_refused",
                resource_type="ai_system",
                resource_id=row.id,
                payload={
                    "outcome": "refused",
                    "reason": message,
                    "requested_status": requested_status,
                    "current_status": previous_status,
                    "pending_approval_request_id": pending.id if pending else None,
                },
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "approval_required",
                    "message": message,
                    "pending_approval_request_id": pending.id if pending else None,
                },
            )

    # Lowering a classified system's risk tier would put it under a laxer approval policy (fewer approvers, more
    # roles): only those who may approve its current tier, or owners and admins, may lower it.
    requested_tier = str(payload.risk_tier).strip().upper() if payload.risk_tier is not None else None
    if requested_tier is not None and 0 < _risk_rank(requested_tier) < _risk_rank(previous_risk_tier) and not holds(ctx, "settings.manage"):
        old_tier = approvals.tier_of(previous_risk_tier)
        approvers = approvals.load_config(db, ctx.tenant.id)["tiers"][old_tier]["approver_roles"] if old_tier else []
        role = str(getattr(ctx, "role_key", None) or ctx.role or "").strip().lower()
        if role not in {str(item).lower() for item in approvers}:
            message = (
                f"Only {', '.join(approvers) if approvers else 'owners and admins'} may lower this AI system's risk tier "
                f"from {previous_risk_tier} (it would fall under a laxer approval policy)."
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=actor_user_id,
                actor_type="human",
                action="ai_system.risk_tier.lower_refused",
                resource_type="ai_system",
                resource_id=row.id,
                payload={"outcome": "refused", "reason": message, "from": previous_risk_tier, "to": requested_tier},
            )
            db.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"code": "risk_tier_lower_refused", "message": message})

    for field in ["name", "description", "risk_tier", "status"]:
        value = getattr(payload, field)
        if value is not None:
            setattr(row, field, value)

    metadata_updates = {
        "asset_type": payload.asset_type,
        "provider": payload.provider,
        "version": payload.version,
        "owner_user_id": payload.owner_user_id,
        "owner_team": payload.owner_team,
        "deployment_surface": payload.deployment_surface,
        "status_classification": payload.status_classification,
        "supported_clients": payload.supported_clients,
        "connected_tools": payload.connected_tools,
        "connected_data_sources": payload.connected_data_sources,
        "permissions": payload.permissions,
        "oauth_scopes": payload.oauth_scopes,
        "blast_radius_score": payload.blast_radius_score,
        "evidence_refs": payload.evidence_refs,
    }
    for key, value in metadata_updates.items():
        if value is None:
            continue
        if isinstance(value, list):
            metadata[key] = _metadata_list(value)
        else:
            normalized = str(value).strip() if isinstance(value, str) else value
            metadata[key] = normalized if normalized not in ("", []) else None
    row.metadata_json = metadata

    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=None,
        actor_type="human",
        action="ai_system.update",
        resource_type="ai_system",
        resource_id=row.id,
        payload=payload.model_dump(exclude_none=True),
    )
    # A changed AI system (model, provider, version, tools, risk tier...) is re-validated, debounced
    # (app/services/redteam_validation/fingerprint.py); never fails this update.
    from app.services.redteam_validation.fingerprint import notify_ai_system_changed

    notify_ai_system_changed(
        ctx.tenant.id,
        row.id,
        f"AI system updated: {', '.join(sorted(payload.model_dump(exclude_none=True))) or 'no fields'}",
        db=db,
    )

    current_status = str(row.status or "").strip().lower()
    current_risk_tier = str(row.risk_tier or "").strip().upper()
    approved_transition = previous_status not in APPROVED_STATUSES and current_status in APPROVED_STATUSES
    risk_tier_changed = current_risk_tier != previous_risk_tier
    risk_escalated = _risk_rank(current_risk_tier) > _risk_rank(previous_risk_tier)

    if current_status == "live":
        missing_requirements = _build_lifecycle_missing_requirements(db=db, tenant_id=ctx.tenant.id, ai_system=row)
        if missing_requirements:
            before_state = _governance_state_snapshot(row)
            requested_live_transition = previous_status != "live"
            row.status = (previous_status or "draft") if requested_live_transition else "restricted"
            metadata = dict(row.metadata_json or {})
            metadata["compliance_state"] = "NON_COMPLIANT"
            metadata["lifecycle_state"] = "REVIEW" if requested_live_transition else "RESTRICTED"
            metadata["governance_state"] = "REVIEW"
            metadata["ownership_state"] = "MISSING" if "ownership_assignment" in missing_requirements else metadata.get("ownership_state")
            metadata["last_lifecycle_blocked_at"] = datetime.now(timezone.utc).isoformat()
            metadata["missing_requirements"] = sorted(set(missing_requirements))
            metadata["requires_reapproval"] = True
            metadata["remediation_requirements"] = _merge_remediation_requirements(
                metadata,
                [
                    *missing_requirements,
                    "governance_review",
                ],
            )
            row.metadata_json = metadata
            db.flush()
            after_state = _governance_state_snapshot(row)

            reason_code = (
                "trust_center_owner_missing"
                if set(missing_requirements) == {"ownership_assignment"}
                else "trust_center_lifecycle_prereq_missing"
            )
            finding_type = (
                "trust_center_ownership_missing"
                if reason_code == "trust_center_owner_missing"
                else "trust_center_lifecycle_block"
            )

            remediation = propose_remediation_action(
                db,
                tenant_id=ctx.tenant.id,
                source_trigger_type="guardian_violation",
                source_trigger_id=(
                    f"trust_center_ownership_missing:{row.id}"
                    if reason_code == "trust_center_owner_missing"
                    else f"trust_center_lifecycle_block:{row.id}:{uuid4().hex[:8]}"
                ),
                target_type="ai_system",
                target_id=row.id,
                severity="high",
                context={
                    "ai_system_id": row.id,
                    "finding_type": finding_type,
                    "reason_code": reason_code,
                    "regulated": True,
                    "lifecycle_transition_requested": "live",
                    "missing_requirements": missing_requirements,
                    "related_control_ids": ["CTRL-TENANT-ISO-001"],
                    "state_before": before_state,
                    "state_after": after_state,
                },
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=None,
                actor_type="system",
                action="ai_system.lifecycle.transition_blocked",
                resource_type="ai_system",
                resource_id=row.id,
                payload={
                    "requested_status": "live",
                    "requested_transition_to_live": requested_live_transition,
                    "enforced_status": row.status,
                    "missing_requirements": missing_requirements,
                    "state_before": before_state,
                    "state_after": after_state,
                    "remediation_id": remediation.id,
                },
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=None,
                actor_type="system",
                action="auditor.notify.remediation_required",
                resource_type="ai_system",
                resource_id=row.id,
                payload={
                    "reason_code": reason_code,
                    "missing_requirements": missing_requirements,
                    "remediation_id": remediation.id,
                    "state_after": after_state,
                },
            )
            db.commit()
            if requested_live_transition:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "code": "lifecycle_transition_blocked",
                        "message": "LIVE transition blocked until governance prerequisites are resolved.",
                        "missing_requirements": missing_requirements,
                        "remediation_id": remediation.id,
                    },
                )

    if approved_transition:
        metadata = dict(row.metadata_json or {})
        metadata["governance_state"] = "APPROVED"
        metadata["lifecycle_state"] = metadata.get("lifecycle_state") or "ACTIVE"
        metadata["approved_at"] = datetime.now(timezone.utc).isoformat()
        row.metadata_json = metadata
        schedule_for_ai_system_approved(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=row.id,
            actor_user_id=None,
        )
    if risk_escalated:
        # A standing approval was given under the old tier's policy: a higher tier asks again under its own.
        for grant in db.scalars(
            select(AISystemApprovalGrant).where(
                AISystemApprovalGrant.tenant_id == ctx.tenant.id,
                AISystemApprovalGrant.ai_system_id == row.id,
                AISystemApprovalGrant.state == "ACTIVE",
            )
        ).all():
            if approvals.tier_of(previous_risk_tier) == approvals.tier_of(current_risk_tier):
                continue
            approvals.revoke_grant(
                db,
                tenant_id=ctx.tenant.id,
                grant_id=grant.id,
                actor_user_id=actor_user_id,
                actor_role=None,
                may_manage=True,
                reason=f"risk tier raised from {previous_risk_tier or '-'} to {current_risk_tier}",
            )
    if risk_tier_changed:
        schedule_for_high_risk_tier(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=row.id,
            risk_tier=row.risk_tier,
            actor_user_id=None,
        )
        if risk_escalated and current_risk_tier in HIGH_RISK_TIERS:
            before_state = _governance_state_snapshot(row)
            metadata = dict(row.metadata_json or {})
            metadata["risk_escalation_at"] = datetime.now(timezone.utc).isoformat()
            metadata["governance_state"] = "REVIEW"
            metadata["requires_reapproval"] = True
            metadata["remediation_requirements"] = _merge_remediation_requirements(
                metadata,
                ["risk_reassessment", "policy_alignment_review"],
            )
            if current_status == "live":
                row.status = "restricted"
                metadata["lifecycle_state"] = "RESTRICTED"
            row.metadata_json = metadata
            db.flush()
            after_state = _governance_state_snapshot(row)
            remediation = propose_remediation_action(
                db,
                tenant_id=ctx.tenant.id,
                source_trigger_type="runtime_pattern",
                # Keep both correlation fields intact within source_trigger_id's
                # 64-character contract, including the longest supported tier.
                source_trigger_id=f"risk_escalation:{row.id}:{current_risk_tier}",
                target_type="ai_system",
                target_id=row.id,
                severity="high",
                context={
                    "ai_system_id": row.id,
                    "finding_type": "trust_center_risk_escalation",
                    "reason_code": "runtime_or_monitoring_risk_escalation",
                    "related_control_ids": ["CTRL-TENANT-ISO-001", "CTRL-INPUT-001"],
                    "occurrence_count": 2,
                    "state_before": before_state,
                    "state_after": after_state,
                },
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=None,
                actor_type="system",
                action="ai_system.risk.escalated",
                resource_type="ai_system",
                resource_id=row.id,
                payload={
                    "from_risk_tier": previous_risk_tier,
                    "to_risk_tier": current_risk_tier,
                    "state_before": before_state,
                    "state_after": after_state,
                    "remediation_id": remediation.id,
                },
            )
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=None,
                actor_type="system",
                action="auditor.notify.risk_escalation",
                resource_type="ai_system",
                resource_id=row.id,
                payload={
                    "from_risk_tier": previous_risk_tier,
                    "to_risk_tier": current_risk_tier,
                    "remediation_id": remediation.id,
                    "state_after": after_state,
                },
            )

    db.commit()
    db.refresh(row)
    return _to_ai_system_response(row)


@router.post("/{ai_system_id}/approval-requests")
def request_ai_system_approval(
    ai_system_id: str,
    payload: ApprovalRequestBody | None = None,
    ctx: TenantContext = Depends(require_permission("discovery.operate")),
    db: Session = Depends(get_db),
):
    """Ask for this AI system to be approved, under its risk tier's approval policy (Settings → AI system approvals)."""

    body = payload or ApprovalRequestBody()
    actor_user_id = str(ctx.user.id) if getattr(ctx, "user", None) is not None else None
    try:
        request = approvals.request_approval(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=ai_system_id,
            actor_user_id=actor_user_id,
            scope=body.scope,
            duration_hours=body.duration_hours,
            reason=body.reason,
            target_status=body.target_status,
            guided_demo=body.guided_demo,
        )
    except approvals.ApprovalWorkflowError as error:
        db.rollback()
        if error.code != "not_found":
            approvals.record_refusal(db, tenant_id=ctx.tenant.id, actor_user_id=actor_user_id, ai_system_id=ai_system_id, error=error, step="request")
            db.commit()
        raise HTTPException(status_code=error.status_code, detail={"code": error.code, "message": error.message}) from None
    db.commit()
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    return {
        "request": approvals.request_view(request, system=row, actor_user_id=actor_user_id, actor_role=str(getattr(ctx, "role_key", "") or ctx.role or "")),
        "ai_system_status": row.status if row is not None else None,
    }
