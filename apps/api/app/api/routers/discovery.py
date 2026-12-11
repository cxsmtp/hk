from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.envelopes import MAX_PAGE, MAX_PAGE_SIZE, ListEnvelope, paginate_rows
from app.core.auth import get_current_user
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.account_identity import AIAccountObservation
from app.db.models.discovery import DiscoveryApplication
from app.db.models.finding import Finding
from app.db.models.user import User
from app.db.session import get_db
from app.services.app_protection_service import app_domains
from app.services.discovery_service import (
    DiscoveryAppGroup,
    assign_discovery_application_owner,
    block_discovery_application,
    discovery_application_group,
    discovery_key_for_name,
    group_discovery_applications,
    promote_discovery_application,
    resolve_discovery_application,
)


router = APIRouter(prefix="/discovery", tags=["discovery"])


class DiscoveryApplicationResponse(BaseModel):
    id: str
    tenant_id: str
    tool_key: str
    tool_name: str
    vendor: str
    status: str
    owner_user_id: str | None = None
    owner_department: str | None = None
    owner_label: str | None = None
    provisional_risk_tier: str | None = None
    ai_system_id: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    risk_score: int
    findings_total: int
    findings_open: int
    # Distinct people (user id or email) and machines seen using the app: from its findings and the account
    # detections of the browser extension. findings_total counts events, not people.
    users_distinct: int = 0
    machines_distinct: int = 0
    recommended_action: str
    metadata_json: dict
    # The hosts the app was seen on (chat.deepseek.com ...): attributes of its one record.
    hosts: list[str] = []
    # Records older releases kept beside this one for the same app (merged when read; folded in on a decision).
    merged_application_ids: list[str] = []
    created_at: datetime
    updated_at: datetime


class DiscoveryApplicationPromoteRequest(BaseModel):
    action: Literal["approve", "keep_monitoring"] = "approve"
    provisional_risk_tier: str | None = None


class DiscoveryApplicationBlockRequest(BaseModel):
    reason: str | None = None


class DiscoveryApplicationAssignOwnerRequest(BaseModel):
    owner_user_id: str | None = None
    owner_department: str | None = None


def _severity_weight(value: str) -> int:
    normalized = str(value or "").strip().lower()
    if normalized == "critical":
        return 40
    if normalized == "high":
        return 25
    if normalized in {"med", "medium"}:
        return 12
    return 5


def _build_finding_map(findings: list[Finding]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for finding in findings:
        key = discovery_key_for_name(finding.ai_tool or "unknown")
        bucket = out.setdefault(
            key,
            {
                "total": 0,
                "open": 0,
                "risk_score": 0,
                "latest_recommended_action": "",
                "latest_updated_at": datetime.min.replace(tzinfo=finding.updated_at.tzinfo if finding.updated_at else None),
                "users": set(),
                "machines": set(),
            },
        )
        bucket["total"] += 1
        person = str(finding.user_id or "").strip() or str(finding.user_email or "").strip().lower()
        if person:
            bucket["users"].add(person if finding.user_id else f"email:{person}")
        if str(finding.machine_id or "").strip():
            bucket["machines"].add(str(finding.machine_id).strip())
        if finding.status in {"open", "reviewing"}:
            bucket["open"] += 1
            bucket["risk_score"] += _severity_weight(finding.severity) + 4
        else:
            bucket["risk_score"] += _severity_weight(finding.severity)
        if finding.updated_at and finding.updated_at >= bucket["latest_updated_at"]:
            bucket["latest_updated_at"] = finding.updated_at
            bucket["latest_recommended_action"] = finding.recommended_action
    return out


def _add_account_observations(db: Session, tenant_id: str, finding_map: dict[str, dict]) -> dict[str, dict]:
    """Count the people the extension saw signed in to each app (account detections) among its users."""

    rows = db.scalars(select(AIAccountObservation).where(AIAccountObservation.tenant_id == tenant_id)).all()
    for row in rows:
        names = [row.domain] if row.domain else [domain for domain in app_domains(row.app)]
        for name in names[:1]:
            key = discovery_key_for_name(name)
            bucket = finding_map.setdefault(key, {"total": 0, "open": 0, "risk_score": 0, "users": set(), "machines": set()})
            bucket.setdefault("users", set())
            bucket["users"].add(row.user_id or (f"email:{row.user_email}" if row.user_email else row.subject_key))
            if str(row.subject_key or "").startswith("endpoint:"):
                bucket.setdefault("machines", set()).add(row.subject_key[len("endpoint:"):])
    return finding_map


def _to_response(row: DiscoveryApplication, finding_map: dict[str, dict], group: DiscoveryAppGroup | None = None) -> DiscoveryApplicationResponse:
    group = group or DiscoveryAppGroup(key=row.tool_key, primary=row, members=[row])
    metrics = finding_map.get(group.key, {})
    owner_label = row.owner_department or row.owner_user_id
    recommended = metrics.get("latest_recommended_action") or "Continue monitoring until governance decision is finalized."
    risk_score = min(100, int(metrics.get("risk_score", 0)))
    return DiscoveryApplicationResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        tool_key=row.tool_key,
        tool_name=row.tool_name,
        vendor=row.vendor,
        status=group.status,
        owner_user_id=row.owner_user_id,
        owner_department=row.owner_department,
        owner_label=owner_label,
        provisional_risk_tier=row.provisional_risk_tier,
        ai_system_id=row.ai_system_id,
        first_seen_at=row.first_seen_at,
        last_seen_at=group.last_seen_at,
        risk_score=risk_score,
        findings_total=int(metrics.get("total", 0)),
        findings_open=int(metrics.get("open", 0)),
        users_distinct=len(metrics.get("users") or ()),
        machines_distinct=len(metrics.get("machines") or ()),
        recommended_action=recommended,
        metadata_json=row.metadata_json or {},
        hosts=group.hosts,
        merged_application_ids=[twin.id for twin in group.twins],
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _response_for(db: Session, tenant_id: str, row: DiscoveryApplication) -> DiscoveryApplicationResponse:
    """One app's response: its record merged with any host record of the same app, and the findings that name it
    under any of its names."""

    group = discovery_application_group(db, tenant_id=tenant_id, application=row)
    findings = db.scalars(select(Finding).where(Finding.tenant_id == tenant_id)).all()
    finding_map = _build_finding_map([f for f in findings if discovery_key_for_name(f.ai_tool or "unknown") == group.key])
    finding_map = _add_account_observations(db, tenant_id, finding_map)
    return _to_response(group.primary, finding_map, group)


@router.get("/applications", response_model=ListEnvelope[DiscoveryApplicationResponse])
def list_discovery_applications(
    status_filter: str | None = None,
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
):
    # One row per app: the host records older releases stored beside an app's catalogue record are merged here, and
    # Hawk AI's own plumbing (monitoring_signal_ingest ...) is left out.
    rows = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == ctx.tenant.id)).all()
    groups = group_discovery_applications(rows)
    if status_filter:
        groups = [group for group in groups if group.status == status_filter]
    groups.sort(key=lambda group: group.last_seen_at, reverse=True)
    finding_rows = db.scalars(select(Finding).where(Finding.tenant_id == ctx.tenant.id)).all()
    finding_map = _add_account_observations(db, ctx.tenant.id, _build_finding_map(finding_rows))
    dto_rows = [_to_response(group.primary, finding_map, group) for group in groups]
    page_items, total, safe_page, safe_page_size = paginate_rows(dto_rows, page=page, page_size=page_size)
    return ListEnvelope[DiscoveryApplicationResponse](
        items=page_items,
        total=total,
        page=safe_page,
        page_size=safe_page_size,
    )


@router.get("/applications/{application_id}", response_model=DiscoveryApplicationResponse)
def get_discovery_application_by_id(
    application_id: str,
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
):
    row = resolve_discovery_application(db, tenant_id=ctx.tenant.id, application_id=application_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery application not found")
    return _response_for(db, ctx.tenant.id, row)


@router.post("/applications/{application_id}/promote", response_model=DiscoveryApplicationResponse)
def promote_discovery_application_endpoint(
    application_id: str,
    payload: DiscoveryApplicationPromoteRequest,
    ctx: TenantContext = Depends(require_permission("discovery.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = resolve_discovery_application(db, tenant_id=ctx.tenant.id, application_id=application_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery application not found")
    try:
        row = promote_discovery_application(
            db,
            tenant_id=ctx.tenant.id,
            application=row,
            action=payload.action,
            provisional_risk_tier=payload.provisional_risk_tier,
            actor_user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    db.commit()
    db.refresh(row)
    return _response_for(db, ctx.tenant.id, row)


@router.post("/applications/{application_id}/block", response_model=DiscoveryApplicationResponse)
def block_discovery_application_endpoint(
    application_id: str,
    payload: DiscoveryApplicationBlockRequest,
    ctx: TenantContext = Depends(require_permission("discovery.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = resolve_discovery_application(db, tenant_id=ctx.tenant.id, application_id=application_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery application not found")
    row = block_discovery_application(
        db,
        tenant_id=ctx.tenant.id,
        application=row,
        reason=payload.reason,
        actor_user_id=current_user.id,
    )
    db.commit()
    db.refresh(row)
    return _response_for(db, ctx.tenant.id, row)


@router.post("/applications/{application_id}/assign-owner", response_model=DiscoveryApplicationResponse)
def assign_discovery_application_owner_endpoint(
    application_id: str,
    payload: DiscoveryApplicationAssignOwnerRequest,
    ctx: TenantContext = Depends(require_permission("discovery.review")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not payload.owner_user_id and not payload.owner_department:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide owner_user_id or owner_department",
        )

    row = resolve_discovery_application(db, tenant_id=ctx.tenant.id, application_id=application_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery application not found")

    try:
        row = assign_discovery_application_owner(
            db,
            tenant_id=ctx.tenant.id,
            application=row,
            owner_user_id=payload.owner_user_id,
            owner_department=payload.owner_department,
            actor_user_id=current_user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    db.commit()
    db.refresh(row)
    return _response_for(db, ctx.tenant.id, row)
