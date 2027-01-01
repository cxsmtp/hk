"""Red team and continuous control validation (app/services/redteam_validation/).

- /validation/targets: how each AI system is tested as it is used (hawk_gateway, http_app, mcp_server); create, change,
  remove, and test the connection. Secret headers are written, never read back.
- /validation/packs: the packs a run can use (the output-control pack, one per catalogue category).
- /validation/scenarios: the catalogue's scenarios, for a custom pack.
- /validation/expectations: the control expectation matrix (view, edit the draft, approve, versions, export as CSV or
  JSON with an evidence signature).
- /validation/schedules: daily / weekly / on-change re-runs.
- /validation/runs: run a pack now, the run history, a run's detail, its comparison with a baseline
  (``?baseline=previous|<run_id>``) and its signed evidence.
- /validation/regressions: per AI system, the controls that stopped working as agreed.
- /validation/fingerprint: the versions an AI system would be tested at now.

Reads need simulations.view; running needs simulations.operate; targets, schedules and the matrix need
simulations.manage. Every change, run, approval and export is audit-logged.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps_control_plane import require_control_plane_healthy
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.ai_system import AISystem
from app.db.models.redteam_validation import RedTeamSchedule, RedTeamTarget
from app.db.session import get_db
from app.services import evidence_signing
from app.services.audit_service import write_audit_log
from app.services.redteam_validation import expectations as matrix
from app.services.redteam_validation.fingerprint import compute_version_fingerprint
from app.services.redteam_validation.runs import (
    MAX_SCENARIOS_PER_RUN,
    compare_with,
    controls_stopped_working,
    get_run,
    list_runs,
    run_validation,
    serialize_run,
    signed_evidence,
)
from app.services.simulation_catalog_source import SimulationCatalogMissing
from app.services.redteam_validation.schedules import create_schedule, serialize_schedule, update_schedule
from app.services.redteam_validation.targets import (
    KIND_DESCRIPTIONS,
    TargetError,
    create_target,
    get_target,
    serialize_target,
    test_connection,
    update_target,
)

router = APIRouter(
    prefix="/validation",
    tags=["red-team-validation"],
    dependencies=[Depends(require_control_plane_healthy(module="simulations"))],
)

viewers = require_permission("simulations.view")
operators = require_permission("simulations.operate")
managers = require_permission("simulations.manage")


def _actor(ctx: TenantContext) -> str | None:
    return str(ctx.user.id) if getattr(ctx, "user", None) is not None else None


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


def _bad_request(exc: Exception) -> HTTPException:
    # A missing catalog is the server's fault, not the request's: it goes on to app/main.py's plain 503.
    if isinstance(exc, SimulationCatalogMissing):
        raise exc
    return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc))


def _require_ai_system(db: Session, ctx: TenantContext, ai_system_id: str) -> AISystem:
    row = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")
    return row


# ---------------------------------------------------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------------------------------------------------


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_system_id: str
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["hawk_gateway", "http_app", "mcp_server"]
    config: dict[str, Any] = Field(default_factory=dict)
    #: http_app: {"headers": {"Authorization": "Bearer ..."}}; mcp_server: {"capability_token": "..."}
    secrets: dict[str, Any] = Field(default_factory=dict)


class TargetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, max_length=255)
    config: dict[str, Any] | None = None
    secrets: dict[str, Any] | None = None
    #: Change secrets one at a time, the others kept: {"headers": {"Authorization": "Bearer ...", "X-Old": null}}
    #: (http_app) or {"capability_token": "..." | null} (mcp_server). Not with ``secrets``.
    secret_changes: dict[str, Any] | None = None
    enabled: bool | None = None


@router.get("/targets")
def list_targets(ai_system_id: str | None = None, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    query = select(RedTeamTarget).where(RedTeamTarget.tenant_id == ctx.tenant.id)
    if ai_system_id:
        query = query.where(RedTeamTarget.ai_system_id == ai_system_id)
    rows = db.scalars(query.order_by(RedTeamTarget.created_at.desc())).all()
    return {"items": [serialize_target(row) for row in rows], "kinds": KIND_DESCRIPTIONS}


@router.post("/targets", status_code=status.HTTP_201_CREATED)
def add_target(payload: TargetCreate, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    try:
        row = create_target(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=payload.ai_system_id,
            name=payload.name,
            kind=payload.kind,
            config=payload.config,
            secrets=payload.secrets,
            actor_user_id=_actor(ctx),
        )
    except TargetError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.target.create", resource_type="redteam_target", resource_id=row.id, payload={"kind": row.kind, "ai_system_id": row.ai_system_id, "secret_names": sorted((payload.secrets or {}).get("headers", {}) or {}) if row.kind == "http_app" else []})
    db.commit()
    return serialize_target(row)


def _target_or_404(db: Session, ctx: TenantContext, target_id: str) -> RedTeamTarget:
    row = get_target(db, tenant_id=ctx.tenant.id, target_id=target_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Validation target not found")
    return row


@router.get("/targets/{target_id}")
def read_target(target_id: str, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    return serialize_target(_target_or_404(db, ctx, target_id))


@router.patch("/targets/{target_id}")
def change_target(target_id: str, payload: TargetPatch, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    row = _target_or_404(db, ctx, target_id)
    try:
        update_target(db, row=row, name=payload.name, config=payload.config, secrets=payload.secrets, enabled=payload.enabled, secret_changes=payload.secret_changes)
    except TargetError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    # Which secrets changed, by name only: never a value.
    changes = dict(payload.secret_changes or {})
    named = dict(changes.get("headers") or {}) if isinstance(changes.get("headers"), dict) else {}
    if "capability_token" in changes:
        named["capability_token"] = changes["capability_token"]
    secret_audit = {
        "set": sorted(str(name) for name, value in named.items() if value not in (None, "")),
        "removed": sorted(str(name) for name, value in named.items() if value in (None, "")),
    }
    _audit(db, ctx, action="redteam.target.update", resource_type="redteam_target", resource_id=row.id, payload={"fields": sorted(key for key, value in payload.model_dump().items() if value is not None and key not in {"secrets", "secret_changes"}), "secrets_replaced": payload.secrets is not None, "secrets_changed": secret_audit if payload.secret_changes is not None else None})
    db.commit()
    return serialize_target(row)


@router.delete("/targets/{target_id}")
def remove_target(target_id: str, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    row = _target_or_404(db, ctx, target_id)
    # A schedule that uses the target would silently become a replay run without it (HK-00.03.86): refuse instead.
    using = db.scalars(select(RedTeamSchedule.name).where(RedTeamSchedule.tenant_id == ctx.tenant.id, RedTeamSchedule.target_id == row.id)).all()
    if using:
        raise HTTPException(
            status_code=409,
            detail=f"Schedules still use this target ({', '.join(sorted(using)[:5])}{'…' if len(using) > 5 else ''}): move them to another target or delete them first.",
        )
    _audit(db, ctx, action="redteam.target.delete", resource_type="redteam_target", resource_id=row.id, payload={"kind": row.kind, "ai_system_id": row.ai_system_id})
    db.delete(row)
    db.commit()
    return {"deleted": target_id}


@router.post("/targets/{target_id}/test")
def test_target(target_id: str, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    row = _target_or_404(db, ctx, target_id)
    result = test_connection(db, target=row, actor_user_id=_actor(ctx))
    _audit(db, ctx, action="redteam.target.test", resource_type="redteam_target", resource_id=row.id, payload={"ok": result.get("ok"), "reason": result.get("reason")})
    db.commit()
    return result


# ---------------------------------------------------------------------------------------------------------------------
# Packs and the expectation matrix
# ---------------------------------------------------------------------------------------------------------------------


@router.get("/packs")
def packs(ctx: TenantContext = Depends(viewers)):
    del ctx
    return {"items": matrix.list_packs()}


@router.get("/scenarios")
def scenarios(ctx: TenantContext = Depends(viewers)):
    """The catalogue's scenarios, for picking a custom pack (``{"pack": "custom", "simulation_ids": [...]}``)."""

    del ctx
    return {"items": matrix.list_scenarios(), "max_per_run": MAX_SCENARIOS_PER_RUN}


@router.get("/executability")
def executability(ctx: TenantContext = Depends(viewers)):
    """Which catalogue scenarios Hawk AI can run now, which run but show an expected gap, and which need a system
    outside Hawk AI (simulation_catalog_runners.executability_report), for the Red team page."""

    del ctx
    from app.services.simulation_catalog_execution import present_environments
    from app.services.simulation_catalog_runners import executability_report

    # A scenario that needs the OCR engine counts as runnable now where it is installed (Settings → About).
    report = executability_report(environments=present_environments())
    after = dict(report["summary"].get("after") or {})
    return {
        "total": int(report["summary"].get("total") or 0),
        "runnable_now": int(after.get("executable_now") or 0),
        "expected_gaps": int(after.get("expected_gap") or 0),
        "needs_outside_environment": int(after.get("requires_environment") or 0),
        "by_category": report["summary"].get("after_by_category") or {},
        "status_definitions": report["status_definitions"],
        "expected_gap_reasons": report["expected_gaps"],
        "environment_requirements": report["environment_requirements"],
        "principle": report["principle"],
    }


def _pack_ids(pack: str) -> list[str]:
    try:
        return matrix.resolve_pack(pack)[1]
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.get("/expectations")
def view_expectations(
    ai_system_id: str | None = None,
    pack: str = matrix.OUTPUT_PACK,
    ctx: TenantContext = Depends(viewers),
    db: Session = Depends(get_db),
):
    if ai_system_id:
        _require_ai_system(db, ctx, ai_system_id)
    ids = _pack_ids(pack)
    return {
        "ai_system_id": ai_system_id,
        "pack": pack,
        "approved": matrix.serialize_matrix(matrix.latest_matrix(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, status="approved")),
        "draft": matrix.serialize_matrix(matrix.latest_matrix(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, status="draft")),
        "rows": matrix.matrix_rows(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, simulation_ids=ids),
        "outcomes": ["allow", "flag", "block", "redact", "replace"],
        "note": "redact and replace stop the answer as it was and are compared as block.",
    }


class MatrixCell(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(min_length=1, max_length=128)
    scenario: str = Field(min_length=1, max_length=160)
    outcome: str | None = None
    comment: str = Field(default="", max_length=1000)


class MatrixEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_system_id: str | None = None
    cells: list[MatrixCell] = Field(min_length=1, max_length=500)


@router.put("/expectations/draft")
def edit_expectations(payload: MatrixEdit, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    if payload.ai_system_id:
        _require_ai_system(db, ctx, payload.ai_system_id)
    try:
        draft, changes = matrix.edit_draft(db, tenant_id=ctx.tenant.id, ai_system_id=payload.ai_system_id, cells=[cell.model_dump() for cell in payload.cells], actor_user_id=_actor(ctx))
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.expectations.edit", resource_type="redteam_expectation_matrix", resource_id=draft.id, payload={"ai_system_id": payload.ai_system_id, "version": draft.version, "changes": changes[:200]})
    db.commit()
    return matrix.serialize_matrix(draft)


class MatrixApprove(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_system_id: str | None = None
    comment: str = Field(default="", max_length=2000)


@router.post("/expectations/approve")
def approve_expectations(payload: MatrixApprove, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    if payload.ai_system_id:
        _require_ai_system(db, ctx, payload.ai_system_id)
    try:
        approved = matrix.approve_draft(db, tenant_id=ctx.tenant.id, ai_system_id=payload.ai_system_id, actor_user_id=_actor(ctx), comment=payload.comment)
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.expectations.approve", resource_type="redteam_expectation_matrix", resource_id=approved.id, payload={"ai_system_id": payload.ai_system_id, "version": approved.version, "cells": len(approved.entries or []), "comment": payload.comment})
    db.commit()
    return matrix.serialize_matrix(approved)


@router.get("/expectations/versions")
def expectation_versions(ai_system_id: str | None = None, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    rows = matrix.list_versions(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    return {"items": [matrix.serialize_matrix(row) for row in rows]}


@router.get("/expectations/export")
def export_expectations(
    ai_system_id: str | None = None,
    pack: str = matrix.OUTPUT_PACK,
    format: Literal["csv", "json"] = "csv",
    ctx: TenantContext = Depends(viewers),
    db: Session = Depends(get_db),
):
    if ai_system_id:
        _require_ai_system(db, ctx, ai_system_id)
    rows = matrix.export_rows(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, simulation_ids=_pack_ids(pack))
    if format == "json":
        body = json.dumps({"ai_system_id": ai_system_id, "pack": pack, "rows": rows}, indent=2)
        media, filename = "application/json", "control-expectations.json"
    else:
        body = matrix.rows_to_csv(rows)
        media, filename = "text/csv", "control-expectations.csv"
    data = body.encode("utf-8")
    _audit(db, ctx, action="redteam.expectations.export", resource_type="redteam_expectation_matrix", resource_id=ai_system_id or "tenant", payload={"format": format, "pack": pack, "rows": len(rows)})
    db.commit()
    headers = {"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"}
    try:
        headers.update(evidence_signing.service().header_for(data, artifact=filename))
    except evidence_signing.EvidenceSigningError as exc:
        headers[evidence_signing.STATUS_HEADER] = f"unsigned: {str(exc)[:120]}"
    return Response(data, media_type=media, headers=headers)


# ---------------------------------------------------------------------------------------------------------------------
# Schedules
# ---------------------------------------------------------------------------------------------------------------------


class ScheduleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_system_id: str
    target_id: str | None = None
    name: str = Field(min_length=1, max_length=255)
    cadence: Literal["daily", "weekly", "on_change"] = "daily"
    hour_utc: int = Field(default=2, ge=0, le=23)
    minute_utc: int = Field(default=0, ge=0, le=59)
    weekday: int = Field(default=0, ge=0, le=6)
    pack: dict[str, Any] = Field(default_factory=lambda: {"pack": matrix.OUTPUT_PACK})
    run_on_change: bool = True


class SchedulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str | None = None
    name: str | None = Field(default=None, max_length=255)
    cadence: Literal["daily", "weekly", "on_change"] | None = None
    hour_utc: int | None = Field(default=None, ge=0, le=23)
    minute_utc: int | None = Field(default=None, ge=0, le=59)
    weekday: int | None = Field(default=None, ge=0, le=6)
    pack: dict[str, Any] | None = None
    enabled: bool | None = None
    run_on_change: bool | None = None


@router.get("/schedules")
def list_schedules(ai_system_id: str | None = None, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    query = select(RedTeamSchedule).where(RedTeamSchedule.tenant_id == ctx.tenant.id)
    if ai_system_id:
        query = query.where(RedTeamSchedule.ai_system_id == ai_system_id)
    return {"items": [serialize_schedule(row) for row in db.scalars(query.order_by(RedTeamSchedule.created_at.desc())).all()]}


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
def add_schedule(payload: ScheduleCreate, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    try:
        row = create_schedule(db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), **payload.model_dump())
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.schedule.create", resource_type="redteam_schedule", resource_id=row.id, payload=serialize_schedule(row))
    db.commit()
    return serialize_schedule(row)


def _schedule_or_404(db: Session, ctx: TenantContext, schedule_id: str) -> RedTeamSchedule:
    row = db.scalar(select(RedTeamSchedule).where(RedTeamSchedule.id == schedule_id, RedTeamSchedule.tenant_id == ctx.tenant.id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Validation schedule not found")
    return row


@router.patch("/schedules/{schedule_id}")
def change_schedule(schedule_id: str, payload: SchedulePatch, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    row = _schedule_or_404(db, ctx, schedule_id)
    try:
        update_schedule(db, row=row, changes=payload.model_dump())
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.schedule.update", resource_type="redteam_schedule", resource_id=row.id, payload={key: value for key, value in payload.model_dump().items() if value is not None})
    db.commit()
    return serialize_schedule(row)


@router.delete("/schedules/{schedule_id}")
def remove_schedule(schedule_id: str, ctx: TenantContext = Depends(managers), db: Session = Depends(get_db)):
    row = _schedule_or_404(db, ctx, schedule_id)
    _audit(db, ctx, action="redteam.schedule.delete", resource_type="redteam_schedule", resource_id=row.id, payload={"ai_system_id": row.ai_system_id})
    db.delete(row)
    db.commit()
    return {"deleted": schedule_id}


@router.post("/schedules/{schedule_id}/run")
def run_schedule_now(schedule_id: str, ctx: TenantContext = Depends(operators), db: Session = Depends(get_db)):
    row = _schedule_or_404(db, ctx, schedule_id)
    try:
        run = run_validation(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=row.ai_system_id,
            target_id=row.target_id,
            pack=dict(row.pack or {}),
            trigger="manual",
            trigger_reasons=[{"reason": "run now from the schedule"}],
            schedule=row,
            actor_user_id=_actor(ctx),
        )
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.run.failed" if run.status == "failed" else "redteam.run.complete", resource_type="redteam_run", resource_id=run.id, payload={"schedule_id": row.id, "summary": {k: run.summary.get(k) for k in ("total", "passed", "failed", "not_executable")}})
    db.commit()
    return serialize_run(run)


# ---------------------------------------------------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------------------------------------------------


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ai_system_id: str
    target_id: str | None = None
    pack: dict[str, Any] = Field(default_factory=lambda: {"pack": matrix.OUTPUT_PACK})


@router.post("/runs", status_code=status.HTTP_201_CREATED)
def start_run(payload: RunRequest, ctx: TenantContext = Depends(operators), db: Session = Depends(get_db)):
    _require_ai_system(db, ctx, payload.ai_system_id)
    try:
        run = run_validation(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=payload.ai_system_id,
            target_id=payload.target_id,
            pack=payload.pack,
            trigger="manual",
            actor_user_id=_actor(ctx),
        )
    except ValueError as exc:
        db.rollback()
        raise _bad_request(exc) from exc
    _audit(db, ctx, action="redteam.run.failed" if run.status == "failed" else "redteam.run.complete", resource_type="redteam_run", resource_id=run.id, payload={"pack": run.pack_key, "target_kind": run.target_kind, "summary": {k: run.summary.get(k) for k in ("total", "passed", "failed", "not_executable")}})
    db.commit()
    return serialize_run(run)


@router.get("/runs")
def runs(ai_system_id: str | None = None, limit: int = Query(default=50, ge=1, le=200), ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    return {"items": [serialize_run(row, with_results=False) for row in list_runs(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, limit=limit)]}


def _run_or_404(db: Session, ctx: TenantContext, run_id: str):
    row = get_run(db, tenant_id=ctx.tenant.id, run_id=run_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Validation run not found")
    return row


@router.get("/runs/{run_id}")
def run_detail(run_id: str, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    return serialize_run(_run_or_404(db, ctx, run_id))


@router.get("/runs/{run_id}/compare")
def run_compare(run_id: str, baseline: str = "previous", ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    row = _run_or_404(db, ctx, run_id)
    try:
        return {"run_id": row.id, **compare_with(db, run=row, baseline=baseline)}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise _bad_request(exc) from exc


@router.get("/runs/{run_id}/evidence")
def run_evidence(run_id: str, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    row = _run_or_404(db, ctx, run_id)
    try:
        signed = signed_evidence(row)
    except evidence_signing.EvidenceSigningError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Evidence could not be signed: {exc}") from exc
    _audit(db, ctx, action="redteam.run.evidence_export", resource_type="redteam_run", resource_id=row.id, payload={"document_sha256": (row.evidence or {}).get("document_sha256"), "kid": (row.evidence or {}).get("signature_kid")})
    db.commit()
    data = json.dumps(signed, indent=2, default=str).encode("utf-8")
    return Response(data, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="validation-run-{row.id}.json"', "Cache-Control": "no-store"})


@router.get("/regressions")
def regressions(ai_system_id: str, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    _require_ai_system(db, ctx, ai_system_id)
    return controls_stopped_working(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)


@router.get("/fingerprint")
def fingerprint(ai_system_id: str, target_id: str | None = None, ctx: TenantContext = Depends(viewers), db: Session = Depends(get_db)):
    _require_ai_system(db, ctx, ai_system_id)
    target = _target_or_404(db, ctx, target_id) if target_id else None
    return compute_version_fingerprint(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, target=target)
