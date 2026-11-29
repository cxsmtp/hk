"""Console → QuickScan: the 15-minute AI Exposure QuickScan (app/services/quickscan_service.py).

- POST /quickscan/run: start a scan (quickscan.run). Queued on the worker (app/jobs/quickscan_jobs.py); run inline
  when the broker cannot be reached, and in tests. Answers 202 with the run (poll GET /quickscan/runs/{id}).
- GET /quickscan/runs: the tenant's runs, newest first (quickscan.read).
- GET /quickscan/runs/{id}: one run with every check (quickscan.read).
- GET /quickscan/runs/{id}/compare: before/after against the run before it, and the fixes applied in between.
- GET /quickscan/runs/{id}/report?format=json|html: the report; html is a download, ready to print to PDF.
- POST /quickscan/runs/{id}/fixes/preview: the dry run of a "Fix now": what it would change, in plain language
  (quickscan.run; nothing changes). A fix that changes something answers a previewId, good for 15 minutes and one use.
- POST /quickscan/runs/{id}/fixes: apply it, with {"confirm": true, "previewId": …} (quickscan.run and the permission
  of what it changes); recorded in the audit log (quickscan.fix.applied) with the run, the finding and the preview.
- GET /quickscan/fixes?run=…: the fixes applied (quickscan.read).
"""

from __future__ import annotations

import logging
import os
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Query
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.rbac import REFUSED, holds, require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import quickscan_service as qs
from app.services.audit_service import write_audit_log

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/quickscan", tags=["quickscan"])
NO_STORE = {"Cache-Control": "no-store"}
RUN, READ = "quickscan.run", "quickscan.read"


def _refused(error: qs.QuickScanError) -> JSONResponse:
    return JSONResponse(status_code=error.status_code, content={"error": error.message, "detail": error.message}, headers=NO_STORE)


def run_inline() -> bool:
    """Run the scan in the request instead of on the worker: in tests, or when QUICKSCAN_INLINE=1."""

    return str(settings.env or "").lower() == "test" or os.getenv("QUICKSCAN_INLINE", "").strip() == "1"


def _dispatch(db: Session, run: Any) -> Any:
    if not run_inline():
        try:
            from app.jobs.quickscan_jobs import run_quickscan

            run_quickscan.apply_async(args=[run.tenant_id, run.id], queue="default", retry=False)
            run.dispatch = "worker"
            db.commit()
            return run
        except Exception as exc:  # noqa: BLE001 - the broker's error may carry credentials: never reflected
            logger.warning("QuickScan could not reach the worker (%s); running inline.", type(exc).__name__)
    run.dispatch = "inline"
    run = qs.execute_run(db, run)
    db.commit()
    return run


@router.post("/run")
def start_run(ctx: TenantContext = Depends(require_permission(RUN)), db: Session = Depends(get_db)):
    try:
        run = qs.create_run(db, ctx.tenant.id, actor=ctx.user)
    except qs.QuickScanError as error:
        db.rollback()
        return _refused(error)
    write_audit_log(
        db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, actor_type="human",
        action="quickscan.run.started", resource_type="quickscan_run", resource_id=run.id,
        payload={"outcome": "info", "reason": f"QuickScan run {run.id} started."},
    )
    db.commit()
    run = _dispatch(db, run)
    return JSONResponse(qs.run_view(run), status_code=202, headers=NO_STORE)


@router.get("/runs")
def list_runs(limit: int = Query(default=20, ge=1, le=100), ctx: TenantContext = Depends(require_permission(READ)), db: Session = Depends(get_db)):
    rows = qs.list_runs(db, ctx.tenant.id, limit=limit)
    return JSONResponse({
        "items": [qs.run_view(r, full=False) for r in rows],
        "mayRun": holds(ctx, RUN),
        "pillars": qs.PILLARS,
        "checks": {k: {"title": v["title"], "pillar": v["pillar"], "weight": v["weight"], "source": v["source"]} for k, v in qs.CHECKS.items()},
    }, headers=NO_STORE)


@router.get("/runs/{run_id}")
def get_run(run_id: str, ctx: TenantContext = Depends(require_permission(READ)), db: Session = Depends(get_db)):
    try:
        run = qs.get_run(db, ctx.tenant.id, run_id)
    except qs.QuickScanError as error:
        return _refused(error)
    return JSONResponse({**qs.run_view(run), "mayRun": holds(ctx, RUN), "fixes": qs.list_fixes(db, ctx.tenant.id, run.id)}, headers=NO_STORE)


@router.get("/runs/{run_id}/compare")
def compare_run(run_id: str, ctx: TenantContext = Depends(require_permission(READ)), db: Session = Depends(get_db)):
    try:
        run = qs.get_run(db, ctx.tenant.id, run_id)
    except qs.QuickScanError as error:
        return _refused(error)
    return JSONResponse(qs.compare(db, run), headers=NO_STORE)


@router.get("/runs/{run_id}/report")
def get_report(run_id: str, format: str = Query(default="json", pattern="^(json|html)$"), ctx: TenantContext = Depends(require_permission(READ)), db: Session = Depends(get_db)):
    try:
        run = qs.get_run(db, ctx.tenant.id, run_id)
        data = qs.report(db, run, tenant_name=str(ctx.tenant.name or ""))
    except qs.QuickScanError as error:
        return _refused(error)
    write_audit_log(
        db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, actor_type="human",
        action="quickscan.report.exported", resource_type="quickscan_run", resource_id=run.id,
        payload={"outcome": "info", "reason": f"QuickScan report for run {run.id} exported ({format})."},
    )
    db.commit()
    stamp = (data.get("finishedAt") or "")[:16].replace(":", "")
    if format == "html":
        return HTMLResponse(
            qs.report_html(data),
            headers={**NO_STORE, "Content-Disposition": f'attachment; filename="hawk-quickscan-{stamp or run.id[:8]}.html"'},
        )
    return JSONResponse(data, headers=NO_STORE)


def _fix_body(body: dict[str, Any] | None) -> dict[str, Any]:
    body = body if isinstance(body, dict) else {}
    return {
        "check_id": str(body.get("checkId") or body.get("check_id") or "")[:64],
        "action": str(body.get("action") or "")[:32],
        "target": str(body.get("target") or "")[:255],
        "mode": str(body.get("mode") or "")[:16],
    }


def _preview_id(body: dict[str, Any] | None) -> str:
    body = body if isinstance(body, dict) else {}
    return str(body.get("previewId") or body.get("preview_id") or "")[:36]


@router.post("/runs/{run_id}/fixes/preview")
def preview_fix(run_id: str, body: Annotated[dict[str, Any] | None, Body()] = None, ctx: TenantContext = Depends(require_permission(RUN)), db: Session = Depends(get_db)):
    args = _fix_body(body)
    try:
        run = qs.get_run(db, ctx.tenant.id, run_id)
        preview = qs.preview_fix(db, ctx.tenant.id, run, actor=ctx.user, **args)
    except qs.QuickScanError as error:
        db.rollback()
        return _refused(error)
    db.commit()
    permission = preview.get("permission")
    preview["mayApply"] = bool(preview["mutates"]) and (permission is None or holds(ctx, permission))
    return JSONResponse(preview, headers=NO_STORE)


@router.post("/runs/{run_id}/fixes")
def apply_fix(run_id: str, body: Annotated[dict[str, Any] | None, Body()] = None, ctx: TenantContext = Depends(require_permission(RUN)), db: Session = Depends(get_db)):
    args = _fix_body(body)
    permission = (qs.FIX_ACTIONS.get(args["action"]) or {}).get("permission")
    if permission and not holds(ctx, permission):
        return JSONResponse(status_code=403, content={"error": REFUSED, "detail": REFUSED}, headers=NO_STORE)
    try:
        run = qs.get_run(db, ctx.tenant.id, run_id)
        fix = qs.apply_fix(
            db, ctx.tenant.id, run, confirm=bool((body or {}).get("confirm") is True), preview_id=_preview_id(body), actor=ctx.user, **args
        )
    except qs.QuickScanError as error:
        db.rollback()
        return _refused(error)
    db.commit()
    return JSONResponse(qs.fix_view(fix), status_code=201, headers=NO_STORE)


@router.get("/fixes")
def list_fixes(run: str = Query(default=""), ctx: TenantContext = Depends(require_permission(READ)), db: Session = Depends(get_db)):
    return JSONResponse({"items": qs.list_fixes(db, ctx.tenant.id, run[:36] or None)}, headers=NO_STORE)
