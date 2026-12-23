"""The POV / value report (app/services/pov_report_service.py, Reports → POV report, https://docs.cyquake.com/t/licence#pov-report).

Owners and admins of the tenant only (``activation.manage``), scoped to the tenant. Open after the licence has ended
(app/core/licence_gate.py REPORT_OPEN_PREFIXES), so a POV's report can still be read, frozen and handed over.

- GET  /reports/value?start=&end=            the live report (default: the POV window, else the last 30 days)
- GET  /reports/value/settings               the value model's assumptions and the success criteria
- PUT  /reports/value/settings               change them (audited)
- GET  /reports/value/snapshots              the frozen reports, newest first
- POST /reports/value/snapshots              freeze the report now ({start?, end?}; audited)
- GET  /reports/value/snapshots/{id}         one frozen report
- GET  /reports/value/export/datasheets.zip  CSV datasheets (?snapshot_id= or ?start=&end=; audited)
- GET  /reports/value/export/report.html     the printable report, for "Save as PDF" (audited)
- GET  /reports/value/export/deck.pptx       the editable PowerPoint deck (audited)
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import pov_report_service as reports
from app.services import value_report_exports as exports
from app.services.audit_service import write_audit_log


router = APIRouter(prefix="/reports/value", tags=["value-report"])

NO_STORE = {"Cache-Control": "no-store"}
admin_only = require_permission("activation.manage")


def _by(ctx: TenantContext) -> str:
    return ctx.user.email if ctx.user else ""


def _audit(db: Session, ctx: TenantContext, *, action: str, resource_id: str, reason: str, extra: dict[str, Any] | None = None) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=action,
        resource_type="value_report",
        resource_id=resource_id[:128] or "-",
        payload={"outcome": "read" if action.endswith("exported") else "changed", "reason": reason, "actor_id": _by(ctx), **(extra or {})},
    )


def _refused(error: reports.ReportError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error))


def _live(db: Session, ctx: TenantContext, start: str | None, end: str | None) -> dict[str, Any]:
    licence = reports.licence_context(db)
    try:
        period_start, period_end = reports.resolve_period(licence, start, end)
    except reports.ReportError as error:
        raise _refused(error) from None
    return reports.build_report(db, tenant_id=ctx.tenant.id, start=period_start, end=period_end, licence=licence)


def _report_for(db: Session, ctx: TenantContext, snapshot_id: str | None, start: str | None, end: str | None) -> tuple[dict[str, Any], str]:
    if snapshot_id:
        row = reports.get_snapshot(db, ctx.tenant.id, snapshot_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such report snapshot in this workspace.")
        return dict(row.report or {}), row.id
    return _live(db, ctx, start, end), "live"


def _filename(report: dict[str, Any], extension: str) -> str:
    customer = re.sub(r"[^A-Za-z0-9]+", "-", str(report.get("customer") or "report")).strip("-")[:40] or "report"
    kind = "pov-report" if report.get("kind") == "pov" else "value-report"
    day = str((report.get("period") or {}).get("end") or "")[:10]
    return f"hawk-ai-{kind}-{customer}-{day}.{extension}"


@router.get("")
def live_report(
    response: Response,
    start: str | None = Query(default=None, description="YYYY-MM-DD or an ISO date-time"),
    end: str | None = Query(default=None, description="YYYY-MM-DD (through that day) or an ISO date-time"),
    db: Session = Depends(get_db),
    ctx: TenantContext = Depends(admin_only),
):
    response.headers["Cache-Control"] = "no-store"
    report = _live(db, ctx, start, end)
    db.commit()
    return report


@router.get("/settings")
def get_settings(response: Response, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    response.headers["Cache-Control"] = "no-store"
    return reports.settings_view(db, ctx.tenant.id)


@router.put("/settings")
def put_settings(body: dict[str, Any] = Body(...), db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    try:
        view = reports.save_settings(db, ctx.tenant.id, body, by=_by(ctx))
    except reports.ReportError as error:
        db.rollback()
        raise _refused(error) from None
    changed = sorted((body.get("assumptions") or {}).keys()) if isinstance(body.get("assumptions"), dict) else []
    _audit(
        db,
        ctx,
        action="value_report.settings.changed",
        resource_id=ctx.tenant.id,
        reason="Value report assumptions or success criteria changed.",
        extra={"assumptions": changed, "criteria": len(body.get("criteria") or []) if "criteria" in body else None},
    )
    db.commit()
    return view


@router.get("/snapshots")
def snapshots(response: Response, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    response.headers["Cache-Control"] = "no-store"
    return {"items": reports.list_snapshots(db, ctx.tenant.id)}


@router.post("/snapshots", status_code=status.HTTP_201_CREATED)
def create_snapshot(body: dict[str, Any] | None = Body(default=None), db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    body = body or {}
    licence = reports.licence_context(db)
    try:
        start, end = reports.resolve_period(licence, body.get("start"), body.get("end"))
        row = reports.create_snapshot(db, tenant_id=ctx.tenant.id, start=start, end=end, kind="manual", by=_by(ctx), licence=licence)
    except reports.ReportError as error:
        db.rollback()
        raise _refused(error) from None
    summary = reports.snapshot_summary(row)
    _audit(
        db,
        ctx,
        action="value_report.generated",
        resource_id=row.id,
        reason=f"Value report frozen for {summary['periodStart'][:10]} to {summary['periodEnd'][:10]}.",
        extra={"periodStart": summary["periodStart"], "periodEnd": summary["periodEnd"], "licenceType": row.licence_type},
    )
    db.commit()
    return {**summary, "report": row.report}


@router.get("/snapshots/{snapshot_id}")
def snapshot(snapshot_id: str, response: Response, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    response.headers["Cache-Control"] = "no-store"
    row = reports.get_snapshot(db, ctx.tenant.id, snapshot_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such report snapshot in this workspace.")
    return {**reports.snapshot_summary(row), "report": row.report}


def _export(db: Session, ctx: TenantContext, *, fmt: str, snapshot_id: str | None, start: str | None, end: str | None) -> Response:
    report, source = _report_for(db, ctx, snapshot_id, start, end)
    if fmt == "zip":
        content, media = exports.datasheets(report), "application/zip"
    elif fmt == "html":
        content, media = exports.html_report(report).encode("utf-8"), "text/html; charset=utf-8"
    else:
        content, media = exports.pptx_deck(report), "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    _audit(
        db,
        ctx,
        action="value_report.exported",
        resource_id=source,
        reason=f"Value report exported as {fmt.upper()} ({'snapshot' if snapshot_id else 'live'}).",
        extra={"format": fmt, "periodStart": (report.get("period") or {}).get("start"), "periodEnd": (report.get("period") or {}).get("end")},
    )
    db.commit()
    return Response(content=content, media_type=media, headers={**NO_STORE, "Content-Disposition": f'attachment; filename="{_filename(report, fmt)}"'})


@router.get("/export/datasheets.zip")
def export_datasheets(snapshot_id: str | None = None, start: str | None = None, end: str | None = None, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    return _export(db, ctx, fmt="zip", snapshot_id=snapshot_id, start=start, end=end)


@router.get("/export/report.html")
def export_html(snapshot_id: str | None = None, start: str | None = None, end: str | None = None, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    return _export(db, ctx, fmt="html", snapshot_id=snapshot_id, start=start, end=end)


@router.get("/export/deck.pptx")
def export_pptx(snapshot_id: str | None = None, start: str | None = None, end: str | None = None, db: Session = Depends(get_db), ctx: TenantContext = Depends(admin_only)):
    return _export(db, ctx, fmt="pptx", snapshot_id=snapshot_id, start=start, end=end)
