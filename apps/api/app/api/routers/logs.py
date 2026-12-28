"""Logs → Download (the bottom of the console's left menu): the last 1, 3, 7 or 15 days of logs as one .zip
(app/services/log_export.py).

Who: those who hold ``logs.download`` (owners and admins; a role can be given it). Never a provider operator in a
delegated session (app/core/tenant.py DELEGATION_REFUSED). At most DOWNLOADS_PER_WINDOW downloads a person in
WINDOW_MINUTES (counted in the audit log, so every API process sees the same count). Every download is in the audit
log with who, which days and the zip's manifest summary.
"""

from __future__ import annotations

import datetime as dt
import tempfile
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.installation import is_installation_admin
from app.core.log_config import journal_dir, mask_email
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.audit import AuditLog
from app.db.session import get_db
from app.services import log_export
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/logs", tags=["logs"])

DOWNLOADS_PER_WINDOW = 3
WINDOW_MINUTES = 10
ACTION = "logs.downloaded"
CHUNK = 256 * 1024
#: The zip is built here first (a file on the data volume, not memory), then streamed out and deleted.
SPOOL_IN_MEMORY = 8 * 1024 * 1024


def _recent_downloads(db: Session, ctx: TenantContext, now: dt.datetime) -> int:
    since = now - dt.timedelta(minutes=WINDOW_MINUTES)
    query = select(func.count()).select_from(AuditLog).where(AuditLog.action == ACTION, AuditLog.created_at >= since)
    query = query.where(AuditLog.actor_user_id == ctx.user.id) if ctx.user else query.where(AuditLog.tenant_id == ctx.tenant.id)
    return int(db.scalar(query) or 0)


@router.get("/options")
def log_options(ctx: TenantContext = Depends(require_permission("logs.download")), db: Session = Depends(get_db)):
    """The choices the console offers, and what the download will hold for this person."""

    installation = is_installation_admin(db, ctx)
    return {
        "days": list(log_export.DAY_CHOICES),
        "defaultDays": log_export.DEFAULT_DAYS,
        "maxDays": log_export.MAX_DAYS,
        "scope": "installation" if installation else "tenant",
        "components": [*log_export.SERVICES, *(("errors", "updater", "watchdog") if installation else ()), "audit"],
        "stdoutOnly": log_export.STDOUT_ONLY,
        "limit": {"downloads": DOWNLOADS_PER_WINDOW, "minutes": WINDOW_MINUTES},
    }


@router.get("/download")
async def download_logs(
    days: int = Query(default=log_export.DEFAULT_DAYS),
    ctx: TenantContext = Depends(require_permission("logs.download")),
    db: Session = Depends(get_db),
):
    now = dt.datetime.now(dt.UTC)
    if _recent_downloads(db, ctx, now) >= DOWNLOADS_PER_WINDOW:
        raise HTTPException(
            status_code=429,
            detail=f"You have downloaded the logs {DOWNLOADS_PER_WINDOW} times in the last {WINDOW_MINUTES} minutes. Try again in a few minutes.",
            headers={"Retry-After": str(WINDOW_MINUTES * 60)},
        )
    chosen = log_export.clamp_days(days)
    installation = is_installation_admin(db, ctx)
    who = mask_email(ctx.user.email) if ctx.user else "an administrator"
    from app.core.config import settings

    spool_dir = journal_dir(settings.hawk_data_dir) / ".export"
    try:
        spool_dir.mkdir(parents=True, exist_ok=True)
        spool: Any = tempfile.SpooledTemporaryFile(max_size=SPOOL_IN_MEMORY, dir=str(spool_dir))  # noqa: SIM115 - closed after streaming
    except OSError:
        spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_IN_MEMORY)  # noqa: SIM115 - closed after streaming
    manifest: dict[str, Any] = {}

    def build() -> None:
        for piece in log_export.stream_zip(
            db,
            days=chosen,
            tenant_id=ctx.tenant.id,
            installation=installation,
            requested_by=who,
            now=now,
            manifest_out=manifest,
        ):
            spool.write(piece)

    try:
        await run_in_threadpool(build)
    except Exception:
        spool.close()
        raise
    size = spool.tell()
    spool.seek(0)
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=ACTION,
        resource_type="system",
        resource_id="logs",
        payload={
            "outcome": "info",
            "reason": f"Logs downloaded: the last {chosen} day{'s' if chosen != 1 else ''} ({manifest.get('scope')}).",
            "actor_id": who,
            "days": chosen,
            "requested_days": days,
            "from": (manifest.get("range") or {}).get("from"),
            "to": (manifest.get("range") or {}).get("to"),
            "scope": manifest.get("scope"),
            "files": len(manifest.get("files") or []),
            "missing": [item.get("component") for item in manifest.get("missing") or []],
            "bytes": size,
        },
    )
    db.commit()

    def chunks():
        try:
            while True:
                block = spool.read(CHUNK)
                if not block:
                    break
                yield block
        finally:
            spool.close()

    name = log_export.file_name(now, chosen)
    return StreamingResponse(
        chunks(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Content-Length": str(size),
            "Cache-Control": "no-store",
            "X-Hawk-Logs-Days": str(chosen),
            "X-Hawk-Logs-Scope": str(manifest.get("scope") or ""),
        },
    )
