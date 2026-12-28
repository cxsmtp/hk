"""Logs → Download (the bottom of the console's left menu): the last 1, 3, 7 or 15 days of logs as one .zip
(app/services/log_export.py).

Who: those who hold ``logs.download`` (owners and admins; a role can be given it). Never a provider operator in a
delegated session (app/core/tenant.py DELEGATION_REFUSED). The tenant's audit log is in the zip only for those who may
also read it (audit.view or audit.export).

Limits, safe with many API processes and parallel requests:
  * one download at a time on the installation: an exclusive lock on a file on the shared data volume, held while the
    zip streams (a second request gets 409);
  * at most DOWNLOADS_PER_WINDOW downloads a person in WINDOW_MINUTES: counted in the audit log and reserved by a
    committed ``logs.downloaded`` row, written under that same lock before a byte is sent.
The zip is streamed as it is built (never all of it in memory or on disk), and the request's database session is
closed before streaming; the audit log part and the closing ``logs.download.finished`` row use short sessions of their own.
"""

from __future__ import annotations

import datetime as dt
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.installation import is_installation_admin
from app.core.log_config import journal_dir, mask_email
from app.core.rbac import holds, require_permission
from app.core.tenant import TenantContext
from app.db.models.audit import AuditLog
from app.db.session import get_db
from app.services import log_export
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/logs", tags=["logs"])

DOWNLOADS_PER_WINDOW = 3
WINDOW_MINUTES = 10
ACTION = "logs.downloaded"
FINISHED = "logs.download.finished"
LOCK_NAME = ".export.lock"


def _recent_downloads(db: Session, ctx: TenantContext, now: dt.datetime) -> int:
    since = now - dt.timedelta(minutes=WINDOW_MINUTES)
    query = select(func.count()).select_from(AuditLog).where(AuditLog.action == ACTION, AuditLog.created_at >= since)
    query = query.where(AuditLog.actor_user_id == ctx.user.id) if ctx.user else query.where(AuditLog.tenant_id == ctx.tenant.id)
    return int(db.scalar(query) or 0)


def _may_read_audit(ctx: TenantContext) -> bool:
    return holds(ctx, "audit.view") or holds(ctx, "audit.export")


class _ExportLock:
    """An exclusive, non-blocking lock on <data>/logs/.export.lock (flock: every API process on the volume sees it;
    released when closed, or by the kernel when the process ends)."""

    def __init__(self, directory: Any) -> None:
        self.directory = directory
        self.fd: int | None = None

    def acquire(self) -> bool:
        import fcntl

        self.directory.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.directory / LOCK_NAME), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self.fd = fd
        return True

    def release(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __del__(self) -> None:  # a stream the server dropped without closing still frees the lock
        self.release()


@router.get("/options")
def log_options(ctx: TenantContext = Depends(require_permission("logs.download")), db: Session = Depends(get_db)):
    """The choices the console offers, and what the download will hold for this person."""

    installation = is_installation_admin(db, ctx)
    return {
        "days": list(log_export.DAY_CHOICES),
        "defaultDays": log_export.DEFAULT_DAYS,
        "maxDays": log_export.MAX_DAYS,
        "scope": "installation" if installation else "tenant",
        "components": [*log_export.SERVICES, *(("errors", "updater", "watchdog") if installation else ()), *(("audit",) if _may_read_audit(ctx) else ())],
        "stdoutOnly": log_export.STDOUT_ONLY,
        "limit": {"downloads": DOWNLOADS_PER_WINDOW, "minutes": WINDOW_MINUTES, "concurrent": 1},
    }


@router.get("/download")
def download_logs(
    days: int = Query(default=log_export.DEFAULT_DAYS),
    ctx: TenantContext = Depends(require_permission("logs.download")),
    db: Session = Depends(get_db),
):
    from app.core.config import settings

    now = dt.datetime.now(dt.UTC)
    chosen = log_export.clamp_days(days)
    lock = _ExportLock(journal_dir(settings.hawk_data_dir))
    try:
        locked = lock.acquire()
    except OSError:
        locked = False
    if not locked:
        raise HTTPException(
            status_code=409,
            detail="Another logs download is running on this installation. Try again when it has finished.",
            headers={"Retry-After": "30"},
        )
    try:
        if _recent_downloads(db, ctx, now) >= DOWNLOADS_PER_WINDOW:
            raise HTTPException(
                status_code=429,
                detail=f"You have downloaded the logs {DOWNLOADS_PER_WINDOW} times in the last {WINDOW_MINUTES} minutes. Try again in a few minutes.",
                headers={"Retry-After": str(WINDOW_MINUTES * 60)},
            )
        installation = is_installation_admin(db, ctx)
        include_audit = _may_read_audit(ctx)
        who = mask_email(ctx.user.email) if ctx.user else "an administrator"
        scope = "installation" if installation else "tenant"
        since = now - dt.timedelta(days=chosen)
        tenant_id = ctx.tenant.id
        actor_user_id = ctx.user.id if ctx.user else None
        # The reservation: committed before a byte is sent, under the lock, so parallel requests count it.
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human",
            action=ACTION,
            resource_type="system",
            resource_id="logs",
            payload={
                "outcome": "info",
                "reason": f"Logs download started: the last {chosen} day{'s' if chosen != 1 else ''} ({scope}).",
                "actor_id": who,
                "days": chosen,
                "requested_days": days,
                "from": log_export._iso(since),
                "to": log_export._iso(now),
                "scope": scope,
                "audit_included": include_audit,
            },
        )
        db.commit()
        factory = sessionmaker(bind=db.get_bind(), autoflush=False)
        db.close()
    except BaseException:
        lock.release()
        raise

    def chunks():
        manifest: dict[str, Any] = {}
        size = 0
        try:
            for piece in log_export.stream_zip(
                None,
                days=chosen,
                tenant_id=tenant_id,
                installation=installation,
                requested_by=who,
                now=now,
                manifest_out=manifest,
                include_audit=include_audit,
                session_factory=factory,
            ):
                if piece:
                    size += len(piece)
                    yield piece
        finally:
            lock.release()
            try:
                with factory() as closing:
                    write_audit_log(
                        closing,
                        tenant_id=tenant_id,
                        actor_user_id=actor_user_id,
                        actor_type="human",
                        action=FINISHED,
                        resource_type="system",
                        resource_id="logs",
                        payload={
                            "outcome": "info" if manifest else "error",
                            "reason": "Logs download finished." if manifest else "Logs download stopped before the zip was complete.",
                            "actor_id": who,
                            "days": chosen,
                            "scope": scope,
                            "files": len(manifest.get("files") or []),
                            "missing": [item.get("component") for item in manifest.get("missing") or []],
                            "bytes": size,
                        },
                    )
                    closing.commit()
            except Exception:  # noqa: BLE001, S110 - the download itself is already audited by its reservation
                pass

    name = log_export.file_name(now, chosen)
    return StreamingResponse(
        chunks(),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
            "X-Hawk-Logs-Days": str(chosen),
            "X-Hawk-Logs-Scope": scope,
        },
    )
