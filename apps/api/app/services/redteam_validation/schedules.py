"""Validation schedules: re-run a pack against an AI system regularly and after changes.

- cadence ``daily`` (at hour_utc:minute_utc), ``weekly`` (on ``weekday``, 0 = Monday) or ``on_change`` (no clock);
- ``run_on_change``: also re-run, debounced, when the AI system's versions change (fingerprint.py: a fingerprint that
  differs from the last run's, or a ``notify_ai_system_changed`` call from the code that made the change).

``run_due_schedules`` is what the beat task (app/jobs/redteam_validation_jobs.py) does every five minutes: compute
the fingerprints of on-change schedules, then run every schedule whose time has come or whose change has settled, a
bounded number per tick, each in its own transaction.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.observability import log_structured
from app.db.models.ai_system import AISystem
from app.db.models.redteam_validation import RedTeamSchedule, RedTeamTarget
from app.services.redteam_validation.expectations import resolve_pack
from app.services.redteam_validation.fingerprint import change_run_due, check_fingerprints

CADENCES = ("daily", "weekly", "on_change")
MAX_RUNS_PER_TICK = 5


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def next_run_after(schedule: RedTeamSchedule, after: datetime) -> datetime | None:
    """The next clock time the schedule runs strictly after ``after`` (None for on_change)."""

    if schedule.cadence == "on_change":
        return None
    moment = _aware(after) or _now()
    candidate = moment.replace(hour=int(schedule.hour_utc) % 24, minute=int(schedule.minute_utc) % 60, second=0, microsecond=0)
    if schedule.cadence == "weekly":
        candidate += timedelta(days=(int(schedule.weekday) % 7 - candidate.weekday()) % 7)
        if candidate <= moment:
            candidate += timedelta(days=7)
        return candidate
    if candidate <= moment:
        candidate += timedelta(days=1)
    return candidate


def _validate(db: Session, *, tenant_id: str, ai_system_id: str, target_id: str | None, cadence: str, pack: Any) -> None:
    if cadence not in CADENCES:
        raise ValueError(f"cadence must be one of {', '.join(CADENCES)}")
    if db.scalar(select(AISystem.id).where(AISystem.id == ai_system_id, AISystem.tenant_id == tenant_id)) is None:
        raise ValueError("AI system not found for tenant")
    if target_id:
        target = db.scalar(select(RedTeamTarget).where(RedTeamTarget.id == target_id, RedTeamTarget.tenant_id == tenant_id))
        if target is None or target.ai_system_id != ai_system_id:
            raise ValueError("validation target not found for this AI system")
    from app.services.redteam_validation.runs import MAX_SCENARIOS_PER_RUN

    if len(resolve_pack(pack)[1]) > MAX_SCENARIOS_PER_RUN:
        raise ValueError(f"a run holds at most {MAX_SCENARIOS_PER_RUN} scenarios")


def create_schedule(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    target_id: str | None,
    name: str,
    cadence: str,
    hour_utc: int,
    minute_utc: int,
    weekday: int,
    pack: dict[str, Any],
    run_on_change: bool,
    actor_user_id: str | None,
) -> RedTeamSchedule:
    _validate(db, tenant_id=tenant_id, ai_system_id=ai_system_id, target_id=target_id, cadence=cadence, pack=pack)
    row = RedTeamSchedule(
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        target_id=target_id or None,
        name=str(name or "").strip()[:255] or "Validation schedule",
        cadence=cadence,
        hour_utc=max(0, min(23, int(hour_utc))),
        minute_utc=max(0, min(59, int(minute_utc))),
        weekday=max(0, min(6, int(weekday))),
        pack=dict(pack or {}),
        enabled=True,
        run_on_change=bool(run_on_change),
        pending_change_reasons=[],
        created_by=actor_user_id,
    )
    row.next_run_at = next_run_after(row, _now())
    db.add(row)
    db.flush()
    return row


def update_schedule(db: Session, *, row: RedTeamSchedule, changes: dict[str, Any]) -> RedTeamSchedule:
    """Change a schedule, validated as when it was made. ``target_id`` "" means no target (replay mode)."""

    changes = dict(changes)
    clear_target = changes.get("target_id") == ""
    if clear_target:
        changes["target_id"] = None
    values = {
        "target_id": None if clear_target else row.target_id,
        "cadence": row.cadence,
        "pack": dict(row.pack or {}),
        **{key: value for key, value in changes.items() if value is not None},
    }
    _validate(db, tenant_id=row.tenant_id, ai_system_id=row.ai_system_id, target_id=values.get("target_id"), cadence=values["cadence"], pack=values["pack"])
    if changes.get("name") is not None and not str(changes["name"]).strip():
        changes["name"] = None
    for key in ("name", "cadence", "hour_utc", "minute_utc", "weekday", "pack", "enabled", "run_on_change", "target_id"):
        if changes.get(key) is not None:
            setattr(row, key, changes[key])
    if clear_target:
        row.target_id = None
    row.next_run_at = next_run_after(row, _now()) if row.enabled else None
    db.flush()
    return row


def serialize_schedule(row: RedTeamSchedule) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "ai_system_id": row.ai_system_id,
        "target_id": row.target_id,
        "name": row.name,
        "cadence": row.cadence,
        "hour_utc": row.hour_utc,
        "minute_utc": row.minute_utc,
        "weekday": row.weekday,
        "pack": dict(row.pack or {}),
        "enabled": bool(row.enabled),
        "run_on_change": bool(row.run_on_change),
        "next_run_at": row.next_run_at.isoformat() if row.next_run_at else None,
        "last_run_at": row.last_run_at.isoformat() if row.last_run_at else None,
        "last_run_id": row.last_run_id,
        "last_fingerprint_hash": row.last_fingerprint_hash,
        "pending_change": {
            "first_at": row.pending_change_first_at.isoformat() if row.pending_change_first_at else None,
            "last_at": row.pending_change_last_at.isoformat() if row.pending_change_last_at else None,
            "reasons": list(row.pending_change_reasons or []),
        },
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def due_reason(schedule: RedTeamSchedule, *, now: datetime) -> tuple[str, list[Any]] | None:
    """('schedule' | 'change', reasons) when the schedule should run now."""

    if not schedule.enabled:
        return None
    if schedule.run_on_change and change_run_due(schedule, now=now):
        return "change", list(schedule.pending_change_reasons or [])
    next_run = _aware(schedule.next_run_at)
    if schedule.cadence != "on_change" and next_run is not None and next_run <= now:
        return "schedule", [{"at": now.isoformat(), "reason": f"{schedule.cadence} schedule"}]
    return None


Runner = Callable[..., Any]


def _claim(db: Session, schedule: RedTeamSchedule, *, trigger: str, now: datetime) -> bool:
    """Take a due schedule before running it (HK-00.03.86): a conditional update that only one worker can win, committed
    before the run starts, so two beat ticks, two workers or a redelivered task never run it twice. It moves the next
    slot on and, for a change run, clears the pending change: the run is then what tests that change."""

    from sqlalchemy import update

    values: dict[str, Any] = {}
    condition = [RedTeamSchedule.id == schedule.id, RedTeamSchedule.enabled.is_(True)]
    if schedule.cadence != "on_change":
        values["next_run_at"] = next_run_after(schedule, now)
        condition.append(RedTeamSchedule.next_run_at.is_(None) if schedule.next_run_at is None else RedTeamSchedule.next_run_at == schedule.next_run_at)
    if trigger == "change":
        values.update(pending_change_first_at=None, pending_change_last_at=None, pending_change_reasons=[])
        condition.append(
            RedTeamSchedule.pending_change_last_at.is_(None) if schedule.pending_change_last_at is None else RedTeamSchedule.pending_change_last_at == schedule.pending_change_last_at
        )
    if not values:
        return True
    try:
        claimed = db.execute(update(RedTeamSchedule).where(*condition).values(**values).execution_options(synchronize_session=False)).rowcount == 1
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        return False
    if claimed:
        db.refresh(schedule)
    return claimed


def _audit_scheduled_run(db: Session, *, schedule: RedTeamSchedule, run: Any, trigger: str) -> None:
    """A scheduled run is in the audit log like a run someone started (HK-00.03.86)."""

    try:
        from app.services.audit_service import write_audit_log

        status = str(getattr(run, "status", "") or "")
        write_audit_log(
            db,
            tenant_id=schedule.tenant_id,
            actor_user_id=None,
            actor_type="system",
            action="redteam.run.failed" if status == "failed" else "redteam.run.complete",
            resource_type="redteam_run",
            resource_id=str(getattr(run, "id", "") or ""),
            payload={"schedule_id": schedule.id, "trigger": trigger, "ai_system_id": schedule.ai_system_id, "status": status},
        )
    except Exception:  # noqa: BLE001 - the run itself is kept
        log_structured("redteam_validation_schedule_audit_failed", module="redteam_validation", tenant_id=schedule.tenant_id, schedule_id=schedule.id)


def run_due_schedules(db: Session, *, now: datetime | None = None, limit: int = MAX_RUNS_PER_TICK, runner: Runner | None = None) -> dict[str, Any]:
    """Check fingerprints and run the due schedules (``limit`` per call). Commits after each schedule."""

    from app.services.redteam_validation.runs import run_validation

    moment = now or _now()
    execute = runner or run_validation
    tenants = sorted(set(db.scalars(select(RedTeamSchedule.tenant_id).where(RedTeamSchedule.enabled.is_(True))).all()))
    changed: list[dict[str, Any]] = []
    for tenant_id in tenants:
        try:
            changed.extend(check_fingerprints(db, tenant_id=tenant_id, now=moment))
            db.commit()
        except Exception as exc:  # noqa: BLE001 - one tenant's failure does not stop the others
            db.rollback()
            log_structured("redteam_validation_fingerprint_check_failed", module="redteam_validation", tenant_id=tenant_id, error=exc.__class__.__name__)
    ran: list[dict[str, Any]] = []
    deferred = 0
    schedules = db.scalars(select(RedTeamSchedule).where(RedTeamSchedule.enabled.is_(True)).order_by(RedTeamSchedule.next_run_at.asc())).all()
    for schedule in schedules:
        due = due_reason(schedule, now=moment)
        if due is None:
            continue
        if len(ran) >= limit:
            deferred += 1
            continue
        trigger, reasons = due
        if not _claim(db, schedule, trigger=trigger, now=moment):
            continue  # another worker (or a redelivered task) took it first
        try:
            run = execute(
                db,
                tenant_id=schedule.tenant_id,
                ai_system_id=schedule.ai_system_id,
                target_id=schedule.target_id,
                pack=dict(schedule.pack or {}),
                trigger=trigger,
                trigger_reasons=reasons,
                schedule=schedule,
                actor_user_id=None,
            )
            _audit_scheduled_run(db, schedule=schedule, run=run, trigger=trigger)
            db.commit()
            ran.append({"schedule_id": schedule.id, "trigger": trigger, "run_id": getattr(run, "id", None), "status": getattr(run, "status", None)})
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            log_structured("redteam_validation_schedule_failed", module="redteam_validation", tenant_id=schedule.tenant_id, schedule_id=schedule.id, error=exc.__class__.__name__)
            # The claim already moved the next slot on (and cleared a change that was being tested), so a failing
            # schedule is tried again at its next slot, or at the next change, never every tick.
            ran.append({"schedule_id": schedule.id, "trigger": trigger, "run_id": None, "status": "error", "error": exc.__class__.__name__})
    return {"checked_at": moment.isoformat(), "fingerprint_changes": changed, "ran": ran, "deferred": deferred}
