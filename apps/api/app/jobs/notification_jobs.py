"""Alerts, SIEM streaming and scheduled report emails (app/services/notifications), sent by beat every minute.

One run at a time across workers (a PostgreSQL advisory lock taken with pg_try_advisory_lock: a run that finds it
taken does nothing), so a SIEM batch is never sent twice by two runs at once. While Hawk AI is deactivated only the
alerts run (the "licence has ended" alert must still reach the administrators); SIEM streaming and the report emails
wait for the licence. A plain Celery task for that reason, not a LicensedTask (app/jobs/licence_task.py).
"""

from __future__ import annotations

import logging

from celery import Task
from sqlalchemy import text

from app.jobs.celery_app import celery_app

logger = logging.getLogger(__name__)

NOTIFICATIONS_TASK = "app.jobs.notification_jobs.run_notifications"
NOTIFICATIONS_EVERY_SECONDS = 60.0


def run_once(session_factory=None) -> dict:
    from app.db.session import SessionLocal
    from app.services import activation_service
    from app.services.notifications import alerts, report_emails, siem_stream

    make = session_factory or SessionLocal
    result: dict = {}
    with make() as db:
        result["alerts"] = alerts.run(db)
        db.commit()
        try:
            active = activation_service.licence_active()
        except Exception:  # noqa: BLE001 - an unreadable licence is not active
            active = False
        if active:
            result["siem"] = siem_stream.run(db)
            result["reports"] = report_emails.run_due(db)
            db.commit()
    return result


@celery_app.task(name=NOTIFICATIONS_TASK, base=Task, acks_late=False)
def run_notifications() -> dict:
    from app.db.session import engine
    from app.db.xact_lock import lock_key

    key = lock_key("notifications-run")
    if engine.dialect.name != "postgresql":
        return run_once()
    with engine.connect() as connection:
        taken = bool(connection.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": key}).scalar())
        connection.commit()
        if not taken:
            logger.info("Notifications: the previous run is still going; this one is skipped.")
            return {"skipped": True}
        try:
            return run_once()
        finally:
            connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})
            connection.commit()
