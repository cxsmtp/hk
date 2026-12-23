"""The licensed users' daily count (app/services/licence_usage_service.py, https://docs.cyquake.com/t/licence): kept every day for
the 90-day trend, and the grace period brought up to date (it resets once fewer people use AI, and admins are told
when it ends). Runs only while the product is active (LicensedTask, the default).
"""

from __future__ import annotations

from app.jobs.celery_app import celery_app

SNAPSHOT_TASK = "app.jobs.licence_usage_jobs.snapshot_licence_usage"
#: Every six hours (the day's row is rewritten; four tries a day so a stopped worker does not leave a gap).
SNAPSHOT_EVERY_SECONDS = 6 * 60 * 60.0


@celery_app.task(name=SNAPSHOT_TASK, acks_late=False)
def snapshot_licence_usage() -> dict:
    from app.db.session import SessionLocal
    from app.services import licence_usage_service

    with SessionLocal() as db:
        row = licence_usage_service.snapshot(db)
        result = {"day": row.day, "used": row.used, "cap": row.cap}
        db.commit()
    return result
