"""The POV report's scheduled snapshots (app/services/pov_report_service.py run_scheduled, https://docs.cyquake.com/t/licence#pov-report).

Every hour: while a POV licence runs, one interim snapshot a day for each active tenant; once the POV licence has
ended, its final snapshot, once. This task keeps running while Hawk AI is deactivated (a plain Celery task, not a
LicensedTask, app/jobs/licence_task.py), because the POV's final report is made exactly when its licence ends. It only
reads usage data and writes the frozen report.
"""

from __future__ import annotations

from celery import Task

from app.jobs.celery_app import celery_app

SNAPSHOT_TASK = "app.jobs.value_report_jobs.snapshot_pov_reports"
SNAPSHOT_EVERY_SECONDS = 60 * 60.0


@celery_app.task(name=SNAPSHOT_TASK, base=Task, acks_late=False)
def snapshot_pov_reports() -> dict:
    from app.db.session import SessionLocal
    from app.services import pov_report_service

    with SessionLocal() as db:
        result = pov_report_service.run_scheduled(db)
        db.commit()
    return result
