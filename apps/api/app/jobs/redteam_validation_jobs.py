"""Continuous control validation (app/services/redteam_validation/schedules.py): every five minutes, beat runs the
validation schedules that are due (daily / weekly) and those whose AI system changed (debounced), a few per tick."""

from __future__ import annotations

from typing import Any

from app.db.session import SessionLocal
from app.jobs.celery_app import celery_app
from app.services.job_run_service import tracked_scheduled_job

RUN_DUE_TASK = "app.jobs.redteam_validation_jobs.run_due_validation_schedules"
RUN_DUE_EVERY_SECONDS = 300.0


@celery_app.task(name=RUN_DUE_TASK)
def run_due_validation_schedules() -> dict[str, Any]:
    from app.services.redteam_validation.schedules import run_due_schedules

    with tracked_scheduled_job("redteam_validation_schedules"):
        with SessionLocal() as db:
            return run_due_schedules(db)
