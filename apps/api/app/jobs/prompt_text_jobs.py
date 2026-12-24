"""Kept prompt text past its retention period is removed every hour (app/services/prompt_text_service.py)."""

from __future__ import annotations

from app.db.session import SessionLocal
from app.jobs.celery_app import celery_app
from app.services.job_run_service import tracked_scheduled_job
from app.services.prompt_text_service import purge_expired_prompt_text

PURGE_TASK = "app.jobs.prompt_text_jobs.purge_expired_prompt_text"
PURGE_EVERY_SECONDS = 3600.0


@celery_app.task(name=PURGE_TASK)
def purge_expired_prompt_text_task() -> dict:
    with tracked_scheduled_job("prompt_text_retention", tenant_id=None):
        db = SessionLocal()
        try:
            purged = purge_expired_prompt_text(db)
            db.commit()
            return {"tenants": len(purged), "prompts": sum(purged.values())}
        finally:
            db.close()
