"""Hawk AI Deceive: decoy hits past the activity retention period are removed every hour
(app/services/deception_service.py, purge_expired_hits)."""

from __future__ import annotations

from app.db.session import SessionLocal
from app.jobs.celery_app import celery_app
from app.services.deception_service import purge_expired_hits
from app.services.job_run_service import tracked_scheduled_job

PURGE_TASK = "app.jobs.deception_jobs.purge_expired_decoy_hits"
PURGE_EVERY_SECONDS = 3600.0


@celery_app.task(name=PURGE_TASK)
def purge_expired_decoy_hits_task() -> dict:
    with tracked_scheduled_job("deception_hit_retention", tenant_id=None):
        db = SessionLocal()
        try:
            purged = purge_expired_hits(db)
            db.commit()
            return {"hits": purged}
        finally:
            db.close()
