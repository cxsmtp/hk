"""Answer-check drift (app/services/output_guardrails/drift.py): once a day, beat evaluates every AI system with
answer-check traffic against its baseline and alerts (deduplicated) on checks that newly drift. The task can also be
sent on demand (``evaluate_output_drift.delay()``), for every tenant or one."""

from __future__ import annotations

from typing import Any

from app.db.session import SessionLocal
from app.jobs.celery_app import celery_app
from app.services.job_run_service import tracked_scheduled_job

EVALUATE_TASK = "app.jobs.output_drift_jobs.evaluate_output_drift"
EVALUATE_HOUR_UTC = 3
EVALUATE_MINUTE_UTC = 17


@celery_app.task(name=EVALUATE_TASK)
def evaluate_output_drift(tenant_id: str | None = None) -> dict[str, Any]:
    from app.services.output_guardrails.drift import evaluate_all

    with tracked_scheduled_job("output_drift", tenant_id=tenant_id):
        with SessionLocal() as db:
            return evaluate_all(db, tenant_id=tenant_id)
