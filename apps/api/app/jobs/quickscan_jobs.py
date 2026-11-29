"""The AI Exposure QuickScan's worker task (app/services/quickscan_service.py; routes in app/api/routers/quickscan.py).

POST /quickscan/run queues ``run_quickscan`` on the default queue; the route runs the scan inline instead when the
broker cannot be reached (and in tests). Like every task it is a LicensedTask: it does not run while Hawk AI is
deactivated or before the terms are accepted.
"""

from __future__ import annotations

from app.jobs.celery_app import celery_app
from app.jobs.licence_task import LicensedTask

QUICKSCAN_TASK = "app.jobs.quickscan_jobs.run_quickscan"


@celery_app.task(name=QUICKSCAN_TASK, base=LicensedTask, acks_late=False)
def run_quickscan(tenant_id: str, run_id: str) -> dict:
    from app.db.session import SessionLocal
    from app.services import quickscan_service

    with SessionLocal() as db:
        try:
            run = quickscan_service.get_run(db, tenant_id, run_id)
        except quickscan_service.QuickScanError:
            return {"tenant_id": tenant_id, "run_id": run_id, "status": "not_found"}
        if run.status not in {"queued", "running"}:
            return {"tenant_id": tenant_id, "run_id": run_id, "status": run.status}
        run = quickscan_service.execute_run(db, run)
        db.commit()
        return {"tenant_id": tenant_id, "run_id": run_id, "status": run.status, "score": run.score}
