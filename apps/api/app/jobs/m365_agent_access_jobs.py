"""Background sync of Microsoft 365 agent access grants (app/services/m365_agent_access_service.py).

Beat runs ``sync_due_m365_agent_access`` every 15 minutes; it syncs each enabled connection whose own interval
(``sync_interval_minutes``, 6 hours by default) has passed. Both tasks are LicensedTasks: they do not run while Hawk AI
is deactivated or before the terms of use are accepted (app/jobs/licence_task.py). "Sync now" in the console calls the
service directly.
"""

from __future__ import annotations

import logging

from app.db.session import SessionLocal
from app.jobs.celery_app import celery_app
from app.jobs.licence_task import LicensedTask
from app.services import m365_agent_access_service as service


logger = logging.getLogger(__name__)

SYNC_DUE_TASK = "app.jobs.m365_agent_access_jobs.sync_due_m365_agent_access"
SYNC_ONE_TASK = "app.jobs.m365_agent_access_jobs.sync_m365_agent_access_connection"
SYNC_DUE_EVERY_SECONDS = 900.0


@celery_app.task(name=SYNC_ONE_TASK, base=LicensedTask)
def sync_m365_agent_access_connection(tenant_id: str, connection_id: str) -> dict:
    db = SessionLocal()
    try:
        try:
            result = service.sync_connection(db, tenant_id=tenant_id, connection_id=connection_id)
        except service.AgentAccessError as exc:
            db.commit()  # keeps the failed-sync state and its audit entry
            logger.warning("Microsoft 365 agent access sync failed", extra={"tenant_id": tenant_id, "connection_id": connection_id, "error": str(exc)[:300]})
            return {"status": "error", "error": str(exc)[:300]}
        db.commit()
        return result
    finally:
        db.close()


@celery_app.task(name=SYNC_DUE_TASK, base=LicensedTask)
def sync_due_m365_agent_access() -> dict:
    db = SessionLocal()
    try:
        due = [(row.tenant_id, row.id) for row in service.due_connections(db)]
    finally:
        db.close()
    results = {"due": len(due), "ok": 0, "error": 0}
    for tenant_id, connection_id in due:
        outcome = sync_m365_agent_access_connection.run(tenant_id, connection_id)
        results["error" if outcome.get("status") == "error" else "ok"] += 1
    return results
