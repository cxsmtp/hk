"""Background sync of drive agent access (Google Drive, Zoho WorkDrive; app/services/drive_agent_access_connections.py).

Beat runs ``enqueue_due_drive_agent_access_syncs`` hourly; it queues one ``sync_drive_agent_access`` per connection
whose interval (6 hours by default) has passed. Like every task here it is a LicensedTask (the Celery app's default
task class, app/jobs/licence_task.py): nothing runs while Hawk AI is deactivated or the terms are not accepted.
"""

from __future__ import annotations

from app.jobs.celery_app import celery_app
from app.jobs.licence_task import LicensedTask

SYNC_TASK = "app.jobs.agent_access_jobs.sync_drive_agent_access"
ENQUEUE_TASK = "app.jobs.agent_access_jobs.enqueue_due_drive_agent_access_syncs"
ENQUEUE_EVERY_SECONDS = 3600.0


@celery_app.task(name=SYNC_TASK, base=LicensedTask, acks_late=True)
def sync_drive_agent_access(tenant_id: str, connection_id: str) -> dict:
    from app.db.models.drive_agent_access import DriveAgentAccessConnection
    from app.db.session import SessionLocal
    from app.services import drive_agent_access_connections as connections
    from app.services.connector_activity import connector_scope

    db = SessionLocal()
    try:
        row = db.get(DriveAgentAccessConnection, connection_id)
        if row is None or row.tenant_id != tenant_id or not row.enabled:
            return {"skipped": True}
        with connector_scope(tenant_id=tenant_id, connector=row.provider, connector_id=row.id):
            summary = connections.run_sync(db, row=row, actor_user_id=None, actor_type="system")
        db.commit()
        return summary
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@celery_app.task(name=ENQUEUE_TASK, base=LicensedTask, acks_late=False)
def enqueue_due_drive_agent_access_syncs() -> dict:
    from app.db.session import SessionLocal
    from app.services import drive_agent_access_connections as connections

    db = SessionLocal()
    try:
        due = [(row.tenant_id, row.id) for row in connections.due_connections(db)]
    finally:
        db.close()
    for tenant_id, connection_id in due:
        sync_drive_agent_access.apply_async(kwargs={"tenant_id": tenant_id, "connection_id": connection_id}, queue="monitoring")
    return {"queued": len(due)}
