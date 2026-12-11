"""The worker's run of alerts, SIEM streaming and report emails (app/jobs/notification_jobs.py): every minute, and
while Hawk AI is deactivated only the alerts (the "licence has ended" alert must still go out)."""

from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.session import Base
from app.jobs.celery_app import celery_app  # noqa: I001 - first: it imports the job modules
from app.jobs import notification_jobs
from app.services import activation_service


def test_beat_runs_it_every_minute_as_a_plain_task() -> None:
    entry = celery_app.conf.beat_schedule["notifications-every-minute"]
    assert entry["task"] == notification_jobs.NOTIFICATIONS_TASK and entry["schedule"] == 60.0
    from celery import Task

    from app.jobs.licence_task import LicensedTask

    task = celery_app.tasks[notification_jobs.NOTIFICATIONS_TASK]
    assert isinstance(task, Task) and not isinstance(task, LicensedTask)


def test_only_alerts_run_while_deactivated(tmp_path, monkeypatch) -> None:
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'jobs.sqlite3'}")
    Base.metadata.create_all(bind=engine)
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: False)
    assert set(notification_jobs.run_once(session_local)) == {"alerts"}
    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: True)
    result = notification_jobs.run_once(session_local)
    assert set(result) == {"alerts", "siem", "reports"} and result["siem"] == {"sent": 0, "failing": 0} and result["reports"] == {"sent": 0, "failed": 0}
    engine.dispose()
