"""Alerts added in HK-00.03.73 (app/services/notifications/events.py): browser protection lost, a new AI app seen,
a personal AI account used. Each comes from one audit log entry and says no address, prompt or value."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models.audit import AuditLog
from app.db.models.tenant import Tenant
from app.db.session import Base
from app.services import account_identity_service
from app.services.ai_discovery.service import _touch_discovery_application
from app.services.notifications import alerts, events


def _row(action: str, payload: dict, resource_id: str = "r-1") -> SimpleNamespace:
    return SimpleNamespace(action=action, payload=payload, resource_type="x", resource_id=resource_id, tenant_id="t-1", created_at=datetime.now(timezone.utc), id="a-1")


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'alerts.sqlite3'}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    tenant = Tenant(name="Acme", slug="acme", is_active=True)
    session.add(tenant)
    session.flush()
    try:
        yield session, tenant
    finally:
        session.close()
        engine.dispose()


def test_an_unauthorised_removal_is_a_critical_protection_lost_alert_and_an_authorised_one_is_none():
    control = {"classification": "unauthorized_disable_or_removal", "action": "remove", "target": {"hostname": "laptop-17.corp.example", "endpoint_id": "ep-1"}}
    alert = events.classify(_row("extension.status.report", {"browser": "chrome", "extension_id": "abc", "extension_removal_control": control}))
    assert alert is not None and alert.type == "protection.lost" and alert.severity == "critical"
    assert "removed" in alert.title and dict(alert.facts)["Device"] == "laptop-17.corp.example"
    planned = {**control, "classification": "admin_authorized_disable_or_removal"}
    assert events.classify(_row("extension.status.report", {"extension_removal_control": planned})) is None
    assert events.classify(_row("extension.status.report", {"healthy": True})) is None


def test_protection_lost_is_sent_by_default_and_the_two_others_are_chosen():
    chosen = alerts._clean_events(None)
    assert "protection.lost" in chosen
    assert "ai_app.first_seen" not in chosen and "account.personal_used" not in chosen
    assert alerts._clean_events(["ai_app.first_seen", "account.personal_used"]) == ["ai_app.first_seen", "account.personal_used"]


def test_a_new_ai_app_is_audited_once_and_is_an_alert(db):
    session, tenant = db
    for _ in range(3):
        _touch_discovery_application(session, tenant_id=tenant.id, usage_event={"app_name": "chat.example-ai.com", "source_surface": "browser", "timestamp": datetime.now(timezone.utc)})
    rows = session.scalars(select(AuditLog).where(AuditLog.action == "discovery.application.first_seen")).all()
    assert len(rows) == 1
    alert = events.classify(rows[0])
    assert alert is not None and alert.type == "ai_app.first_seen" and alert.severity == "medium"


def test_a_personal_account_is_audited_the_first_time_with_its_domain_only(db):
    session, tenant = db
    payload = {"account_app": "chatgpt", "account_email_domain": "gmail.com", "account_email_local_hash": "a" * 64, "account_workspace_type": "personal", "domain": "chatgpt.com"}
    for _ in range(2):
        account_identity_service.record_account_observation(session, tenant_id=tenant.id, actor_user_id=None, user_email="jane.doe@acme.example", payload=payload)
    # A company account is not an alert.
    account_identity_service.record_account_observation(session, tenant_id=tenant.id, actor_user_id=None, user_email="jane.doe@acme.example", payload={**payload, "account_email_domain": "acme.example", "account_workspace_type": "enterprise", "account_email_local_hash": "b" * 64})
    rows = session.scalars(select(AuditLog).where(AuditLog.action == "account_identity.personal_account.first_seen")).all()
    assert len(rows) == 1
    alert = events.classify(rows[0])
    assert alert is not None and alert.type == "account.personal_used"
    shown = json.dumps(alert.as_dict())
    assert "gmail.com" in shown and "jane.doe" not in shown and "a" * 64 not in shown
