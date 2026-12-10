"""Guardian notify / create_ticket are delivered through the worker or recorded as "not delivered: <reason>"; they
never read as done when nothing was sent (HK-00.03.29)."""

from __future__ import annotations


from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import settings
from app.db.models.audit import AuditLog
from app.services import guardian_action_delivery as delivery
from test_gateway_surface_c import (  # noqa: F401 - test_env is a fixture
    _build_guardian_contract,
    _create_ai_system,
    _create_policy_version_with_guardians,
    _headers,
    _register_owner,
    test_env,
)


def _no_integrations(monkeypatch) -> None:
    monkeypatch.setattr(delivery, "_email_ready", lambda: False)
    monkeypatch.setattr(settings, "jira_base_url", "")
    monkeypatch.setattr(settings, "servicenow_base_url", "")


def test_annotate_without_integrations_says_not_delivered(monkeypatch) -> None:
    _no_integrations(monkeypatch)
    actions = {"notify": {"channels": ["email", "slack", "teams"]}, "create_ticket": {"system": "servicenow", "severity": "high"}}
    delivery.annotate(actions)
    by_channel = {d["channel"]: d for d in actions["notify"]["delivery"]}
    assert by_channel["email"]["status"] == "not_delivered" and "mail server" in by_channel["email"]["reason"]
    assert by_channel["slack"]["status"] == "not_delivered" and "Slack" in by_channel["slack"]["reason"]
    assert by_channel["teams"]["status"] == "not_delivered"
    assert actions["create_ticket"]["delivery"]["status"] == "not_delivered"
    assert "ServiceNow is not connected" in actions["create_ticket"]["delivery"]["reason"]


def test_queued_items_go_to_the_worker_and_a_queue_failure_is_recorded(monkeypatch) -> None:
    monkeypatch.setattr(delivery, "_email_ready", lambda: True)
    monkeypatch.setattr(delivery, "_ticket_ready", lambda system: True)
    row = {"guardian_id": "g1", "decision": "block", "actions_taken": {"notify": {"channels": ["email"]}, "create_ticket": {"system": "jira"}}}
    delivery.annotate(row["actions_taken"])
    assert row["actions_taken"]["notify"]["delivery"][0]["status"] == "queued"

    from app.jobs import enforcement_jobs

    sent: list[dict] = []
    monkeypatch.setattr(enforcement_jobs.deliver_guardian_actions, "apply_async", lambda **kw: sent.append(kw))
    assert delivery.dispatch(tenant_id="t", event_id="e1", ai_system_id="a", final_decision="block", guardian_results=[row]) is None
    assert [i["kind"] for i in sent[0]["kwargs"]["items"]] == ["notify", "create_ticket"]

    def _down(**_kw):
        raise ConnectionError("broker down")

    monkeypatch.setattr(enforcement_jobs.deliver_guardian_actions, "apply_async", _down)
    updated = delivery.dispatch(tenant_id="t", event_id="e1", ai_system_id="a", final_decision="block", guardian_results=[row])
    assert updated is not None
    assert updated[0]["actions_taken"]["notify"]["delivery"][0]["status"] == "not_delivered"
    assert "job queue" in updated[0]["actions_taken"]["create_ticket"]["delivery"]["reason"]


def test_worker_delivers_and_audits(monkeypatch, test_env) -> None:
    from app.services import mailer
    from app.services.ai_orchestration import itsm

    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="guardian-deliver@example.com")
    mails: list = []
    monkeypatch.setattr(mailer, "send_mail", lambda to, **kw: mails.append((list(to), kw)) or {"accepted": list(to), "rejected": []})
    monkeypatch.setattr(itsm, "send_ticket", lambda **kw: {"delivery": "created", "ticket_id": "SEC-7", "external_url": "u"})
    with test_env["SessionLocal"]() as db:
        outcomes = delivery.deliver(
            db,
            tenant_id=owner["tenant_id"],
            event_id="event-123456",
            ai_system_id="a",
            final_decision="block",
            items=[
                {"kind": "notify", "channel": "email", "guardian_id": "g1", "decision": "block"},
                {"kind": "create_ticket", "system": "jira", "severity": "high", "guardian_id": "g1", "decision": "block"},
            ],
        )
        assert [o["status"] for o in outcomes] == ["delivered", "delivered"]
        assert mails[0][0] == ["guardian-deliver@example.com"]
        actions = list(db.scalars(select(AuditLog.action).where(AuditLog.resource_id == "event-123456")))
        assert actions.count("guardian.action.delivered") == 2


def test_intercept_records_not_delivered_follow_ups_on_the_event(monkeypatch, test_env) -> None:
    _no_integrations(monkeypatch)
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="guardian-follow-ups@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, risk_tier="LOW")
    guardian = _build_guardian_contract(guardian_id="keyword_guard", trigger_field="prompt.text", trigger_value="forbidden-word", on_fail="block")
    guardian["actions"]["notify"] = {"channels": ["slack", "email"]}
    _create_policy_version_with_guardians(client, headers=headers, guardians=[guardian])

    response = client.post(
        "/gateway/llm/intercept",
        headers=headers,
        json={"ai_system_id": ai_system_id, "actor_type": "human", "actor_id": "u1", "prompt": "say forbidden-word", "context_summary": "", "attachments_meta": []},
    )
    assert response.status_code == 200, response.text
    assert response.json()["final_decision"] == "block"

    events = client.get("/enforcement/events", headers=headers).json()["items"]
    follow_ups = events[0]["guardian_actions"]
    assert {(f["action"], f["target"], f["status"]) for f in follow_ups} >= {
        ("notify", "slack", "not_delivered"),
        ("notify", "email", "not_delivered"),
        ("create_ticket", "jira", "not_delivered"),
    }
    assert all(f["reason"] for f in follow_ups)
