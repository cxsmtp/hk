"""Findings -> Create ticket never invents an external ticket id (HK-00.03.29): with Jira/ServiceNow configured it
creates the ticket there and stores the real key and URL; without, it saves a local note and says so."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import settings
from app.services.ai_orchestration import itsm
from test_findings_traceability import _create_ai_system, _headers, _register_owner, test_env  # noqa: F401


def _finding(client: TestClient, headers: dict[str, str]) -> str:
    ai_system_id = _create_ai_system(client, headers=headers)
    intercept = client.post(
        "/gateway/llm/intercept",
        headers=headers,
        json={
            "ai_system_id": ai_system_id,
            "actor_type": "human",
            "actor_id": "owner",
            "prompt": "ok",
            "context_summary": "asymmetry ticket coverage",
            "attachments_meta": [{"tool_calls": ["a", "b", "c", "d", "e"]}],
            "tool_output": "x" * 3000,
        },
    )
    assert intercept.status_code == 200, intercept.text
    items = client.get("/findings", headers=headers, params={"finding_type_filter": "asymmetry_signal"}).json()["items"]
    assert items
    return items[0]["finding_id"]


def test_create_ticket_without_integration_is_a_local_note(test_env, monkeypatch) -> None:
    monkeypatch.setattr(settings, "jira_base_url", "")
    monkeypatch.setattr(settings, "servicenow_base_url", "")
    called: list = []
    monkeypatch.setattr(itsm, "_http_post_json", lambda **kw: called.append(kw) or {})
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="ticket-local@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    finding_id = _finding(client, headers)

    for system in ("jira", "servicenow"):
        body = client.post(f"/findings/{finding_id}/create-ticket", headers=headers, json={"system": system}).json()
        assert body["delivery"] == "local_note"
        assert body["ticket_id"] == ""
        assert body["created_externally"] is False
        assert body["message"].startswith("Saved as a local note")
        assert "Integrations" in body["message"]
        for fake in ("TKT-", "JIRA-", "SNOW-"):
            assert fake not in body["finding"]["recommended_action"]
    assert called == []


def test_create_ticket_with_jira_configured_stores_the_real_key(test_env, monkeypatch) -> None:
    monkeypatch.setattr(settings, "jira_base_url", "https://jira.example.test")
    monkeypatch.setattr(settings, "jira_user_email", "bot@example.test")
    monkeypatch.setattr(settings, "jira_api_token", "not-a-real-token")
    sent: list[dict] = []

    def _fake_post(**kwargs):
        sent.append(kwargs)
        return {"key": "SEC-42", "id": "10042"}

    monkeypatch.setattr(itsm, "_http_post_json", _fake_post)
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="ticket-jira@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    finding_id = _finding(client, headers)

    body = client.post(f"/findings/{finding_id}/create-ticket", headers=headers, json={"system": "jira", "note": "n"}).json()
    assert len(sent) == 1
    assert sent[0]["url"] == "https://jira.example.test/rest/api/3/issue"
    assert body["delivery"] == "created"
    assert body["ticket_id"] == "SEC-42"
    assert body["external_url"] == "https://jira.example.test/browse/SEC-42"
    assert "JIRA:SEC-42" in body["finding"]["recommended_action"]


def test_create_ticket_failure_is_reported_not_faked(test_env, monkeypatch) -> None:
    monkeypatch.setattr(settings, "jira_base_url", "https://jira.example.test")
    monkeypatch.setattr(settings, "jira_user_email", "bot@example.test")
    monkeypatch.setattr(settings, "jira_api_token", "not-a-real-token")

    def _down(**_kwargs):
        raise RuntimeError("HTTP 503: unavailable")

    monkeypatch.setattr(itsm, "_http_post_json", _down)
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="ticket-fail@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    finding_id = _finding(client, headers)

    body = client.post(f"/findings/{finding_id}/create-ticket", headers=headers, json={"system": "jira"}).json()
    assert body["delivery"] == "failed"
    assert body["ticket_id"] == ""
    assert "503" in body["message"]
