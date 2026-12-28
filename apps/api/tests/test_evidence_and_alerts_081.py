"""HK-00.03.81: what the bell announces is on the Evidence page; alerts for new findings, email, and sender status."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from app.core.module_gate import module_for_path
from app.db.models.evidence import EvidenceNode
from app.db.models.finding import Finding
from app.services.notifications import alerts, events
from tests.test_extension_browser_telemetry import (  # noqa: F401
    _headers,
    _register_owner,
    test_env,
)


def _row(action: str, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(action=action, payload=payload, resource_type="finding", resource_id="f-1", tenant_id="t-1", created_at=datetime.now(UTC), id="a-1")


def test_opening_linked_evidence_is_core_and_the_graph_stays_govern() -> None:
    assert module_for_path("/trust-center/evidence/nodes/abc", "GET") is None
    assert module_for_path("/trust-center/evidence/nodes", "GET", {"finding_id": "f-1"}) is None
    assert module_for_path("/trust-center/evidence/nodes", "GET", {"ids": "a,b"}) is None
    assert module_for_path("/trust-center/evidence/nodes", "GET", {"correlation_id": "c-1"}) is None
    # the whole graph, the edges, an empty filter and any write stay Govern
    assert module_for_path("/trust-center/evidence/nodes", "GET") == "govern"
    assert module_for_path("/trust-center/evidence/nodes", "GET", {"finding_id": ""}) == "govern"
    assert module_for_path("/trust-center/evidence/edges", "GET") == "govern"
    assert module_for_path("/trust-center/evidence/edges", "GET", {"finding_id": "f-1"}) == "govern"
    assert module_for_path("/trust-center/evidence/nodes/abc", "DELETE") == "govern"
    assert module_for_path("/trust-center/evidence/nodes", "POST", {"finding_id": "f-1"}) == "govern"
    assert module_for_path("/trust-center/summary") == "govern"


def _seed(test_env, tenant_id: str):  # noqa: F811 - the shared fixture
    with test_env["SessionLocal"]() as db:
        nodes = []
        for index in range(3):
            node = EvidenceNode(tenant_id=tenant_id, node_type="runtime_event", signal_type="prompt", label=f"Event {index}", payload={"i": index, "ai_action_id": f"act-{index}"}, correlation_id="corr-1" if index < 2 else "corr-2")
            db.add(node)
            nodes.append(node)
        db.flush()
        finding = Finding(tenant_id=tenant_id, source_surface="browser", ai_tool="ChatGPT", severity="high", finding_type="prompt_injection", risk_category="injection", dedupe_key="dk-081", evidence_node_ids=[nodes[0].id, nodes[2].id])
        db.add(finding)
        db.commit()
        return [n.id for n in nodes], finding.finding_id


def test_evidence_filters_by_finding_ids_and_correlation_and_opens_one(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="evidence-081@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    ids, finding_id = _seed(test_env, owner["tenant_id"])

    everything = client.get("/trust-center/evidence/nodes", headers=headers)
    assert everything.status_code == 200, everything.text
    assert everything.json()["total"] >= 3

    by_finding = client.get(f"/trust-center/evidence/nodes?finding_id={finding_id}", headers=headers).json()
    assert {item["id"] for item in by_finding["items"]} == {ids[0], ids[2]}
    assert by_finding["total"] == 2

    by_ids = client.get(f"/trust-center/evidence/nodes?ids={ids[1]},{ids[2]}", headers=headers).json()
    assert {item["id"] for item in by_ids["items"]} == {ids[1], ids[2]}

    by_corr = client.get("/trust-center/evidence/nodes?correlation_id=corr-1", headers=headers).json()
    assert {item["id"] for item in by_corr["items"]} == {ids[0], ids[1]}
    assert all(item["correlation_id"] == "corr-1" for item in by_corr["items"])

    assert client.get("/trust-center/evidence/nodes?finding_id=nope", headers=headers).status_code == 404
    one = client.get(f"/trust-center/evidence/nodes/{ids[0]}", headers=headers)
    assert one.status_code == 200 and one.json()["id"] == ids[0]
    assert client.get("/trust-center/evidence/nodes/missing", headers=headers).status_code == 404

    other = _register_owner(client, email="evidence-other@beta.ai")
    other_headers = _headers(other["access_token"], other["tenant_id"])
    assert client.get(f"/trust-center/evidence/nodes/{ids[0]}", headers=other_headers).status_code == 404
    assert client.get(f"/trust-center/evidence/nodes?finding_id={finding_id}", headers=other_headers).status_code == 404


def test_the_findings_evidence_link_opens_the_evidence_page_filtered(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="evidence-link@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    _, finding_id = _seed(test_env, owner["tenant_id"])
    trace = client.get(f"/findings/{finding_id}/traceability", headers=headers)
    assert trace.status_code == 200, trace.text
    assert f"/evidence?finding_id={finding_id}" in trace.text


def test_a_new_finding_is_an_alert_at_its_own_severity() -> None:
    assert "finding.created" in events.EVENT_TYPES
    alert = events.classify(_row("findings.created", {"title": "Secret pasted into ChatGPT", "severity": "critical", "finding_type": "dlp"}))
    assert alert is not None and alert.type == "finding.created"
    assert alert.severity == "critical"
    low = events.classify(_row("findings.created", {"title": "x", "severity": "nonsense"}))
    assert low is not None and low.severity == "medium"


def test_an_email_alert_goes_through_the_mail_server_and_says_when_none_is_set_up(monkeypatch) -> None:
    from app.services import mailer

    sent = []
    monkeypatch.setattr(mailer, "current", lambda: {"host": "smtp.example"})
    monkeypatch.setattr(mailer, "configured", lambda cfg: False)
    status, reason = alerts.email_send("mailto:a@acme.ai", b"body", {"Subject": "S"})
    assert status == 0 and "Email (SMTP)" in reason
    monkeypatch.setattr(mailer, "configured", lambda cfg: True)
    monkeypatch.setattr(mailer, "send_mail", lambda to, subject, text: sent.append((to, subject, text)) or {"rejected": []})
    assert alerts.http_send("email", "mailto:a@acme.ai,b@acme.ai", b"hello", {"Subject": "Hawk AI alert"}) == (250, "")
    assert sent == [(["a@acme.ai", "b@acme.ai"], "Hawk AI alert", "hello")]
    monkeypatch.setattr(mailer, "send_mail", lambda to, subject, text: {"rejected": to})
    assert alerts.email_send("mailto:a@acme.ai", b"x", {})[0] == 550
    subject, text = events.email_text({"title": "New finding", "severity": "high", "type": "finding.created", "facts": [["Finding", "x"]]}, occurrences=2, link="https://hawk/x")
    assert subject and "https://hawk/x" in text


def test_an_email_destination_is_created_with_recipients_and_refuses_bad_ones(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="alerts-email@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    made = client.post("/settings/alerts/destinations", headers=headers, json={"name": "SOC mail", "kind": "email", "url": "soc@acme.ai, lead@acme.ai", "events": ["finding.created"]})
    assert made.status_code in (200, 201), made.text
    view = client.get("/settings/alerts", headers=headers).json()
    assert any(d.get("kind") == "email" for d in view["destinations"])
    assert "sender" in view and view["sender"]["running"] is False
    bad = client.post("/settings/alerts/destinations", headers=headers, json={"name": "Bad", "kind": "email", "url": "not-an-address", "events": ["finding.created"]})
    assert bad.status_code in (400, 422), bad.text


def test_the_sender_status_says_when_the_worker_stopped(test_env) -> None:  # noqa: F811 - the shared fixture
    with test_env["SessionLocal"]() as db:
        assert alerts.sender_status(db)["running"] is False
        now = datetime.now(UTC)
        alerts._beat(db, now)
        db.commit()
        assert alerts.sender_status(db, at=now + timedelta(seconds=30))["running"] is True
        late = alerts.sender_status(db, at=now + timedelta(minutes=10))
        assert late["running"] is False and "worker" in late["message"]
