"""Alert destinations (app/services/notifications/alerts.py, events.py, outbound.py; app/api/routers/notifications.py):
Slack blocks, the Teams Adaptive Card, the signed webhook, redaction, grouping and the cap per destination, retries
with backoff and the failed state, the outbound policy (private and metadata addresses), permissions, tenant
isolation and the audit log. Synthetic data only."""

from __future__ import annotations

import json
import os
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.models.notifications import AlertDelivery, AlertDestination
from app.db.models.user import UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services.audit_service import write_audit_log
from app.services.notifications import alerts, events, outbound

PUBLIC = "93.184.216.34"
SLACK_URL = "https://hooks.slack.com/services/T000/B000/XXXXXXXXsecretTOKEN"
TEAMS_URL = "https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=SECRETSIG"
CARD = "4111 1111 1111 1111"
EMAIL = "layla.haddad@example.test"
PROMPT = "Please summarise the contract for Layla Haddad, card 4111 1111 1111 1111, layla.haddad@example.test"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: [PUBLIC])
    monkeypatch.setattr(outbound, "_sleep", lambda seconds: None)


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'alerts.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield client, session_local
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _register(client: TestClient, email: str) -> dict[str, str]:
    answer = client.post("/auth/register", json={"email": email, "password": "Password123!", "full_name": "Owner"})
    assert answer.status_code == 200, answer.text
    body = answer.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def _set_role(session_local, headers: dict[str, str], role: str) -> None:
    with session_local() as db:
        row = db.execute(select(UserTenantRole).where(UserTenantRole.tenant_id == headers["X-Tenant-ID"])).scalars().first()
        row.role = role
        db.commit()


def _blocked_row(tenant_id: str = "t1", **payload):
    base = {
        "final_decision": "block",
        "domain": "https://chatgpt.com/c/123",
        "contains_sensitive": True,
        "sensitive_entities": [{"type": "credit_card", "value": CARD}, {"type": "email", "value": EMAIL}],
        "reason_codes": ["dlp.pci", "policy.block"],
        "prompt": PROMPT,
        "input_prompt": PROMPT,
    }
    base.update(payload)
    return SimpleNamespace(action="telemetry.browser.interaction_eval", payload=base, resource_type="tenant", resource_id=tenant_id, tenant_id=tenant_id, created_at=events.now(), id="a1b2c3d4-0000-4000-8000-000000000001")


def _dest(kind: str, url: str, *, events_wanted=None, minimum="low", tenant_id="t1") -> AlertDestination:
    return AlertDestination(
        id=f"dest-{kind}",
        tenant_id=tenant_id,
        kind=kind,
        name=f"{kind} channel",
        enabled=True,
        config={"display": outbound.display_url(url)},
        encrypted_secrets=outbound.seal({"url": url, "signing_secret": "s3cr3t-signing" if kind == "webhook" else ""}),
        event_types=events_wanted or list(events.EVENT_TYPES),
        min_severity=minimum,
    )


# ---- Classification and redaction ----------------------------------------------------------------------------------


def test_a_blocked_prompt_is_an_alert_with_types_and_counts_never_the_prompt_or_the_values() -> None:
    alert = events.classify(_blocked_row())
    assert alert is not None and alert.type == "prompt.blocked" and alert.severity == "high"
    shown = alert.as_dict()
    facts = dict(shown["facts"])
    assert facts["AI site"] == "chatgpt.com"
    assert facts["Detected"] == "credit card ×1, email ×1"
    assert facts["Reasons"] == "dlp.pci, policy.block"
    text = json.dumps(shown)
    for secret in (CARD, "4111111111111111", EMAIL, "Layla", "contract"):
        assert secret not in text


def test_every_destination_payload_is_free_of_the_prompt_and_detected_values() -> None:
    alert = events.classify(_blocked_row(reason_codes=[f"leak {EMAIL}", "ok_code"])).as_dict()
    # A summary that carried an address or a card is redacted when the alert is made.
    alert["summary"] = events.safe_text(f"Contact {EMAIL} about card {CARD}")
    for kind, url in (("slack", SLACK_URL), ("teams", TEAMS_URL), ("webhook", "https://hooks.example.com/hawk")):
        _, body, _ = alerts.build_request(_dest(kind, url), alert, delivery_id="d1", occurrences=3, at=events.now())
        text = body.decode("utf-8")
        assert CARD not in text and "4111111111111111" not in text and EMAIL not in text and "Layla" not in text, kind


def test_events_that_are_not_alerts_and_the_server_s_own_events() -> None:
    allowed = _blocked_row(final_decision="allow", contains_sensitive=False, sensitive_entities=[])
    assert events.classify(allowed) is None
    masked = events.classify(_blocked_row(final_decision="redact", tier="high"))
    assert masked.type == "detection.high_risk" and masked.severity == "high"
    pull = SimpleNamespace(action="monitoring.connector.pull", payload={"status": "error", "provider_key": "okta", "error": f"401 for {EMAIL}"}, resource_type="connector", resource_id="c1", tenant_id="t1", created_at=events.now(), id="x")
    failed = events.classify(pull)
    assert failed.type == "connector.failed" and EMAIL not in failed.as_dict()["summary"]
    ok_pull = SimpleNamespace(**{**pull.__dict__, "payload": {"status": "success"}})
    assert events.classify(ok_pull) is None
    rollback = SimpleNamespace(action="selfcheck.rollback", payload={"reason": "HK-00.03.42 broke what worked before"}, resource_type="system", resource_id="self-check", tenant_id=None, created_at=events.now(), id="y")
    assert events.classify(rollback).type == "update.failed" and events.classify(rollback).severity == "critical"
    assert events.classify(SimpleNamespace(action="updates.failed", payload={}, resource_type="system", resource_id="updates", tenant_id=None, created_at=None, id="z")).type == "update.failed"
    assert events.classify(SimpleNamespace(action="backup.failed", payload={}, resource_type="system", resource_id="b", tenant_id=None, created_at=None, id="z")).type == "backup.failed"


def test_licence_alerts() -> None:
    assert events.licence_alert({"active": True, "warn": False}) is None
    soon = events.licence_alert({"active": True, "warn": True, "daysLeft": 5, "until": "2027-01-01T00:00:00Z"})
    assert soon.type == "licence.expiring" and soon.severity == "high" and "5 days" in soon.title
    ended = events.licence_alert({"active": False})
    assert ended.severity == "critical"
    # No licence uploaded yet (there is no trial): said as such, not as an ended licence.
    none = events.licence_alert({"active": False, "reason": "no_licence"})
    assert none.severity == "critical" and none.title.startswith("No licence")


# ---- Payload shapes -------------------------------------------------------------------------------------------------


def test_slack_blocks() -> None:
    alert = {"type": "prompt.blocked", "typeLabel": "Prompt or upload blocked", "severity": "high", "title": "Gateway blocked <script>", "summary": "a & b", "facts": [["AI site", "chatgpt.com"]], "occurredAt": "2026-12-11T10:00:00Z"}
    payload = alerts.slack_payload(alert, occurrences=4, link="https://hawk.example.com/settings/audit")
    assert payload["text"].startswith("[HIGH] ")
    kinds = [b["type"] for b in payload["blocks"]]
    assert kinds == ["header", "section", "section", "context"]
    assert payload["blocks"][0]["text"]["type"] == "plain_text" and "×4 in 10 minutes" in payload["blocks"][0]["text"]["text"]
    assert payload["blocks"][1]["text"]["text"] == "a &amp; b"
    fields = payload["blocks"][2]["fields"]
    assert {"type": "mrkdwn", "text": "*AI site*\nchatgpt.com"} in fields and any("Occurrences" in f["text"] for f in fields)
    assert len(fields) <= 10
    assert "<https://hawk.example.com/settings/audit|Open the audit log>" in payload["blocks"][3]["elements"][0]["text"]
    assert "&lt;script&gt;" in payload["text"]


def test_teams_adaptive_card() -> None:
    alert = {"type": "backup.failed", "typeLabel": "Backup failed", "severity": "critical", "title": "A backup failed", "summary": "Disk full", "facts": [["Host", "hawk-1"]], "occurredAt": "2026-12-11T10:00:00Z"}
    payload = alerts.teams_payload(alert, link="https://hawk.example.com/settings/audit")
    assert payload["type"] == "message"
    attachment = payload["attachments"][0]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive" and attachment["contentUrl"] is None
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4" and card["$schema"].startswith("http://adaptivecards.io/")
    assert card["body"][0] == {"type": "TextBlock", "text": "A backup failed", "weight": "Bolder", "size": "Medium", "wrap": True, "color": "Attention"}
    factset = card["body"][-1]
    assert factset["type"] == "FactSet" and {"title": "Host", "value": "hawk-1"} in factset["facts"] and {"title": "Severity", "value": "Critical"} in factset["facts"]
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "Open the audit log", "url": "https://hawk.example.com/settings/audit"}]


def test_webhook_is_signed_with_a_timestamp_and_a_replay_or_forgery_fails() -> None:
    at = events.now()
    alert = events.classify(_blocked_row()).as_dict()
    url, body, headers = alerts.build_request(_dest("webhook", "https://hooks.example.com/hawk"), alert, delivery_id="delivery-1", occurrences=1, at=at)
    assert url == "https://hooks.example.com/hawk"
    ts = headers["X-Hawk-Timestamp"]
    assert ts == str(int(at.timestamp())) and headers["X-Hawk-Event"] == "prompt.blocked" and headers["X-Hawk-Delivery"] == "delivery-1"
    import hashlib
    import hmac

    expected = "v1=" + hmac.new(b"s3cr3t-signing", f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    assert headers["X-Hawk-Signature"] == expected
    now = int(at.timestamp())
    assert alerts.verify_signature("s3cr3t-signing", ts, body, expected, at=now)
    assert not alerts.verify_signature("s3cr3t-signing", ts, body + b" ", expected, at=now)
    assert not alerts.verify_signature("other-secret", ts, body, expected, at=now)
    assert not alerts.verify_signature("s3cr3t-signing", ts, body, expected, at=now + alerts.REPLAY_WINDOW_SECONDS + 1)
    event = json.loads(body)
    assert event["deliveryId"] == "delivery-1" and event["event"]["type"] == "prompt.blocked" and event["event"]["occurrences"] == 1


# ---- The outbound policy --------------------------------------------------------------------------------------------


def test_private_metadata_and_loopback_addresses_are_refused_unless_allowlisted(monkeypatch) -> None:
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: ["10.0.0.5"] if host.endswith(".internal.example") else ["169.254.169.254"] if host == "meta.example" else ["127.0.0.1"] if host == "loop.example" else [PUBLIC])
    with pytest.raises(outbound.DestinationError, match="OUTBOUND_DESTINATION_ALLOWLIST"):
        outbound.check_url("webhook", "https://hooks.internal.example/hawk", raw_allowlist="{}")
    allowed = outbound.check_url("webhook", "https://hooks.internal.example/hawk", raw_allowlist=json.dumps({"alerts": ["https://hooks.internal.example"]}))
    assert allowed.addresses == ("10.0.0.5",)
    # Listed or not, a metadata or loopback address is never reached.
    for host in ("meta.example", "loop.example"):
        with pytest.raises(outbound.DestinationError):
            outbound.check_url("webhook", f"https://{host}/x", raw_allowlist=json.dumps({"alerts": [f"https://{host}"]}))
    with pytest.raises(outbound.DestinationError):
        outbound.check_url("webhook", "https://169.254.169.254/latest/meta-data", raw_allowlist="{}")
    with pytest.raises(outbound.DestinationError, match="https"):
        outbound.check_url("webhook", "http://hooks.example.com/x", raw_allowlist="{}")
    # Listed under "siem" is not listed for alerts.
    with pytest.raises(outbound.DestinationError):
        outbound.check_url("webhook", "https://hooks.internal.example/hawk", raw_allowlist=json.dumps({"siem": ["https://hooks.internal.example"]}))


def test_slack_and_teams_only_reach_their_vendors() -> None:
    assert outbound.check_url("slack", SLACK_URL, raw_allowlist="{}").origin == "https://hooks.slack.com"
    with pytest.raises(outbound.DestinationError, match="hooks.slack.com"):
        outbound.check_url("slack", "https://evil.example.com/services/T/B/X", raw_allowlist="{}")
    assert outbound.check_url("teams", TEAMS_URL, raw_allowlist="{}").hostname == "prod-12.westeurope.logic.azure.com"
    assert outbound.check_url("teams", "https://acme.webhook.office.com/webhookb2/abc", raw_allowlist="{}")
    assert outbound.check_url("teams", "https://default123.ab.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/x", raw_allowlist="{}")
    with pytest.raises(outbound.DestinationError):
        outbound.check_url("teams", "https://logic.azure.com.evil.example/x", raw_allowlist="{}")


def test_the_real_http_send_refuses_a_private_address_before_connecting(monkeypatch) -> None:
    monkeypatch.setattr(outbound, "_resolver", lambda host, port: ["192.168.1.20"])
    status, error = alerts.http_send("webhook", "https://hooks.example.com/hawk", b"{}", {"Content-Type": "application/json"})
    assert status == 0 and "private" in error


# ---- The queue: grouping, cap, retries ------------------------------------------------------------------------------


def _db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'q.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _tenant(db, tenant_id: str) -> None:
    from app.db.models.tenant import Tenant

    db.add(Tenant(id=tenant_id, name=tenant_id, slug=tenant_id))
    db.flush()


def test_repeats_are_grouped_and_a_flood_is_capped(tmp_path) -> None:
    engine, session_local = _db(tmp_path)
    sent: list[bytes] = []
    with session_local() as db:
        _tenant(db, "t1")
        row = _dest("slack", SLACK_URL)
        db.add(row)
        db.flush()
        at = events.now()
        for _ in range(5):
            alerts.enqueue(db, row, events.classify(_blocked_row()), at=at)
        rows = db.scalars(select(AlertDelivery)).all()
        assert len(rows) == 1 and rows[0].occurrences == 5
        outcome = alerts.deliver_due(db, at=at, sender=lambda kind, url, body, headers: (sent.append(body) or (200, "")))
        assert outcome["delivered"] == 1 and "×5 in 10 minutes" in sent[0].decode()
        # A repeat just after one was sent waits for the end of the window, and the next repeats join it.
        later = at + timedelta(seconds=30)
        held = alerts.enqueue(db, row, events.classify(_blocked_row()), at=later)
        alerts.enqueue(db, row, events.classify(_blocked_row()), at=later + timedelta(seconds=5))
        assert held.occurrences == 2 and events.aware(held.next_attempt_at) == at + timedelta(seconds=alerts.GROUP_WINDOW_SECONDS)
        assert alerts.deliver_due(db, at=later + timedelta(seconds=10), sender=lambda *a: (200, ""))["delivered"] == 0
        # A flood of different alerts: no more than RATE_LIMIT messages in the window; the rest wait.
        for n in range(alerts.RATE_LIMIT + 5):
            alerts.enqueue(db, row, events.classify(_blocked_row(domain=f"site{n}.example.com")), at=later)
        outcome = alerts.deliver_due(db, at=later + timedelta(seconds=20), sender=lambda *a: (200, ""), limit=100)
        assert outcome["delivered"] == alerts.RATE_LIMIT - 1 and outcome["held"] == 6
        pending = db.scalars(select(AlertDelivery).where(AlertDelivery.status == "pending")).all()
        # The six held, and the grouped repeat waiting for its window.
        assert len(pending) == 7 and all(events.aware(p.next_attempt_at) > later for p in pending)
    engine.dispose()


def test_retries_back_off_then_fail_and_a_permanent_refusal_fails_at_once(tmp_path) -> None:
    engine, session_local = _db(tmp_path)
    with session_local() as db:
        _tenant(db, "t1")
        row = _dest("webhook", "https://hooks.example.com/hawk")
        db.add(row)
        db.flush()
        at = events.now()
        delivery = alerts.enqueue(db, row, events.classify(_blocked_row()), at=at)
        waits = []
        moment = at
        for attempt in range(alerts.MAX_ATTEMPTS):
            alerts.deliver_due(db, at=moment, sender=lambda *a: (503, "Answered 503"))
            if delivery.status == "pending":
                waits.append(int((events.aware(delivery.next_attempt_at) - moment).total_seconds()))
                moment = events.aware(delivery.next_attempt_at)
        assert waits == list(alerts.BACKOFF_SECONDS)
        assert delivery.status == "failed" and delivery.attempts == alerts.MAX_ATTEMPTS and row.last_status == "failed"
        alerts.retry(db, delivery)
        assert delivery.status == "pending" and delivery.attempts == 0
        alerts.deliver_due(db, at=events.now() + timedelta(seconds=1), sender=lambda *a: (200, ""))
        assert delivery.status == "delivered"

        gone = alerts.enqueue(db, row, events.classify(_blocked_row(domain="other.example.com")), at=at)
        alerts.deliver_one(db, gone, at=at, sender=lambda *a: (410, "Answered 410"))
        assert gone.status == "failed" and gone.attempts == 1
    engine.dispose()


# ---- The console API ------------------------------------------------------------------------------------------------


def test_destinations_api_encrypts_audits_and_is_owner_and_tenant_scoped(env, monkeypatch) -> None:
    client, session_local = env
    owner = _register(client, "alerts-owner@example.com")
    other = _register(client, "alerts-other@example.com")

    created = client.post("/settings/alerts/destinations", headers=owner, json={"kind": "slack", "name": "SOC", "url": SLACK_URL, "eventTypes": ["prompt.blocked", "connector.failed"], "minSeverity": "medium"})
    assert created.status_code == 201, created.text
    dest = created.json()["destination"]
    assert dest["address"] == "hooks.slack.com/…OKEN" and "signingSecret" not in created.json()
    hook = client.post("/settings/alerts/destinations", headers=owner, json={"kind": "webhook", "name": "SOAR", "url": "https://hooks.example.com/hawk"})
    assert hook.status_code == 201 and len(hook.json()["signingSecret"]) >= 40
    bad = client.post("/settings/alerts/destinations", headers=owner, json={"kind": "slack", "name": "x", "url": "https://evil.example.com/hook"})
    assert bad.status_code == 400 and "hooks.slack.com" in bad.json()["detail"]
    assert client.post("/settings/alerts/destinations", headers=owner, json={"kind": "slack", "url": SLACK_URL, "eventTypes": ["nope"]}).status_code == 400

    view = client.get("/settings/alerts", headers=owner).json()
    assert [d["name"] for d in view["destinations"]] == ["SOC", "SOAR"]
    assert "XXXXXXXXsecretTOKEN" not in json.dumps(view)
    assert {e["id"] for e in view["eventTypes"]} >= {"prompt.blocked", "detection.high_risk", "connector.failed", "licence.expiring", "update.failed"}

    with session_local() as db:
        row = db.get(AlertDestination, dest["id"])
        assert "XXXXXXXXsecretTOKEN" not in (row.encrypted_secrets or "") and outbound.unseal(row.encrypted_secrets)["url"] == SLACK_URL

    # Another workspace's owner sees none of it and cannot touch it.
    assert client.get("/settings/alerts", headers=other).json()["destinations"] == []
    for method, path in (("patch", f"/settings/alerts/destinations/{dest['id']}"), ("delete", f"/settings/alerts/destinations/{dest['id']}"), ("post", f"/settings/alerts/destinations/{dest['id']}/test")):
        answer = getattr(client, method)(path, headers=other, **({"json": {"name": "x"}} if method == "patch" else {}))
        assert answer.status_code == 404, (method, path)

    # Test send: delivered through the sender, recorded and audited.
    calls = []
    monkeypatch.setattr(alerts, "http_send", lambda kind, url, body, headers: (calls.append((kind, url, body)) or (200, "")))
    tested = client.post(f"/settings/alerts/destinations/{dest['id']}/test", headers=owner)
    assert tested.status_code == 200, tested.text
    assert calls[0][0] == "slack" and calls[0][1] == SLACK_URL and b"Test alert from Hawk AI" in calls[0][2]
    monkeypatch.setattr(alerts, "http_send", lambda kind, url, body, headers: (404, "Answered 404: no_service"))
    refused = client.post(f"/settings/alerts/destinations/{dest['id']}/test", headers=owner)
    assert refused.status_code == 400 and "no_service" in refused.json()["detail"]

    changed = client.patch(f"/settings/alerts/destinations/{dest['id']}", headers=owner, json={"enabled": False, "minSeverity": "critical"})
    assert changed.status_code == 200 and changed.json()["destination"]["enabled"] is False
    rotated = client.post(f"/settings/alerts/destinations/{hook.json()['destination']['id']}/rotate-secret", headers=owner)
    assert rotated.status_code == 200 and rotated.json()["signingSecret"] != hook.json()["signingSecret"]
    assert client.delete(f"/settings/alerts/destinations/{dest['id']}", headers=owner).status_code == 200

    with session_local() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.resource_type == "alert_destination").order_by(AuditLog.seq)).all()
        actions = [a.action for a in audit]
        assert actions == [
            "settings.alerts.destination.created",
            "settings.alerts.destination.created",
            "settings.alerts.destination.tested",
            "settings.alerts.destination.tested",
            "settings.alerts.destination.updated",
            "settings.alerts.destination.secret_rotated",
            "settings.alerts.destination.deleted",
        ]
        dumped = json.dumps([a.payload for a in audit])
        assert "XXXXXXXXsecretTOKEN" not in dumped and hook.json()["signingSecret"] not in dumped

    # Only those who manage settings.
    viewer = _register(client, "alerts-viewer@example.com")
    _set_role(session_local, viewer, "operator")
    assert client.get("/settings/alerts", headers=viewer).status_code == 403
    assert client.post("/settings/alerts/destinations", headers=viewer, json={"kind": "slack", "url": SLACK_URL}).status_code == 403


def test_the_scan_routes_each_tenant_s_events_to_its_own_destinations_from_now_on(env) -> None:
    client, session_local = env
    a = _register(client, "scan-a@example.com")
    b = _register(client, "scan-b@example.com")
    with session_local() as db:
        # Before any destination: history is not sent.
        write_audit_log(db, tenant_id=a["X-Tenant-ID"], actor_user_id=None, actor_type="system", action="backup.failed", resource_type="system", resource_id="b", payload={"reason": "old"})
        db.commit()
    for headers in (a, b):
        assert client.post("/settings/alerts/destinations", headers=headers, json={"kind": "webhook", "name": "hook", "url": "https://hooks.example.com/hawk", "eventTypes": ["prompt.blocked"], "minSeverity": "low"}).status_code == 201
    with session_local() as db:
        write_audit_log(db, tenant_id=a["X-Tenant-ID"], actor_user_id=None, actor_type="human", action="telemetry.browser.interaction_eval", resource_type="tenant", resource_id=a["X-Tenant-ID"], payload={"decision": "block", "domain": "chatgpt.com", "prompt": PROMPT})
        write_audit_log(db, tenant_id=a["X-Tenant-ID"], actor_user_id=None, actor_type="system", action="monitoring.connector.pull", resource_type="connector", resource_id="c", payload={"status": "error"})
        db.commit()
        result = alerts.scan(db)
        db.commit()
        assert result["queued"] == 1
        rows = db.scalars(select(AlertDelivery)).all()
        assert len(rows) == 1 and rows[0].tenant_id == a["X-Tenant-ID"] and rows[0].event_type == "prompt.blocked"
        assert PROMPT not in json.dumps(rows[0].alert) and EMAIL not in json.dumps(rows[0].alert)
        # The cursor moved: a second scan queues nothing new.
        assert alerts.scan(db)["queued"] == 0
    failed = client.get("/settings/alerts/deliveries?status=pending", headers=a).json()["deliveries"]
    assert len(failed) == 1 and client.get("/settings/alerts/deliveries", headers=b).json()["deliveries"] == []
