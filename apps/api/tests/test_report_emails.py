"""Scheduled report emails (app/services/notifications/report_emails.py, app/api/routers/notifications.py): recipients
checked and capped, when each schedule is due, the reports rendered as PDF or HTML and emailed through the server's
email settings, failures kept and retried, permissions (the report's own, the server-wide usage summary), tenant
isolation and the audit log. Synthetic data only; no email leaves the test."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.models.notifications import ReportSchedule
from app.db.session import Base, get_db
from app.main import app
from app.services import mailer
from app.services.notifications import report_emails


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'reports.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(mailer, "current", lambda: mailer.Smtp(host="smtp.example.com", port=587, from_address="hawk@example.com"))
    monkeypatch.setattr(mailer, "verified", lambda db, smtp=None: True)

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


def _first(session_local, headers: dict[str, str]) -> None:
    """This workspace is the server's first (its owners are the server's administrators)."""

    from app.db.models.tenant import Tenant

    with session_local() as db:
        db.get(Tenant, headers["X-Tenant-ID"]).created_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
        db.commit()


def test_recipients_are_checked_deduplicated_and_capped() -> None:
    assert report_emails.clean_recipients("CISO@Example.com, soc@example.com; ciso@example.com") == ["ciso@example.com", "soc@example.com"]
    assert report_emails.clean_recipients(["a@example.com"]) == ["a@example.com"]
    for bad in ("not-an-address", "a@example.com\r\nBcc: x@evil.example", "Name <a@example.com>"):
        with pytest.raises(report_emails.ScheduleError):
            report_emails.clean_recipients([bad])
    with pytest.raises(report_emails.ScheduleError, match="at least one"):
        report_emails.clean_recipients("")
    with pytest.raises(report_emails.ScheduleError, match=f"At most {report_emails.MAX_RECIPIENTS}"):
        report_emails.clean_recipients([f"p{n}@example.com" for n in range(report_emails.MAX_RECIPIENTS + 1)])


def test_when_each_schedule_is_due() -> None:
    at = datetime(2026, 12, 11, 7, 30, tzinfo=timezone.utc)  # a Friday
    daily = SimpleNamespace(frequency="daily", hour_utc=6, weekday=0, day_of_month=1)
    assert report_emails.next_run(daily, at) == datetime(2026, 12, 12, 6, tzinfo=timezone.utc)
    assert report_emails.next_run(SimpleNamespace(**{**daily.__dict__, "hour_utc": 9}), at) == datetime(2026, 12, 11, 9, tzinfo=timezone.utc)
    weekly = SimpleNamespace(frequency="weekly", hour_utc=6, weekday=0, day_of_month=1)
    assert report_emails.next_run(weekly, at) == datetime(2026, 12, 14, 6, tzinfo=timezone.utc)
    friday = SimpleNamespace(frequency="weekly", hour_utc=6, weekday=4, day_of_month=1)
    assert report_emails.next_run(friday, at) == datetime(2026, 12, 18, 6, tzinfo=timezone.utc)
    monthly = SimpleNamespace(frequency="monthly", hour_utc=6, weekday=0, day_of_month=28)
    assert report_emails.next_run(monthly, at) == datetime(2026, 12, 28, 6, tzinfo=timezone.utc)
    first = SimpleNamespace(frequency="monthly", hour_utc=6, weekday=0, day_of_month=1)
    assert report_emails.next_run(first, at) == datetime(2027, 1, 1, 6, tzinfo=timezone.utc)


def test_pdf_and_html_documents() -> None:
    document = {"title": "Compliance <packs>", "subtitle": "s", "sections": [("Packs", ["Framework", "Met"], [["ISO 42001", 3], ["<script>", 1]])], "note": "n"}
    markup = report_emails.document_html(document, generated="2026-12-11 06:00")
    assert "&lt;script&gt;" in markup and "<script>" not in markup and "Generated by Hawk AI on 2026-12-11 06:00 UTC." in markup
    pdf = report_emails.html_to_pdf(markup)
    assert pdf.startswith(b"%PDF") and len(pdf) > 500
    import pymupdf as fitz

    text = fitz.open(stream=pdf, filetype="pdf")[0].get_text()
    assert "ISO 42001" in text and "Compliance <packs>" in text


def test_scheduling_sending_permissions_isolation_and_audit(env, monkeypatch) -> None:
    client, session_local = env
    owner = _register(client, "reports-owner@example.com")
    other = _register(client, "reports-other@example.com")
    _first(session_local, owner)

    view = client.get("/settings/report-schedules", headers=owner).json()
    assert view["email"] == {"configured": True, "verified": True}
    assert {r["id"]: r["allowed"] for r in view["reports"]} == {"value": True, "compliance": True, "usage": True}
    # The second workspace is not the server's: the usage summary is not theirs to schedule.
    assert {r["id"]: r["allowed"] for r in client.get("/settings/report-schedules", headers=other).json()["reports"]}["usage"] is False
    refused = client.post("/settings/report-schedules", headers=other, json={"report": "usage", "recipients": ["a@example.com"]})
    assert refused.status_code == 403

    assert client.post("/settings/report-schedules", headers=owner, json={"report": "compliance", "recipients": "bad"}).status_code == 400
    assert client.post("/settings/report-schedules", headers=owner, json={"report": "nope", "recipients": ["a@example.com"]}).status_code == 400
    created = client.post("/settings/report-schedules", headers=owner, json={"report": "compliance", "format": "pdf", "frequency": "weekly", "weekday": 0, "hourUtc": 6, "recipients": ["ciso@example.com", "soc@example.com"]})
    assert created.status_code == 201, created.text
    schedule = created.json()["schedule"]
    assert schedule["name"] == "Compliance packs summary" and schedule["nextRunAt"].endswith("T06:00:00Z")

    sent = []

    def fake_send_mail(to, *, subject, text, attachments=(), smtp=None):
        sent.append({"to": list(to), "subject": subject, "text": text, "attachments": list(attachments)})
        return {"accepted": list(to), "rejected": []}

    monkeypatch.setattr(mailer, "send_mail", fake_send_mail)
    now = client.post(f"/settings/report-schedules/{schedule['id']}/send", headers=owner)
    assert now.status_code == 200, now.text
    mail = sent[0]
    assert mail["to"] == ["ciso@example.com", "soc@example.com"] and mail["subject"].startswith("Hawk AI: Compliance packs summary (")
    name, content, media = mail["attachments"][0]
    assert name.startswith("hawk-ai-compliance-") and name.endswith(".pdf") and media == "application/pdf" and content.startswith(b"%PDF")

    # Another workspace cannot see, change, send or delete it.
    assert client.get("/settings/report-schedules", headers=other).json()["schedules"] == []
    for method, path in (("patch", f"/settings/report-schedules/{schedule['id']}"), ("delete", f"/settings/report-schedules/{schedule['id']}"), ("post", f"/settings/report-schedules/{schedule['id']}/send")):
        assert getattr(client, method)(path, headers=other, **({"json": {"name": "x"}} if method == "patch" else {})).status_code == 404

    changed = client.patch(f"/settings/report-schedules/{schedule['id']}", headers=owner, json={"format": "html", "frequency": "daily"})
    assert changed.status_code == 200 and changed.json()["schedule"]["format"] == "html"

    def broken(to, **kwargs):
        raise mailer.MailError("Sending failed: connection refused")

    monkeypatch.setattr(mailer, "send_mail", broken)
    failed = client.post(f"/settings/report-schedules/{schedule['id']}/send", headers=owner)
    assert failed.status_code == 400 and "connection refused" in failed.json()["detail"]
    with session_local() as db:
        row = db.get(ReportSchedule, schedule["id"])
        assert row.last_status == "failed"
        run_at = report_emails.events.aware(row.last_run_at)
        assert report_emails.events.aware(row.next_run_at) <= run_at + report_emails.RETRY_AFTER

    assert client.delete(f"/settings/report-schedules/{schedule['id']}", headers=owner).status_code == 200
    with session_local() as db:
        actions = [a.action for a in db.scalars(select(AuditLog).where(AuditLog.resource_type == "report_schedule").order_by(AuditLog.seq))]
    assert actions == ["settings.reports.schedule.created", "settings.reports.schedule.sent", "settings.reports.schedule.updated", "settings.reports.schedule.sent", "settings.reports.schedule.deleted"]


def test_the_worker_sends_only_what_is_due_and_value_reports_render(env) -> None:
    client, session_local = env
    owner = _register(client, "reports-due@example.com")
    _first(session_local, owner)
    for report, fmt in (("value", "html"), ("value", "pdf"), ("usage", "pdf")):
        assert client.post("/settings/report-schedules", headers=owner, json={"report": report, "format": fmt, "frequency": "daily", "recipients": ["a@example.com"]}).status_code == 201
    mails = []
    mail = lambda to, **kw: (mails.append(kw) or {"accepted": list(to), "rejected": []})  # noqa: E731
    with session_local() as db:
        assert report_emails.run_due(db, mail=mail) == {"sent": 0, "failed": 0}
        later = datetime.now(timezone.utc) + timedelta(days=1, hours=1)
        assert report_emails.run_due(db, at=later, mail=mail) == {"sent": 3, "failed": 0}
        rows = db.scalars(select(ReportSchedule)).all()
        assert all(r.last_status == "sent" and report_emails.events.aware(r.next_run_at) > later for r in rows)
    html_mail = next(m for m in mails if m["attachments"][0][2] == "text/html")
    assert b"<html" in html_mail["attachments"][0][1].lower()
    assert all(m["attachments"][0][1] for m in mails)
    assert json.dumps([m["text"] for m in mails])
