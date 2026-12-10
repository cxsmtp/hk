"""Regression tests for the error-hardening audit: each case below used to answer 500 (or fail silently) and must not.

Bad input is a 422 (NUL characters, values a column cannot hold, a gateway id that is not text), the business-purpose
profile, mappings and CSV import work the first time, list routes cap their paging, guarded side work cannot poison the
request, one tenant's failure does not stop a scheduled job, guardian follow-ups are sent once, and the user registry
survives two first actions at once.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.exc import DataError
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.api.envelopes import MAX_PAGE_SIZE  # noqa: E402
from app.core.input_guard import body_has_nul, is_input_data_error, nul_refusal, query_or_path_has_nul  # noqa: E402
from app.db.models.audit import AuditLog  # noqa: E402
from app.db.models.policy import UserBusinessFunctionMapping  # noqa: E402
from app.db.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "Password123!x"


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'hardening.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield {"client": client, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str = "owner@example.com") -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


# ---- #1 NUL characters and values the database refuses ---------------------------------------------------------------


def test_the_nul_guard_reads_json_bodies_queries_and_paths_but_not_files() -> None:
    assert body_has_nul(b'{"name": "a\\u0000b"}', "application/json")
    assert body_has_nul(b'{"name": "a\x00b"}', "application/json")
    assert not body_has_nul(b'{"name": "a\\\\u0000b"}', "application/json")  # an escaped backslash, not a NUL
    assert not body_has_nul(b"PK\x03\x04\x00\x00", "multipart/form-data; boundary=x")
    assert query_or_path_has_nul("/ai-systems", b"q=%00")
    assert query_or_path_has_nul("/ai-systems/a%00b", b"")
    assert not query_or_path_has_nul("/ai-systems", b"q=ok")
    assert nul_refusal(method="GET", raw_path=b"/x", query=b"", body=b"", content_type="") is False


def test_nul_in_a_body_or_query_is_a_422_not_a_500(env) -> None:
    client = env["client"]
    headers = _owner(client)
    response = client.post("/policies/packs", headers=headers, json={"name": "pack\u0000name", "description": "x"})
    assert response.status_code == 422, response.text
    assert client.get("/ai-systems?search=a%00b", headers=headers).status_code == 422
    assert client.post("/auth/select-tenant", headers=headers, json={"tenant_id": "t\u0000"}).status_code == 422


def test_a_value_the_column_cannot_hold_is_a_422_with_a_correlation_id(env) -> None:
    class _PgError(Exception):
        pgcode = "22001"

    error = DataError("INSERT ...", {}, _PgError("value too long for type character varying(255)"))
    assert is_input_data_error(error)
    assert not is_input_data_error(RuntimeError("boom"))

    def refuse() -> None:
        raise error

    app.router.add_api_route("/__hardening/data-error", refuse, methods=["POST"])
    route = app.router.routes[-1]
    try:
        response = env["client"].post("/__hardening/data-error", json={})
    finally:
        app.router.routes.remove(route)
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "invalid_input" and detail["correlation_id"]


# ---- #2 LLM gateway ids -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/llm-gateway/request", "/llm-gateway/v1/chat/completions"])
def test_a_gateway_ai_system_id_that_is_not_text_or_is_too_long_is_a_422(env, path: str) -> None:
    client = env["client"]
    headers = _owner(client)
    for bad in (12345, "x" * 300):
        response = client.post(path, headers=headers, json={"ai_system_id": bad, "messages": [{"role": "user", "content": "hi"}], "prompt": "hi"})
        assert response.status_code == 422, (bad, response.text)


# ---- #4 / #5 Business purpose -----------------------------------------------------------------------------------------


def test_the_first_profile_save_a_new_mapping_and_csv_import_work(env) -> None:
    client = env["client"]
    headers = _owner(client)
    response = client.put("/policies/business-purpose/profile", headers=headers, json={"sector": "banking", "strictness": "warn"})
    assert response.status_code == 200, response.text
    assert client.put("/policies/business-purpose/profile", headers=headers, json={"sector": "banking", "strictness": "block"}).json()["strictness"] == "block"

    response = client.post("/policies/business-purpose/mappings", headers=headers, json={"email": "a@example.com", "business_function": "finance"})
    assert response.status_code == 200, response.text

    csv_text = "email,business_function,priority\nb@example.com,finance,10\nc@example.com,legal,\nB@example.com,sales,5\n"
    response = client.post("/policies/business-purpose/csv-import", headers=headers, json={"csv_text": csv_text})
    assert response.status_code == 200, response.text
    assert response.json()["created_or_updated"] == 2  # one row per email: the later B@ line wins
    again = client.post("/policies/business-purpose/csv-import", headers=headers, json={"csv_text": csv_text})
    assert again.status_code == 200 and again.json()["created_or_updated"] == 0
    with env["SessionLocal"]() as db:
        rows = db.scalars(select(UserBusinessFunctionMapping).where(UserBusinessFunctionMapping.source == "csv")).all()
        assert sorted((row.email, row.business_function) for row in rows) == [("b@example.com", "sales"), ("c@example.com", "legal")]


@pytest.mark.parametrize(
    ("csv_text", "says"),
    [
        ("email,business_function,priority\na@example.com,finance,high\n", "Line 2: priority must be a whole number"),
        ("email,business_function,team\na@example.com,finance," + "t" * 5000 + "\n", "Line 2: team is longer than"),
    ],
)
def test_a_csv_line_that_cannot_be_stored_is_a_422_naming_it(env, csv_text: str, says: str) -> None:
    client = env["client"]
    headers = _owner(client)
    response = client.post("/policies/business-purpose/csv-import", headers=headers, json={"csv_text": csv_text})
    assert response.status_code == 422, response.text
    assert response.json()["detail"]["message"].startswith(says)


# ---- #6 Paging --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/policies/business-purpose/mappings", "/enforcement/events", "/ai-systems"])
def test_paging_past_the_caps_is_a_422_and_within_them_a_200(env, path: str) -> None:
    client = env["client"]
    headers = _owner(client)
    assert client.get(f"{path}?page=1&page_size={MAX_PAGE_SIZE + 1}", headers=headers).status_code == 422
    assert client.get(f"{path}?page=99999999999999999999", headers=headers).status_code == 422
    assert client.get(f"{path}?page=0", headers=headers).status_code == 422
    response = client.get(f"{path}?page=500&page_size=50", headers=headers)
    assert response.status_code == 200, response.text


# ---- #8 Guardian follow-ups are sent once ----------------------------------------------------------------------------


def test_guardian_follow_ups_are_not_sent_again_when_the_task_runs_twice(env, monkeypatch) -> None:
    from app.services import guardian_action_delivery as delivery
    from app.services import mailer

    sent: list[list[str]] = []
    monkeypatch.setattr(mailer, "send_mail", lambda recipients, **_: sent.append(list(recipients)) or {"accepted": recipients})
    items = [{"kind": "notify", "channel": "email", "guardian_id": "g1", "decision": "block"}]
    with env["SessionLocal"]() as db:
        first = delivery.deliver(db, tenant_id="t1", event_id="event-1", ai_system_id=None, final_decision="block", items=items)
        second = delivery.deliver(db, tenant_id="t1", event_id="event-1", ai_system_id=None, final_decision="block", items=items)
        assert first[0]["status"] == "delivered" and second[0].get("repeat") is True
        assert len(sent) == 1
        assert len(db.scalars(select(AuditLog).where(AuditLog.action == "guardian.action.delivered")).all()) == 1


# ---- #9 The user registry survives two first actions at once ---------------------------------------------------------


def test_a_lost_insert_race_on_the_user_registry_updates_the_winner(env) -> None:
    from app.db.models.activity_audit import UserRegistry
    from app.services.activity_audit_service import _upsert_user_registry

    now = datetime.now(timezone.utc)
    with env["SessionLocal"]() as winner:
        winner.add(UserRegistry(tenant_id="t1", user_id="u1", display_name="", email="", status="active", risk_score=0.2,
                                violation_count=1, deployment_surfaces=[], first_seen_at=now, last_seen_at=now))
        winner.commit()

    with env["SessionLocal"]() as db:
        real_scalar = db.scalar
        calls = {"n": 0}

        def scalar(statement, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return None  # the first look happened before the other request's insert
            return real_scalar(statement, *args, **kwargs)

        db.scalar = scalar  # type: ignore[method-assign]
        registry = _upsert_user_registry(db, tenant_id="t1", user_id="u1", deployment_surface="browser", risk_score=0.5,
                                         violation_increment=2, timestamp=now)
        db.commit()
        assert registry.violation_count == 3
    with env["SessionLocal"]() as db:
        rows = db.scalars(select(UserRegistry).where(UserRegistry.user_id == "u1")).all()
        assert len(rows) == 1 and rows[0].violation_count == 3


# ---- #7 One tenant's failure does not stop the daily snapshot pack ---------------------------------------------------


def test_the_daily_snapshot_pack_goes_on_past_a_failing_tenant(env, monkeypatch) -> None:
    from app.db.models.tenant import Tenant
    from app.jobs import auditor_jobs

    with env["SessionLocal"]() as db:
        db.add_all([Tenant(id="t-bad", name="Bad", slug="bad"), Tenant(id="t-good", name="Good", slug="good")])
        db.commit()
    monkeypatch.setattr(auditor_jobs, "SessionLocal", env["SessionLocal"])
    monkeypatch.setattr(auditor_jobs, "tracked_scheduled_job", lambda *a, **k: __import__("contextlib").nullcontext())

    def export(tenant_id: str, ai_system_id: str | None = None) -> dict:
        if tenant_id == "t-bad":
            raise RuntimeError("storage unavailable")
        return {"snapshot_id": f"snap-{tenant_id}"}

    monkeypatch.setattr(auditor_jobs, "export_audit_snapshot", export)
    result = auditor_jobs.run_daily_snapshot_pack()
    assert result["tenants_failed"] == 1
    assert {row["tenant_id"]: row["snapshot_id"] for row in result["results"]} == {"t-bad": None, "t-good": "snap-t-good"}


def test_an_approval_scan_with_a_malformed_canonical_action_is_a_422(env) -> None:
    client = env["client"]
    headers = _owner(client)
    for action in ({"arguments": "x" * 300}, {"arguments": {}, "action_id": "a" * 300}):
        response = client.post("/policies/approvals/scan", headers=headers, json={"chain_id": "chain-1", "canonical_action": action})
        assert response.status_code == 422, response.text
