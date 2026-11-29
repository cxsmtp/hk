"""An extension that stops sending heartbeats (every 2 minutes) is "stale / not reporting" after 3 missed ones, and an
extension that is installed but not signed in is "protection inactive": neither is shown as covered."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.monitoring import MonitoringSignal
from app.db.session import Base, get_db
from app.main import app
from app.services.extension_health import (
    EXTENSION_STALE_AFTER_SECONDS,
    apply_extension_reporting_state,
    browser_extension_reporting_state,
    heartbeat_freshness,
)


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'heartbeat.sqlite3'}", connect_args={"check_same_thread": False})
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
        yield {"client": client, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> tuple[dict[str, str], str]:
    response = client.post("/auth/register", json={"email": email, "password": "Password123!", "full_name": "Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    tenant_id = body["tenants"][0]["id"]
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": tenant_id}, tenant_id


def _heartbeat(client: TestClient, headers: dict[str, str], **extra) -> None:
    response = client.post(
        "/extension/status",
        headers=headers,
        json={
            "extension_id": "hawk-ext",
            "extension_version": "0.1.9",
            "browser": "chrome",
            "endpoint_id": "endpoint-1",
            "hostname": "laptop-1",
            "healthy": True,
            "status": "ok",
            "last_sync_at": datetime.now(timezone.utc).isoformat(),
            "platform_mode": "enforce",
            **extra,
        },
    )
    assert response.status_code == 200, response.text


def _age_heartbeats(session_local, tenant_id: str, seconds: int) -> None:
    with session_local() as db:
        for row in db.scalars(
            select(MonitoringSignal).where(
                MonitoringSignal.tenant_id == tenant_id,
                MonitoringSignal.signal_type == "browser.extension_health_status",
            )
        ).all():
            row.created_at = datetime.now(timezone.utc) - timedelta(seconds=seconds)
        db.commit()


def test_heartbeat_freshness_marks_three_missed_heartbeats_stale() -> None:
    now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    assert heartbeat_freshness(now - timedelta(minutes=2), now=now)["reporting_state"] == "reporting"
    assert heartbeat_freshness(now - timedelta(minutes=5), now=now)["stale"] is False
    stale = heartbeat_freshness(now - timedelta(seconds=EXTENSION_STALE_AFTER_SECONDS + 1), now=now)
    assert stale["stale"] is True and stale["reporting_state"] == "stale"
    assert EXTENSION_STALE_AFTER_SECONDS >= 6 * 60
    assert heartbeat_freshness(None, now=now)["reporting_state"] == "never_reported"


def test_fresh_heartbeat_is_healthy_and_covered(test_env) -> None:
    headers, _tenant = _owner(test_env["client"], "fresh-heartbeat@example.com")
    _heartbeat(test_env["client"], headers)
    body = test_env["client"].get("/extension/health", headers=headers).json()
    assert body["status"] == "healthy"
    assert body["reporting_state"] == "reporting"
    assert body["covered"] is True
    assert body["instances"][0]["stale"] is False


def test_missed_heartbeats_make_the_extension_stale_and_not_covered(test_env) -> None:
    client = test_env["client"]
    headers, tenant_id = _owner(client, "stale-heartbeat@example.com")
    _heartbeat(client, headers)
    _age_heartbeats(test_env["SessionLocal"], tenant_id, 10 * 60)

    body = client.get("/extension/health", headers=headers).json()
    assert body["status"] == "stale"
    assert body["reporting_state"] == "stale"
    assert body["covered"] is False
    assert body["instances"][0]["stale"] is True
    assert body["instances"][0]["reporting_state"] == "stale"
    assert body["limitations"][0] == "extension_not_reporting_missed_3_heartbeats"

    with test_env["SessionLocal"]() as db:
        state = browser_extension_reporting_state(db, tenant_id=tenant_id)
    assert state["state"] == "stale" and state["covered"] is False

    dashboard = client.get("/dashboard/command-center", headers=headers, params={"time_window_hours": 168, "force_refresh": True})
    assert dashboard.status_code == 200, dashboard.text
    summary = dashboard.json().get("surface_coverage_summary") or {}
    assert summary.get("browser_extension_reporting", {}).get("state") == "stale"
    browser_rows = [row for row in summary.get("surface_rows") or [] if row.get("id") == "browser"]
    assert browser_rows and browser_rows[0]["status"] == "not_reporting"
    assert browser_rows[0]["covered"] is False


def test_signed_out_extension_reports_protection_inactive(test_env) -> None:
    client = test_env["client"]
    headers, _tenant = _owner(client, "inactive-heartbeat@example.com")
    _heartbeat(
        client,
        headers,
        healthy=False,
        status="protection_inactive",
        protection_active=False,
        protection_inactive_reason="no_policy",
    )
    body = client.get("/extension/health", headers=headers).json()
    assert body["status"] == "protection_inactive"
    assert body["covered"] is False
    assert body["instances"][0]["protection_active"] is False
    assert body["instances"][0]["protection_inactive_reason"] == "no_policy"


def test_apply_reporting_state_marks_browser_row_not_covered() -> None:
    summary = {"surface_rows": [{"id": "browser", "status": "active_inline"}, {"id": "mcp", "status": "not_seen"}]}
    out = apply_extension_reporting_state(summary, {"state": "stale"})
    assert out["surface_rows"][0]["status"] == "not_reporting"
    assert out["surface_rows"][0]["covered"] is False
    assert out["surface_rows"][1]["status"] == "not_seen"
    fresh = apply_extension_reporting_state({"surface_rows": [{"id": "browser", "status": "active_inline"}]}, {"state": "reporting"})
    assert fresh["surface_rows"][0]["status"] == "active_inline"
