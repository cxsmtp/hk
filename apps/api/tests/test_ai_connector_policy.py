"""AI connector connections (app/services/ai_connector_policy_service.py, app/services/ai_connector_catalogue.py): the
allow / warn / block policy per data source and AI app (default warn), edited at /ai-connector-policy and audit-logged,
synced to the extension with the versioned connector catalogue, and the extension's ``ai_connector_connect_attempt``
telemetry stored as a signal, a finding with the revoke link, an activity event and a QuickScan check."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.activity_audit import AIAction
from app.db.models.audit import AuditLog
from app.db.models.finding import Finding
from app.db.models.monitoring import MonitoringSignal
from app.db.session import Base, get_db
from app.main import app
from app.services import ai_connector_catalogue, ai_connector_policy_service as svc
from app.services import quickscan_service as qs

PASSWORD = "Password123!"
EXTENSION_CATALOGUE = Path(__file__).resolve().parents[3] / "extension" / "src" / "catalogue" / "connector-catalogue.default.json"
CONSENT_URL = (
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=123-abc.apps.googleusercontent.com"
    "&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fcb&scope=openid%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly"
    "&state=SECRET_STATE&code_challenge=CHALLENGE&login_hint=alex%40example.com"
)


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'connectors.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield {"client": client, "db": factory}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Connector Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def _attempt(client: TestClient, headers: dict[str, str], **overrides) -> dict:
    event = {
        "event_type": "ai_connector_connect_attempt",
        "domain": "chatgpt.com",
        "url": CONSENT_URL,
        "action_taken": "block:ai_connector",
        "connector_source": "google_drive",
        "connector_ai_app": "chatgpt",
        "connector_provider": "google",
        "connector_decision": "block",
        "connector_matched_by": "redirect_uri",
        "connector_redirect_host": "chatgpt.com",
        "endpoint_id": "laptop-7",
        "extension_version": "1.2.3",
        **overrides,
    }
    response = client.post("/telemetry/browser", headers=headers, json=event)
    assert response.status_code == 200, response.text
    return response.json()


# --- Catalogue -------------------------------------------------------------------------------------------------------


def test_the_server_catalogue_is_valid_and_is_the_extensions_built_in_one() -> None:
    payload = ai_connector_catalogue.catalogue_payload()
    catalogue = payload["connector_catalogue"]
    assert ai_connector_catalogue.catalogue_problems(catalogue) == []
    assert {p["id"] for p in catalogue["providers"]} >= {"google", "microsoft", "github", "slack", "dropbox", "box", "notion"}
    assert {a["id"] for a in catalogue["ai_apps"]} >= {"chatgpt", "claude", "gemini", "microsoft_copilot"}
    built_in = json.loads(EXTENSION_CATALOGUE.read_text())
    assert built_in == {"version": payload["connector_catalogue_version"], **catalogue}


def test_a_bad_catalogue_entry_is_reported() -> None:
    bad = {"id": "evil", "name": "Evil", "hosts": ["*"], "authorize_paths": ["no-slash"], "source": "other"}
    assert ai_connector_catalogue.provider_problems(bad)
    assert ai_connector_catalogue.ai_app_problems({"id": "x", "name": "", "redirect_hosts": [], "client_ids": [], "site_hosts": [], "connector_ui_selectors": ["a{}"]})


# --- Policy ----------------------------------------------------------------------------------------------------------


def test_the_policy_defaults_to_warn_and_is_synced_with_the_catalogue(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-default@example.com")
    view = client.get("/ai-connector-policy", headers=headers).json()
    assert view["policy"]["enabled"] is True
    assert view["policy"]["default_action"] == "warn"
    assert view["policy"]["source_actions"] == {} and view["policy"]["app_actions"] == {}
    assert view["actions"] == ["allow", "warn", "block"]
    sources = {item["id"]: item for item in view["data_sources"]}
    assert set(sources) == {"google_drive", "gmail", "onedrive_sharepoint", "outlook", "github", "slack", "dropbox", "box", "notion", "other"}
    assert sources["google_drive"]["revoke"]["href"] == "/integrations#agent-access"
    assert sources["outlook"]["revoke"]["href"] == "/integrations/microsoft-365"

    sync = client.get("/extension/policy-sync", headers=headers).json()
    assert sync["ai_connector_policy"] == {"enabled": True, "default_action": "warn", "source_actions": {}, "app_actions": {}}
    assert sync["connector_catalogue_version"] == ai_connector_catalogue.CONNECTOR_CATALOGUE_VERSION
    assert sync["connector_catalogue"]["providers"]

    public = client.get("/downloads/extension-catalogue").json()
    assert public["connector_catalogue_version"] == ai_connector_catalogue.CONNECTOR_CATALOGUE_VERSION
    assert public["connector_catalogue"] == sync["connector_catalogue"]


def test_saving_the_policy_syncs_it_and_is_audit_logged(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-save@example.com")
    body = {
        "enabled": True,
        "default_action": "warn",
        "source_actions": {"google_drive": "block", "gmail": "block", "github": "allow"},
        "app_actions": {"microsoft_copilot": {"onedrive_sharepoint": "allow"}},
    }
    saved = client.put("/ai-connector-policy", headers=headers, json=body)
    assert saved.status_code == 200, saved.text
    policy = saved.json()["policy"]
    assert policy["source_actions"] == body["source_actions"]
    assert policy["app_actions"] == body["app_actions"]
    assert policy["updated_by_email"] == "connector-save@example.com"

    sync = client.get("/extension/policy-sync", headers=headers).json()["ai_connector_policy"]
    assert sync == {k: body[k] for k in ("enabled", "default_action", "source_actions", "app_actions")}

    with env["db"]() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "policy.ai_connector_policy_updated")).all()
        assert len(audit) == 1
        assert audit[0].resource_type == "tenant_ai_connector_policy"
        assert audit[0].payload["source_actions"]["google_drive"] == "block"
        assert set(audit[0].payload["changed"]) == {"source_actions", "app_actions"}


def test_the_policy_refuses_unknown_sources_apps_and_actions(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-bad@example.com")
    for body in (
        {"default_action": "maybe"},
        {"source_actions": {"floppy_disk": "block"}},
        {"app_actions": {"not_an_app": {"gmail": "block"}}},
        {"source_actions": {"gmail": "deny"}},
        {"extra": True},
    ):
        assert client.put("/ai-connector-policy", headers=headers, json=body).status_code == 422, body
    with env["db"]() as db:
        assert db.scalars(select(AuditLog).where(AuditLog.action == "policy.ai_connector_policy_updated")).first() is None


def test_resolve_action_prefers_the_app_rule_then_the_source_rule_then_the_default() -> None:
    policy = {
        "enabled": True,
        "default_action": "warn",
        "source_actions": {"google_drive": "block"},
        "app_actions": {"gemini": {"google_drive": "allow"}},
    }
    assert svc.resolve_action(policy, source="google_drive", ai_app="gemini") == "allow"
    assert svc.resolve_action(policy, source="google_drive", ai_app="chatgpt") == "block"
    assert svc.resolve_action(policy, source="gmail", ai_app="chatgpt") == "warn"
    assert svc.resolve_action({**policy, "enabled": False}, source="google_drive", ai_app="chatgpt") == "allow"


# --- Telemetry -------------------------------------------------------------------------------------------------------


def test_strip_query_values_keeps_only_parameter_names() -> None:
    assert svc.strip_query_values(CONSENT_URL) == (
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=&redirect_uri=&scope=&state=&code_challenge=&login_hint="
    )
    assert svc.strip_query_values("https://slack.com/oauth/v2/authorize#token=abc") == "https://slack.com/oauth/v2/authorize"
    assert svc.strip_query_values("javascript:alert(1)") == ""
    assert svc.strip_query_values(None) == ""


def test_a_blocked_attempt_is_a_signal_a_finding_and_an_activity_event_without_query_values(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-telemetry@example.com")
    result = _attempt(client, headers)
    assert result["status"] == "ok"
    assert result["finding_id"]

    with env["db"]() as db:
        signal = db.get(MonitoringSignal, result["monitoring_signal_id"])
        assert signal.signal_type == "browser.ai_connector_connect_attempt"
        assert signal.severity == "med"
        payload = signal.payload
        assert payload["url"] == "https://accounts.google.com/o/oauth2/v2/auth?client_id=&redirect_uri=&scope=&state=&code_challenge=&login_hint="
        assert payload["connector_source"] == "google_drive" and payload["connector_ai_app"] == "chatgpt"
        assert payload["title"] == "Connecting Google Drive to ChatGPT was blocked"
        assert payload["revoke_href"] == "/integrations#agent-access"
        stored = json.dumps(payload) + json.dumps(db.get(Finding, result["finding_id"]).recommended_action)
        for secret in ("SECRET_STATE", "CHALLENGE", "alex", "123-abc", "drive.readonly"):
            assert secret not in stored

        finding = db.get(Finding, result["finding_id"])
        assert finding.finding_type == "AI_CONNECTOR_CONNECT_ATTEMPT"
        assert finding.risk_category == "ai_connector"
        assert finding.decision == "block"
        assert "/integrations#agent-access" in finding.recommended_action

        audit = db.get(AuditLog, result["audit_log_id"])
        assert audit.action == "telemetry.browser.ingest"
        assert audit.payload["event_type"] == "ai_connector_connect_attempt"

        actions = db.scalars(select(AIAction).where(AIAction.action_type == "connector_connect")).all()
        assert len(actions) == 1
        assert actions[0].enforcement_action in {"blocked", "block"}

    attempts = client.get("/ai-connector-policy/attempts", headers=headers).json()["attempts"]
    assert [a["decision"] for a in attempts] == ["block"]
    assert attempts[0]["revoke_href"] == "/integrations#agent-access"


def test_a_connection_that_went_ahead_is_a_high_finding_and_odd_values_are_not_stored(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-continued@example.com")
    result = _attempt(
        client,
        headers,
        connector_decision="warn_continued",
        connector_source="onedrive_sharepoint",
        connector_ai_app="<script>",
        connector_redirect_host="not a host",
        connector_matched_by="guess",
        url="https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&code=AUTH_CODE",
    )
    with env["db"]() as db:
        signal = db.get(MonitoringSignal, result["monitoring_signal_id"])
        assert signal.severity == "high"
        assert signal.payload["connector_ai_app"] == "unknown"
        assert signal.payload["connector_redirect_host"] == ""
        assert signal.payload["connector_matched_by"] == "redirect_uri"
        assert "AUTH_CODE" not in json.dumps(signal.payload)
        assert signal.payload["revoke_href"] == "/integrations/microsoft-365"
        finding = db.get(Finding, result["finding_id"])
        assert finding.finding_type == "AI_CONNECTOR_CONNECTED"
        assert finding.severity == "high"


# --- QuickScan -------------------------------------------------------------------------------------------------------


def test_quickscan_reports_connections_that_went_ahead_with_the_revoke_link(env) -> None:
    client = env["client"]
    headers = _owner(client, "connector-scan@example.com")
    tenant_id = headers["X-Tenant-ID"]

    with env["db"]() as db:
        assert qs.check_agent_connectors(qs.ScanContext(db, tenant_id))["status"] == "not_checked"

    _attempt(client, headers)
    with env["db"]() as db:
        result = qs.check_agent_connectors(qs.ScanContext(db, tenant_id))
        assert result["status"] == "warn"
        assert result["items"][0]["aiApp"] == "ChatGPT" and result["items"][0]["blocked"] == 1

    _attempt(client, headers, connector_decision="allow", connector_source="gmail")
    with env["db"]() as db:
        result = qs.check_agent_connectors(qs.ScanContext(db, tenant_id))
        assert result["status"] == "fail"
        assert result["evidence"] == {"connected": 1, "stopped": 1, "pairs": 2}
        assert result["items"][0]["dataSource"] == "Gmail" and result["items"][0]["connected"] == 1
        assert result["remediation"]["href"] == "/integrations#agent-access"
        assert result["fixes"] == [{"action": "open_revoke", "target": "connectors", "label": "Review connected AI apps"}]
