"""Agent access & permission controls for Google Drive and Zoho WorkDrive (Pillar 3), with every provider call mocked
(httpx.MockTransport; no network): paging, retries, AI classification, risk, revoke dry run vs execute, audit entries,
tenant isolation, and secrets never returned or logged.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.security import get_password_hash
from app.db.models.agent_access import AgentAccessAction, AgentAccessGrant
from app.db.models.audit import AuditLog
from app.db.models.drive_agent_access import DriveAgentAccessConnection
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import connector_activity
from app.services import drive_agent_access_connections as connections
from app.services import google_drive_agent_access_service as gdrive
from app.services import zoho_workdrive_service as zoho
from app.services.agent_access_http import ProviderHttpError, RetryingHttpClient, RetryPolicy
from app.services.auth_service import issue_tokens
from app.services.google_workspace_integration_service import (
    GOOGLE_DRIVE_AGENT_ACCESS_SCOPES,
    GoogleWorkspaceDirectoryClient,
    parse_service_account_key,
)

G = "https://www.googleapis.com/auth/"
CHATGPT = "111-chatgpt.apps.googleusercontent.com"
ACME = "222-acmesign.apps.googleusercontent.com"
ZOOM = "333-zoom.apps.googleusercontent.com"
ANON = "444-anon.apps.googleusercontent.com"
ZOHO_SECRET = "fake-zoho-client-secret-0000"
ZOHO_REFRESH = "1000.fake-refresh-token.0000"


@pytest.fixture(scope="module")
def private_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


@pytest.fixture()
def sa_json(private_key_pem) -> str:
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "hawk-test",
            "private_key_id": "fakekeyid",
            "private_key": private_key_pem,
            "client_email": "hawk-reader@hawk-test.iam.gserviceaccount.com",
            "client_id": "109876543210987654321",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )


class FakeGoogle:
    """A Google Workspace domain: three users on two pages, their tokens, token reports, tokens.delete."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.deleted: list[tuple[str, str]] = []
        self.flaky_left = 1
        self.reports_status = 200
        self.tokens_status = 200
        self.assertions: list[dict] = []
        now = datetime.now(timezone.utc)
        self.recent = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        self.old = (now - timedelta(days=150)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.calls.append((request.method, url.path))
        if url.host == "oauth2.googleapis.com":
            form = parse_qs(request.content.decode())
            claims = jwt.decode(form["assertion"][0], options={"verify_signature": False})
            self.assertions.append(claims)
            return httpx.Response(200, json={"access_token": "fake-google-access", "expires_in": 3600})
        assert request.headers["Authorization"] == "Bearer fake-google-access"
        path = url.path
        if path == "/admin/directory/v1/users":
            if url.params.get("pageToken") == "p2":
                return httpx.Response(200, json={"users": [{"id": "u3", "primaryEmail": "carol@acme.test"}]})
            return httpx.Response(
                200,
                json={"users": [{"id": "u1", "primaryEmail": "alice@acme.test"}, {"id": "u2", "primaryEmail": "bob@acme.test"}], "nextPageToken": "p2"},
            )
        if path.endswith("/tokens") and request.method == "GET":
            user = path.split("/")[-2]
            if self.tokens_status != 200 and user != "u1":
                return httpx.Response(self.tokens_status, json={"error": {"code": self.tokens_status, "message": "Not Authorized"}})
            if user == "u3" and self.flaky_left:
                self.flaky_left -= 1
                return httpx.Response(503, json={"error": {"code": 503, "message": "backend"}})
            items = {
                "u1": [
                    {"clientId": CHATGPT, "displayText": "ChatGPT", "scopes": [f"{G}drive", "openid"], "anonymous": False},
                    {"clientId": ZOOM, "displayText": "Zoom", "scopes": [f"{G}calendar.readonly"]},
                ],
                "u2": [
                    {"clientId": CHATGPT, "displayText": "ChatGPT", "scopes": [f"{G}drive.readonly"]},
                    {"clientId": ACME, "displayText": "Acme Sign", "scopes": [f"{G}drive.file"]},
                ],
                "u3": [{"clientId": ANON, "displayText": "", "scopes": [f"{G}drive.metadata.readonly"], "anonymous": True}],
            }[user]
            return httpx.Response(200, json={"kind": "admin#directory#tokenList", "items": items})
        if "/tokens/" in path and request.method == "DELETE":
            parts = path.split("/")
            user, client_id = parts[-3], parts[-1]
            if user == "u2":
                return httpx.Response(404, json={"error": {"code": 404, "message": "Not found"}})
            self.deleted.append((user, client_id))
            return httpx.Response(204)
        if path == "/admin/reports/v1/activity/users/all/applications/token":
            if self.reports_status != 200:
                return httpx.Response(self.reports_status, json={"error": {"code": 403, "message": "Not authorized", "status": "PERMISSION_DENIED"}})
            if url.params.get("pageToken") == "r2":
                return httpx.Response(
                    200,
                    json={"items": [{"id": {"time": self.old}, "events": [{"name": "activity", "parameters": [{"name": "client_id", "value": ACME}]}]}]},
                )
            return httpx.Response(
                200,
                json={
                    "items": [
                        {"id": {"time": self.recent}, "events": [{"name": "activity", "parameters": [{"name": "client_id", "value": CHATGPT}, {"name": "app_name", "value": "ChatGPT"}]}]},
                        {"id": {"time": self.old}, "events": [{"name": "authorize", "parameters": [{"name": "client_id", "value": CHATGPT}]}]},
                    ],
                    "nextPageToken": "r2",
                },
            )
        return httpx.Response(404, json={"error": {"code": 404, "message": f"unexpected {path}"}})


class FakeZoho:
    def __init__(self, accounts_host: str = "accounts.zoho.eu", api_host: str = "www.zohoapis.eu") -> None:
        self.accounts_host = accounts_host
        self.api_host = api_host
        self.calls: list[tuple[str, str, dict]] = []
        self.revoked: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.calls.append((request.method, f"{url.host}{url.path}", dict(url.params)))
        if url.host == self.accounts_host:
            form = parse_qs(request.content.decode())
            if url.path == "/oauth/v2/token/revoke":
                self.revoked.append(form["token"][0])
                return httpx.Response(200, json={"status": "success"})
            assert form["client_secret"] == [ZOHO_SECRET]
            if form["grant_type"] == ["authorization_code"]:
                if form["code"] == ["1000.used-code"]:
                    return httpx.Response(200, json={"error": "invalid_code"})
                return httpx.Response(200, json={"access_token": "fake-zoho-access", "refresh_token": ZOHO_REFRESH, "api_domain": f"https://{self.api_host}", "expires_in": 3600})
            assert form["refresh_token"] == [ZOHO_REFRESH]
            return httpx.Response(200, json={"access_token": "fake-zoho-access", "api_domain": f"https://{self.api_host}", "expires_in": 3600})
        assert url.host == self.api_host, url.host
        assert request.headers["Authorization"] == "Zoho-oauthtoken fake-zoho-access"
        path = url.path.removeprefix("/workdrive/api/v1")
        offset = int(url.params.get("page[offset]", "0"))
        if path == "/users/me":
            return httpx.Response(200, json={"data": {"id": "zu1", "type": "users", "attributes": {"email_id": "admin@acme.test"}}})
        if path == "/users/zu1/teams":
            return httpx.Response(200, json={"data": [{"id": "team1", "type": "teams", "attributes": {"name": "Acme"}}]})
        if path == "/teams/team1/users":
            # 50 members on the first page, 3 on the second: paging by page[offset].
            count = 50 if offset == 0 else 3
            data = [{"id": f"m{offset + i}", "type": "users", "attributes": {"role_id": 3, "status": "ACTIVE"}} for i in range(count)]
            return httpx.Response(200, json={"data": data})
        if path == "/teams/team1/teamfolders":
            return httpx.Response(200, json={"data": [{"id": "tf1", "attributes": {"name": "Finance"}}, {"id": "tf2", "attributes": {"name": "Public"}}]})
        if path.endswith("/members"):
            return httpx.Response(200, json={"data": [{"id": "x1"}, {"id": "x2"}]})
        if path == "/teamfolders/tf1/links":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "lnk1", "attributes": {"file_name": "Payroll 2026.xlsx", "link": "https://workdrive.zohoexternal.eu/x", "role_id": 6, "allow_download": True, "is_password_protected": False, "is_expired": False, "created_by": "admin@acme.test"}},
                        {"id": "lnk2", "attributes": {"file_name": "Old.pdf", "is_expired": True}},
                    ]
                },
            )
        if path == "/teamfolders/tf2/links":
            return httpx.Response(403, json={"errors": [{"id": "F7003", "title": "Permission denied"}]})
        return httpx.Response(404, json={"errors": [{"id": "R404", "title": "not found"}]})


def _http_factory(fake_google: FakeGoogle, fake_zoho: FakeZoho):
    def make_http(source: str) -> RetryingHttpClient:
        handler = fake_google.handler if source == "google_workspace" else fake_zoho.handler
        return RetryingHttpClient(source=source, transport=httpx.MockTransport(handler), sleep=lambda _s: None, retry=RetryPolicy(max_retries=3, backoff_base=0.01))

    return make_http


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'agent-access.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(connector_activity, "record_call", lambda *a, **k: None)
    fake_google, fake_zoho = FakeGoogle(), FakeZoho()
    monkeypatch.setattr(connections, "make_http", _http_factory(fake_google, fake_zoho))

    def override_get_db():
        db = factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    headers: dict[str, dict[str, str]] = {}
    tenants: dict[str, str] = {}
    with factory() as db:
        for slug in ("acme", "globex"):
            tenant = Tenant(name=slug.title(), slug=slug, is_active=True)
            db.add(tenant)
            db.flush()
            tenants[slug] = tenant.id
            for role in ("admin", "viewer"):
                user = User(email=f"{role}@{slug}.test", full_name=role, hashed_password=get_password_hash("correct-Horse-2026"), is_active=True)
                db.add(user)
                db.flush()
                db.add(UserTenantRole(user_id=user.id, tenant_id=tenant.id, role=role))
                db.flush()
                tokens = issue_tokens(db, user=user, tenant_id=tenant.id, role=role)
                headers[f"{slug}:{role}"] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": tenant.id}
        db.commit()
    client = TestClient(app, raise_server_exceptions=True)
    try:
        yield {"client": client, "headers": headers, "factory": factory, "google": fake_google, "zoho": fake_zoho, "tenants": tenants}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _connect_google(env, sa_json, who="acme:admin"):
    response = env["client"].put(
        "/integrations/google-drive/agent-access/connection",
        headers=env["headers"][who],
        json={"admin_email": "Admin@Acme.test", "service_account_json": sa_json},
    )
    assert response.status_code == 200, response.text
    return response


# --- HTTP client: retry, backoff, paging -------------------------------------------------------------------------------


def test_retries_429_and_5xx_honouring_retry_after_then_succeeds():
    answers = iter([httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(503), httpx.Response(200, json={"ok": True})])
    slept: list[float] = []
    client = RetryingHttpClient(source="t", transport=httpx.MockTransport(lambda r: next(answers)), sleep=slept.append, retry=RetryPolicy(max_retries=4, backoff_base=0.5))
    assert client.json("GET", "https://example.test/x") == {"ok": True}
    assert slept[0] == 7.0 and 0.5 <= slept[1] <= 1.5


def test_gives_up_after_max_retries_and_does_not_retry_4xx():
    calls = {"n": 0}

    def always_502(request):
        calls["n"] += 1
        return httpx.Response(502)

    client = RetryingHttpClient(source="t", transport=httpx.MockTransport(always_502), sleep=lambda s: None, retry=RetryPolicy(max_retries=2))
    with pytest.raises(ProviderHttpError) as info:
        client.request("GET", "https://example.test/x")
    assert info.value.status == 502 and calls["n"] == 3

    calls["n"] = 0

    def forbidden(request):
        calls["n"] += 1
        return httpx.Response(403, json={"error": {"code": 403, "message": "Not Authorized to access this resource/api", "status": "PERMISSION_DENIED"}})

    client = RetryingHttpClient(source="t", transport=httpx.MockTransport(forbidden), sleep=lambda s: None)
    with pytest.raises(ProviderHttpError) as info:
        client.request("GET", "https://example.test/x")
    assert calls["n"] == 1 and info.value.status == 403 and "PERMISSION_DENIED" in str(info.value)


def test_transport_errors_are_retried():
    state = {"n": 0}

    def flaky(request):
        state["n"] += 1
        if state["n"] < 3:
            raise httpx.ConnectTimeout("timed out", request=request)
        return httpx.Response(200, json={})

    client = RetryingHttpClient(source="t", transport=httpx.MockTransport(flaky), sleep=lambda s: None)
    assert client.json("GET", "https://example.test/x") == {}
    assert state["n"] == 3


def test_google_users_are_paged_and_the_assertion_impersonates_the_admin(sa_json):
    fake = FakeGoogle()
    http = RetryingHttpClient(source="google_workspace", transport=httpx.MockTransport(fake.handler), sleep=lambda s: None)
    client = GoogleWorkspaceDirectoryClient(service_account=parse_service_account_key(sa_json), admin_email="admin@acme.test", http=http)
    assert [u["id"] for u in client.list_users()] == ["u1", "u2", "u3"]
    claims = fake.assertions[0]
    assert claims["sub"] == "admin@acme.test"
    assert claims["iss"] == "hawk-reader@hawk-test.iam.gserviceaccount.com"
    assert claims["scope"].split() == list(GOOGLE_DRIVE_AGENT_ACCESS_SCOPES)
    # The token is cached: one exchange for both pages.
    assert sum(1 for method, path in fake.calls if path == "/token") == 1


def test_least_privilege_scopes_are_exactly_the_three():
    assert GOOGLE_DRIVE_AGENT_ACCESS_SCOPES == (
        "https://www.googleapis.com/auth/admin.directory.user.readonly",
        "https://www.googleapis.com/auth/admin.directory.user.security",
        "https://www.googleapis.com/auth/admin.reports.audit.readonly",
    )


def test_service_account_key_errors_never_quote_the_key(private_key_pem):
    with pytest.raises(ValueError) as info:
        parse_service_account_key(json.dumps({"type": "authorized_user", "private_key": private_key_pem}))
    assert "PRIVATE KEY" not in str(info.value)
    with pytest.raises(ValueError):
        parse_service_account_key("{not json")
    with pytest.raises(ValueError):
        parse_service_account_key(json.dumps({"type": "service_account", "client_email": "a@b", "client_id": "1", "private_key": private_key_pem, "token_uri": "https://evil.test/token"}))


# --- Classification and risk -------------------------------------------------------------------------------------------


def test_ai_apps_come_from_the_catalogue():
    assert gdrive.classify_ai_app("ChatGPT")["is_ai"] is True
    assert gdrive.classify_ai_app("ChatGPT")["ai_app_id"] == "openai_chatgpt"
    assert gdrive.classify_ai_app("Acme Sign")["is_ai"] is False
    # The catalogue counts Slack's AI feature, not Slack itself, as AI (shared host).
    slack = gdrive.classify_ai_app("Slack")
    assert slack["is_ai"] is False
    assert gdrive.classify_ai_app("Slack AI")["catalog_match"] is True
    assert gdrive.classify_ai_app("")["is_ai"] is False


def test_scope_breadth_and_drive_detection():
    assert gdrive.is_drive_scope(f"{G}drive.file") and gdrive.is_drive_scope("drive")
    assert not gdrive.is_drive_scope(f"{G}calendar")
    assert gdrive.is_drive_scope(f"{G}spreadsheets")
    assert gdrive.broadest_breadth([f"{G}drive.file", f"{G}drive"]) == "full"
    assert gdrive.broadest_breadth([f"{G}drive.file"]) == "app_files"


def test_risk_full_scope_ai_many_users_outranks_drive_file():
    now = datetime.now(timezone.utc)
    high, reasons = gdrive.score_grant(scopes=[f"{G}drive"], user_count=60, is_ai=True, anonymous=False, display_name="ChatGPT", last_used_at=now, activity_known=True, now=now)
    low, _ = gdrive.score_grant(scopes=[f"{G}drive.file"], user_count=1, is_ai=False, anonymous=False, display_name="Acme", last_used_at=now, activity_known=True, now=now)
    assert high == 80 and gdrive.risk_level(high) == "critical"
    assert {r["code"] for r in reasons} == {"scope_full", "many_users", "ai_app"}
    assert low == 5 and gdrive.risk_level(low) == "low"
    unused, reasons = gdrive.score_grant(scopes=[f"{G}drive.file"], user_count=1, is_ai=False, anonymous=True, display_name="", last_used_at=now - timedelta(days=120), activity_known=True, now=now)
    assert {"unverified_app", "unknown_app", "unused"} <= {r["code"] for r in reasons}
    # Without the reports, "unused" is never claimed.
    _, reasons = gdrive.score_grant(scopes=[f"{G}drive.file"], user_count=1, is_ai=False, anonymous=False, display_name="A", last_used_at=None, activity_known=False)
    assert "unused" not in {r["code"] for r in reasons}


# --- Google Drive over the API ----------------------------------------------------------------------------------------


def test_connect_sync_and_inventory(env, sa_json):
    view = _connect_google(env, sa_json).json()
    assert view["settings"]["admin_email"] == "admin@acme.test"
    assert view["settings"]["service_account_client_id"] == "109876543210987654321"
    client, h = env["client"], env["headers"]["acme:admin"]
    summary = client.post("/integrations/google-drive/agent-access/sync", headers=h).json()
    assert summary["users_scanned"] == 3 and summary["apps_with_drive_access"] == 3 and summary["status"] == "ok"
    assert summary["ai_apps"] == 1
    items = client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"]
    by_id = {item["principal_id"]: item for item in items}
    assert ZOOM not in by_id  # calendar only: no Drive access
    chatgpt = by_id[CHATGPT]
    assert chatgpt["is_ai"] and chatgpt["ai_app_id"] == "openai_chatgpt"
    assert chatgpt["user_count"] == 2 and chatgpt["scope_breadth"] == "full"
    assert {u["email"] for u in chatgpt["consented_by"]} == {"alice@acme.test", "bob@acme.test"}
    assert items[0]["principal_id"] == CHATGPT  # sorted by risk
    assert "unused" in {r["code"] for r in by_id[ACME]["risk_reasons"]}  # last activity 150 days ago
    assert "unverified_app" in {r["code"] for r in by_id[ANON]["risk_reasons"]}
    assert "unused" not in {r["code"] for r in chatgpt["risk_reasons"]}
    # u3's tokens answered 503 once and were retried.
    assert env["google"].calls.count(("GET", "/admin/directory/v1/users/u3/tokens")) == 2
    conn = client.get("/integrations/google-drive/agent-access/connection", headers=h).json()
    assert conn["last_sync_status"] == "ok" and conn["inventory"]["apps_with_drive_access"] == 3


def test_sync_without_reports_is_partial_and_claims_no_unused(env, sa_json):
    _connect_google(env, sa_json)
    env["google"].reports_status = 403
    client, h = env["client"], env["headers"]["acme:admin"]
    summary = client.post("/integrations/google-drive/agent-access/sync", headers=h).json()
    assert summary["status"] == "partial" and summary["activity_available"] is False
    items = client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"]
    assert all("unused" not in {r["code"] for r in item["risk_reasons"]} for item in items)


def test_a_partial_token_read_never_marks_unseen_apps_revoked(env, sa_json):
    _connect_google(env, sa_json)
    client, h = env["client"], env["headers"]["acme:admin"]
    client.post("/integrations/google-drive/agent-access/sync", headers=h)
    env["google"].tokens_status = 500  # u2 and u3 now fail (after retries); u1 still answers
    summary = client.post("/integrations/google-drive/agent-access/sync", headers=h).json()
    assert summary["status"] == "partial" and summary["token_errors"] == 2
    ids = {i["principal_id"] for i in client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"]}
    assert {ACME, ANON} <= ids  # only u2 / u3 hold them: unseen this time, not revoked


def test_connection_test_reports_each_scope(env, sa_json):
    _connect_google(env, sa_json)
    result = env["client"].post("/integrations/google-drive/agent-access/connection/test", headers=env["headers"]["acme:admin"]).json()
    assert result["ok"] is True
    assert len(result["checks"]) == 4


def _synced_chatgpt(env, sa_json):
    _connect_google(env, sa_json)
    client, h = env["client"], env["headers"]["acme:admin"]
    client.post("/integrations/google-drive/agent-access/sync", headers=h)
    grant = next(i for i in client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"] if i["principal_id"] == CHATGPT)
    return client, h, grant, f"/integrations/google-drive/agent-access/grants/{grant['id']}/revoke"


def test_revoke_preview_changes_nothing_and_is_recorded_and_audited(env, sa_json):
    client, h, grant, url = _synced_chatgpt(env, sa_json)
    assert grant["provider"] == "google_workspace" and grant["available_actions"] == ["revoke_oauth_token"]
    preview = client.post(f"{url}/preview", headers=h, json={}).json()
    assert preview["dry_run"] is True and preview["executed"] is False and preview["preview_id"]
    assert {t["user_id"] for t in preview["targets"]} == {"u1", "u2"}
    assert preview["operations"][0]["method"] == "DELETE" and preview["expires_at"]
    assert env["google"].deleted == [] and not any(m == "DELETE" for m, _ in env["google"].calls)
    with env["factory"]() as db:
        audits = [row.action for row in db.scalars(select(AuditLog).where(AuditLog.tenant_id == env["tenants"]["acme"])).all()]
        recorded = db.scalars(select(AgentAccessAction)).all()
    assert "integrations.google_workspace.agent_access.revoke_previewed" in audits
    assert "integrations.google_workspace.agent_access.revoke_oauth_token" not in audits
    assert [(a.mode, a.status, a.provider) for a in recorded] == [("preview", "previewed", "google_workspace")]
    actions = client.get("/integrations/google-drive/agent-access/actions", headers=h).json()["items"]
    assert actions[0]["id"] == preview["preview_id"]


def test_revoke_executes_only_with_confirm_and_a_fresh_unused_preview(env, sa_json):
    client, h, grant, url = _synced_chatgpt(env, sa_json)
    one = client.post(f"{url}/preview", headers=h, json={"user_ids": ["u1"]}).json()
    assert client.post(f"{url}/execute", headers=h, json={"preview_id": one["preview_id"], "confirm": False}).status_code == 400
    assert client.post(f"{url}/execute", headers=h, json={"preview_id": "nope", "confirm": True}).status_code == 409
    assert env["google"].deleted == []

    done = client.post(f"{url}/execute", headers=h, json={"preview_id": one["preview_id"], "confirm": True}).json()
    assert done["executed"] and done["status"] == "succeeded" and env["google"].deleted == [("u1", CHATGPT)] and done["remaining_users"] == 1
    again = client.post(f"{url}/execute", headers=h, json={"preview_id": one["preview_id"], "confirm": True})
    assert again.status_code == 409 and "already used" in again.text

    rest = client.post(f"{url}/preview", headers=h, json={}).json()
    with env["factory"]() as db:  # make the preview 16 minutes old
        row = db.get(AgentAccessAction, rest["preview_id"])
        row.created_at = datetime.now(timezone.utc) - timedelta(minutes=16)
        db.commit()
    expired = client.post(f"{url}/execute", headers=h, json={"preview_id": rest["preview_id"], "confirm": True})
    assert expired.status_code == 409 and "expired" in expired.text

    rest = client.post(f"{url}/preview", headers=h, json={}).json()
    assert [t["user_id"] for t in rest["targets"]] == ["u2"]
    final = client.post(f"{url}/execute", headers=h, json={"preview_id": rest["preview_id"], "confirm": True}).json()
    assert final["results"] == [{"user_id": "u2", "email": "bob@acme.test", "outcome": "already_gone"}]
    with env["factory"]() as db:
        row = db.get(AgentAccessGrant, grant["id"])
        assert row.status == "revoked" and row.revoked_at is not None and row.consented_by == []
        audits = db.scalars(select(AuditLog).where(AuditLog.action == "integrations.google_workspace.agent_access.revoke_oauth_token")).all()
        executions = db.scalars(select(AgentAccessAction).where(AgentAccessAction.mode == "execute")).all()
    assert len(audits) == 2 and all(a.tenant_id == env["tenants"]["acme"] for a in audits)
    assert audits[0].payload["client_id"] == CHATGPT
    assert {e.preview_id for e in executions} == {one["preview_id"], rest["preview_id"]}
    remaining = client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"]
    assert CHATGPT not in {i["principal_id"] for i in remaining}
    assert client.post(f"{url}/preview", headers=h, json={}).status_code == 409  # revoked: nothing to preview


def test_a_preview_of_one_grant_cannot_execute_another(env, sa_json):
    client, h, grant, url = _synced_chatgpt(env, sa_json)
    other = next(i for i in client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"] if i["principal_id"] == ACME)
    preview = client.post(f"/integrations/google-drive/agent-access/grants/{other['id']}/revoke/preview", headers=h, json={}).json()
    assert client.post(f"{url}/execute", headers=h, json={"preview_id": preview["preview_id"], "confirm": True}).status_code == 409
    assert env["google"].deleted == []


def test_block_steps_say_the_api_cannot_block(env, sa_json):
    _connect_google(env, sa_json)
    client, h = env["client"], env["headers"]["acme:admin"]
    client.post("/integrations/google-drive/agent-access/sync", headers=h)
    grant = client.get("/integrations/google-drive/agent-access/grants", headers=h).json()["items"][0]
    steps = client.get(f"/integrations/google-drive/agent-access/grants/{grant['id']}/block-steps", headers=h).json()
    assert steps["api_supported"] is False
    assert any(grant["principal_id"] in step for step in steps["steps"])


def test_tenant_isolation(env, sa_json):
    _connect_google(env, sa_json)
    client, h = env["client"], env["headers"]
    client.post("/integrations/google-drive/agent-access/sync", headers=h["acme:admin"])
    grant = client.get("/integrations/google-drive/agent-access/grants", headers=h["acme:admin"]).json()["items"][0]
    assert client.get("/integrations/google-drive/agent-access/grants", headers=h["globex:admin"]).json()["items"] == []
    assert client.get("/integrations/google-drive/agent-access/connection", headers=h["globex:admin"]).json() == {"provider": "google_workspace", "connected": False}
    assert client.post(f"/integrations/google-drive/agent-access/grants/{grant['id']}/revoke/preview", headers=h["globex:admin"], json={}).status_code == 404
    assert client.get("/integrations/google-drive/agent-access/actions", headers=h["globex:admin"]).json()["items"] == []
    assert client.get(f"/integrations/google-drive/agent-access/grants/{grant['id']}/block-steps", headers=h["globex:admin"]).status_code == 404
    assert client.post("/integrations/google-drive/agent-access/sync", headers=h["globex:admin"]).status_code == 404


def test_viewers_read_but_cannot_connect_sync_or_revoke(env, sa_json):
    client, h = env["client"], env["headers"]["acme:viewer"]
    assert client.get("/integrations/google-drive/agent-access/grants", headers=h).status_code == 200
    assert client.get("/integrations/google-drive/agent-access/setup", headers=h).status_code == 200
    assert client.put("/integrations/google-drive/agent-access/connection", headers=h, json={"admin_email": "a@acme.test", "service_account_json": sa_json}).status_code == 403
    assert client.post("/integrations/google-drive/agent-access/sync", headers=h).status_code == 403
    assert client.post("/integrations/google-drive/agent-access/grants/x/revoke/preview", headers=h, json={}).status_code == 403
    assert client.post("/integrations/google-drive/agent-access/grants/x/revoke/execute", headers=h, json={"preview_id": "x", "confirm": True}).status_code == 403
    assert client.delete("/integrations/zoho-workdrive/agent-access/connection", headers=h).status_code == 403


def test_secrets_are_never_returned_stored_in_clear_or_logged(env, sa_json, private_key_pem, caplog):
    caplog.set_level(logging.DEBUG)
    client, h = env["client"], env["headers"]["acme:admin"]
    texts = [_connect_google(env, sa_json).text]
    texts.append(client.put("/integrations/zoho-workdrive/agent-access/connection", headers=h, json={"data_centre": "eu", "client_id": "1000.FAKECLIENTID", "client_secret": ZOHO_SECRET, "grant_code": "1000.fake-grant-code"}).text)
    for slug in ("google-drive", "zoho-workdrive"):
        texts.append(client.post(f"/integrations/{slug}/agent-access/sync", headers=h).text)
        texts.append(client.get(f"/integrations/{slug}/agent-access/connection", headers=h).text)
        texts.append(client.post(f"/integrations/{slug}/agent-access/connection/test", headers=h).text)
        texts.append(client.get(f"/integrations/{slug}/agent-access/grants", headers=h).text)
    with env["factory"]() as db:
        audit_payloads = [json.dumps(a.payload) for a in db.scalars(select(AuditLog)).all()]
        stored = [r.encrypted_secrets or "" for r in db.scalars(select(DriveAgentAccessConnection)).all()]
        configs = [json.dumps(r.config) for r in db.scalars(select(DriveAgentAccessConnection)).all()]
    key_body = private_key_pem.splitlines()[1]
    for needle in (key_body, "PRIVATE KEY", ZOHO_SECRET, ZOHO_REFRESH, "fake-google-access", "fake-zoho-access", "1000.fake-grant-code"):
        for text in texts + audit_payloads + configs + stored:
            assert needle not in text
        assert needle not in caplog.text


# --- Zoho WorkDrive -----------------------------------------------------------------------------------------------------


def test_zoho_connect_uses_the_data_centre_and_syncs_what_the_api_allows(env):
    client, h = env["client"], env["headers"]["acme:admin"]
    saved = client.put(
        "/integrations/zoho-workdrive/agent-access/connection",
        headers=h,
        json={"data_centre": "eu", "client_id": "1000.FAKECLIENTID", "client_secret": ZOHO_SECRET, "grant_code": "1000.fake-grant-code"},
    )
    assert saved.status_code == 200, saved.text
    view = saved.json()
    assert view["settings"]["data_centre"] == "eu" and view["settings"]["api_domain"] == "https://www.zohoapis.eu"
    assert view["settings"]["client_id_hint"] == "…NTID"
    summary = client.post("/integrations/zoho-workdrive/agent-access/sync", headers=h).json()
    assert summary["members"] == 53 and summary["team_folders"] == 2 and summary["external_links"] == 1
    assert summary["status"] == "partial"  # tf2's links answered 403
    offsets = [params.get("page[offset]") for method, path, params in env["zoho"].calls if path.endswith("/teams/team1/users")]
    assert offsets == ["0", "50"]
    grants = client.get("/integrations/zoho-workdrive/agent-access/grants", headers=h).json()
    assert grants["app_grants_available"] is False
    assert grants["manual_review"]["api_supported"] is False
    assert any("accounts.zoho.eu" in step for step in grants["manual_review"]["steps"])
    (link,) = grants["items"]
    assert link["principal_type"] == "external_share_link" and link["is_ai"] is False
    assert {r["code"] for r in link["risk_reasons"]} == {"external_link", "no_password", "download_allowed"}
    conn = client.get("/integrations/zoho-workdrive/agent-access/connection", headers=h).json()
    assert conn["inventory"]["members"]["total"] == 53 and conn["inventory"]["app_grants_available"] is False


def test_zoho_rejects_a_used_code_and_unknown_data_centre(env):
    client, h = env["client"], env["headers"]["acme:admin"]
    used = client.put("/integrations/zoho-workdrive/agent-access/connection", headers=h, json={"data_centre": "eu", "client_id": "1000.X", "client_secret": ZOHO_SECRET, "grant_code": "1000.used-code"})
    assert used.status_code == 502 and "invalid_code" in used.text
    bad = client.put("/integrations/zoho-workdrive/agent-access/connection", headers=h, json={"data_centre": "mars", "client_id": "1000.X", "client_secret": ZOHO_SECRET, "grant_code": "c"})
    assert bad.status_code == 422


def test_zoho_disconnect_revokes_hawks_own_token_and_forgets_the_inventory(env):
    client, h = env["client"], env["headers"]["acme:admin"]
    client.put("/integrations/zoho-workdrive/agent-access/connection", headers=h, json={"data_centre": "eu", "client_id": "1000.X", "client_secret": ZOHO_SECRET, "grant_code": "1000.fake-grant-code"})
    client.post("/integrations/zoho-workdrive/agent-access/sync", headers=h)
    assert client.delete("/integrations/zoho-workdrive/agent-access/connection", headers=h).json() == {"deleted": True}
    assert env["zoho"].revoked == [ZOHO_REFRESH]
    assert client.get("/integrations/zoho-workdrive/agent-access/grants", headers=h).json()["items"] == []


def test_every_zoho_data_centre_has_https_zoho_hosts():
    for code, centre in zoho.DATA_CENTRES.items():
        assert centre["accounts"].startswith("https://accounts.zoho") and centre["api"].startswith("https://www.zohoapis."), code
    assert zoho._trusted_api_domain("https://evil.test", "https://www.zohoapis.com") == "https://www.zohoapis.com"


# --- Background job and migration --------------------------------------------------------------------------------------


def test_background_sync_is_a_licensed_task_on_beat():
    from app.jobs import agent_access_jobs
    from app.jobs.celery_app import celery_app
    from app.jobs.licence_task import LicensedTask

    entry = celery_app.conf.beat_schedule["drive-agent-access-sync"]
    assert entry["task"] == agent_access_jobs.ENQUEUE_TASK
    for name in (agent_access_jobs.SYNC_TASK, agent_access_jobs.ENQUEUE_TASK):
        assert isinstance(celery_app.tasks[name], LicensedTask)


def test_due_connections_follow_their_interval(env, sa_json):
    _connect_google(env, sa_json)
    with env["factory"]() as db:
        (row,) = connections.due_connections(db)
        row.last_sync_at = datetime.now(timezone.utc) - timedelta(minutes=30)
        db.flush()
        assert connections.due_connections(db) == []
        assert len(connections.due_connections(db, now=datetime.now(timezone.utc) + timedelta(hours=7))) == 1


def test_background_task_syncs_one_connection(env, sa_json, monkeypatch):
    from app.db import session as session_module
    from app.jobs import agent_access_jobs

    _connect_google(env, sa_json)
    monkeypatch.setattr(session_module, "SessionLocal", env["factory"])
    with env["factory"]() as db:
        row = db.scalar(select(DriveAgentAccessConnection))
        tenant_id, connection_id = row.tenant_id, row.id
    summary = agent_access_jobs.sync_drive_agent_access.run(tenant_id, connection_id)
    assert summary["apps_with_drive_access"] == 3
    assert agent_access_jobs.sync_drive_agent_access.run(env["tenants"]["globex"], connection_id) == {"skipped": True}
    with env["factory"]() as db:
        audit = db.scalar(select(AuditLog).where(AuditLog.action == "agent_access.sync", AuditLog.actor_type == "system"))
        assert audit is not None and audit.tenant_id == tenant_id


def test_migration_revision_and_parent():
    source = (Path(__file__).resolve().parents[1] / "app" / "db" / "migrations" / "versions" / "0110_google_zoho_agent_access.py").read_text()
    assert 'revision = "0110_google_zoho_agent_access"' in source
    assert 'down_revision = "0109_m365_agent_access"' in source
    # The shared tables belong to 0109: this migration does not create them again.
    assert "create_table(\n        CONNECTIONS" in source
    assert source.count("op.create_table(") == 1
