"""Microsoft 365 agent access & permission controls (app/services/m365_agent_access_service.py,
app/services/m365_graph_client.py, app/api/routers/integrations_m365.py): against a mocked Microsoft Graph, no
network. Paging, 429 retries, certificate sign-in, AI classification, risk scoring, revoke dry-run vs execute, audit
entries, tenant isolation, and secrets never coming back out of the API, the database or the logs."""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models.agent_access import AgentAccessAction, AgentAccessGrant
from app.db.models.audit import AuditLog
from app.db.models.m365_agent_access import M365AgentAccessConnection
from app.db.session import Base, get_db
from app.main import app
from app.services import m365_agent_access_service as service
from app.services.m365_graph_client import GraphClient, GraphCredentials, GraphError, build_client_assertion, token_roles


PASSWORD = "Password123!"
FAKE_SECRET = "fake-client-secret-not-real-9X7Q"
DIRECTORY = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
NOW = dt.datetime.now(dt.timezone.utc)


def _fake_token(roles: list[str]) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part({'roles': roles, 'aud': 'https://graph.microsoft.com'})}.fakesig"


ALL_ROLES = ["Application.Read.All", "Directory.Read.All", "DelegatedPermissionGrant.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All", "AuditLog.Read.All"]

SERVICE_PRINCIPALS = {
    "sp-chatgpt": {"id": "sp-chatgpt", "appId": "app-chatgpt", "displayName": "ChatGPT", "accountEnabled": True, "servicePrincipalType": "Application", "publisherName": "OpenAI", "verifiedPublisher": {"displayName": "OpenAI", "verifiedPublisherId": "123"}, "appOwnerOrganizationId": "openai-tenant", "tags": []},
    "sp-contoso": {"id": "sp-contoso", "appId": "app-contoso", "displayName": "Contoso File Sync", "accountEnabled": True, "servicePrincipalType": "Application", "publisherName": "Contoso", "verifiedPublisher": {}, "appOwnerOrganizationId": "contoso-tenant", "tags": []},
    "sp-studio": {"id": "sp-studio", "appId": "app-studio", "displayName": "HR helper", "accountEnabled": True, "servicePrincipalType": "Application", "publisherName": "Fabrikam", "verifiedPublisher": {}, "appOwnerOrganizationId": "fabrikam-tenant", "tags": ["PowerVirtualAgents"]},
    "sp-backup": {"id": "sp-backup", "appId": "app-backup", "displayName": "Backup Robot", "accountEnabled": True, "servicePrincipalType": "Application", "publisherName": "Backup Inc", "verifiedPublisher": {"displayName": "Backup Inc", "verifiedPublisherId": "77"}, "appOwnerOrganizationId": "backup-tenant", "tags": []},
}
USERS = {"user-1": {"id": "user-1", "displayName": "Ada Lovelace", "userPrincipalName": "ada@contoso.example"}}


class FakeGraph:
    """A tiny Microsoft Graph: enough of the endpoints the service calls, with switches for failure modes."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.write_calls: list[tuple[str, str, object]] = []
        self.token_requests: list[dict] = []
        self.roles = list(ALL_ROLES)
        self.throttle_page_two = 1
        self.sign_in_status = 200
        self.write_status = 204
        self.sign_in_error = False
        self.grants_graph = [
            {"id": "grant-chatgpt", "clientId": "sp-chatgpt", "consentType": "AllPrincipals", "principalId": None, "resourceId": "res-graph", "scope": "openid User.Read Files.ReadWrite.All"},
            {"id": "grant-mail", "clientId": "sp-backup", "consentType": "AllPrincipals", "principalId": None, "resourceId": "res-graph", "scope": "Mail.Read"},
        ]
        self.grants_graph_page2 = [
            {"id": "grant-contoso", "clientId": "sp-contoso", "consentType": "Principal", "principalId": "user-1", "resourceId": "res-graph", "scope": "Files.Read offline_access"},
        ]

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.calls.append((request.method, url.path))
        if url.host == "login.microsoftonline.com":
            form = parse_qs(request.content.decode())
            self.token_requests.append({k: v[0] for k, v in form.items()})
            if self.sign_in_error:
                return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"})
            return httpx.Response(200, json={"access_token": _fake_token(self.roles), "expires_in": 3599, "token_type": "Bearer"})
        assert url.host == "graph.microsoft.com"
        assert request.headers["Authorization"].startswith("Bearer ")
        path = url.path
        params = {k: v for k, v in url.params.items()}
        if request.method in {"DELETE", "PATCH"}:
            body = json.loads(request.content) if request.content else None
            self.write_calls.append((request.method, path, body))
            if self.write_status >= 400:
                return httpx.Response(self.write_status, json={"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}})
            return httpx.Response(self.write_status)
        if path == "/v1.0/servicePrincipals" and "$filter" in params:
            if "00000003-0000-0000-c000-000000000000" in params["$filter"]:
                return httpx.Response(200, json={"value": [{"id": "res-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "appRoles": [
                    {"id": "role-files-rw", "value": "Files.ReadWrite.All"},
                    {"id": "role-sites-read", "value": "Sites.Read.All"},
                    {"id": "role-user-read", "value": "User.Read.All"},
                ]}]})
            return httpx.Response(200, json={"value": [{"id": "res-spo", "appId": "00000003-0000-0ff1-ce00-000000000000", "displayName": "Office 365 SharePoint Online", "appRoles": [
                {"id": "role-spo-fc", "value": "Sites.FullControl.All"},
            ]}]})
        if path == "/v1.0/servicePrincipals":
            return httpx.Response(200, json={"value": [{"id": "x"}]})
        if path == "/v1.0/oauth2PermissionGrants":
            if params.get("page") == "2":
                if self.throttle_page_two > 0:
                    self.throttle_page_two -= 1
                    return httpx.Response(429, headers={"Retry-After": "3"}, json={"error": {"code": "TooManyRequests", "message": "slow down"}})
                return httpx.Response(200, json={"value": self.grants_graph_page2})
            resource = params.get("$filter", "")
            if "res-graph" in resource:
                return httpx.Response(200, json={"value": self.grants_graph, "@odata.nextLink": "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?page=2"})
            return httpx.Response(200, json={"value": []})
        if path == "/v1.0/servicePrincipals/res-graph/appRoleAssignedTo":
            return httpx.Response(200, json={"value": [
                {"id": "assign-studio", "appRoleId": "role-sites-read", "principalId": "sp-studio", "principalDisplayName": "HR helper", "principalType": "ServicePrincipal", "resourceId": "res-graph"},
                {"id": "assign-backup", "appRoleId": "role-files-rw", "principalId": "sp-backup", "principalDisplayName": "Backup Robot", "principalType": "ServicePrincipal", "resourceId": "res-graph"},
                {"id": "assign-user", "appRoleId": "role-files-rw", "principalId": "user-1", "principalDisplayName": "Ada", "principalType": "User", "resourceId": "res-graph"},
                {"id": "assign-userread", "appRoleId": "role-user-read", "principalId": "sp-backup", "principalDisplayName": "Backup Robot", "principalType": "ServicePrincipal", "resourceId": "res-graph"},
            ]})
        if path == "/v1.0/servicePrincipals/res-spo/appRoleAssignedTo":
            return httpx.Response(200, json={"value": [
                {"id": "assign-spo-backup", "appRoleId": "role-spo-fc", "principalId": "sp-backup", "principalDisplayName": "Backup Robot", "principalType": "ServicePrincipal", "resourceId": "res-spo"},
            ]})
        if path == "/v1.0/directoryObjects/getByIds":
            body = json.loads(request.content)
            source = SERVICE_PRINCIPALS if body["types"] == ["servicePrincipal"] else USERS
            return httpx.Response(200, json={"value": [source[i] for i in body["ids"] if i in source]})
        if path == "/beta/reports/servicePrincipalSignInActivities":
            if self.sign_in_status != 200:
                return httpx.Response(self.sign_in_status, json={"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant", "message": "Neither tenant is B2C or tenant doesn't have premium license"}})
            return httpx.Response(200, json={"value": [
                {"appId": "app-chatgpt", "lastSignInActivity": {"lastSignInDateTime": (NOW - dt.timedelta(days=2)).isoformat().replace("+00:00", "Z")}},
                {"appId": "app-contoso", "lastSignInActivity": {"lastSignInDateTime": (NOW - dt.timedelta(days=200)).isoformat().replace("+00:00", "Z")}},
            ]})
        return httpx.Response(404, json={"error": {"code": "NotFound", "message": path}})


@pytest.fixture()
def graph():
    fake = FakeGraph()
    sleeps: list[float] = []
    seen_credentials: list[GraphCredentials] = []

    def factory(credentials: GraphCredentials) -> GraphClient:
        seen_credentials.append(credentials)
        return GraphClient(credentials, transport=httpx.MockTransport(fake.handler), sleep=sleeps.append)

    service.set_client_factory(factory)
    fake.sleeps = sleeps
    fake.credentials = seen_credentials
    try:
        yield fake
    finally:
        service.set_client_factory(None)


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm365.sqlite3'}", connect_args={"check_same_thread": False})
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
        yield {"client": client, "db": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": email.split("@")[1].split(".")[0].title() + " Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"], "_tenant": body["tenants"][0]["id"]}


def _h(owner: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in owner.items() if not k.startswith("_")}


def _connect(client: TestClient, owner: dict[str, str]) -> dict:
    response = client.post(
        "/integrations/m365/connections",
        json={"directory_tenant_id": DIRECTORY, "client_id": CLIENT_ID, "credential_type": "client_secret", "client_secret": FAKE_SECRET, "display_name": "Contoso"},
        headers=_h(owner),
    )
    assert response.status_code == 200, response.text
    return response.json()


def _synced(env, graph) -> tuple[dict[str, str], dict, dict[str, dict]]:
    client = env["client"]
    owner = _owner(client, "contoso-owner@contoso.example")
    connection = _connect(client, owner)
    sync = client.post(f"/integrations/m365/connections/{connection['id']}/sync", headers=_h(owner))
    assert sync.status_code == 200, sync.text
    grants = client.get("/integrations/m365/grants", headers=_h(owner)).json()["items"]
    return owner, connection, {g["external_id"]: g for g in grants}


# ---- Graph client ------------------------------------------------------------------------------------------------

def _client(handler, sleeps=None) -> GraphClient:
    return GraphClient(GraphCredentials(DIRECTORY, CLIENT_ID, client_secret=FAKE_SECRET), transport=httpx.MockTransport(handler), sleep=(sleeps.append if sleeps is not None else (lambda _s: None)))


def test_graph_client_follows_next_links_and_honours_retry_after_on_429():
    state = {"throttled": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": _fake_token([]), "expires_in": 3600})
        page = request.url.params.get("page", "1")
        if page == "2" and state["throttled"] < 2:
            state["throttled"] += 1
            return httpx.Response(429, headers={"Retry-After": "7"})
        if page == "3":
            return httpx.Response(200, json={"value": [{"id": "c"}]})
        nxt = {"1": "2", "2": "3"}[page]
        return httpx.Response(200, json={"value": [{"id": page}], "@odata.nextLink": f"https://graph.microsoft.com/v1.0/things?page={nxt}"})

    sleeps: list[float] = []
    with _client(handler, sleeps) as client:
        items = client.get_all("things")
    assert [i["id"] for i in items] == ["1", "2", "c"]
    assert sleeps == [7.0, 7.0]
    assert client.retries_done == 2


def test_graph_client_backs_off_exponentially_without_retry_after_and_gives_up():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": _fake_token([]), "expires_in": 3600})
        return httpx.Response(503, json={"error": {"code": "ServiceUnavailable", "message": "down"}})

    sleeps: list[float] = []
    with _client(handler, sleeps) as client, pytest.raises(GraphError) as caught:
        client.get("things")
    assert caught.value.status_code == 503
    assert sleeps == [1.0, 2.0, 4.0, 8.0]


def test_graph_client_caps_retry_after_and_refuses_next_links_off_graph():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": _fake_token([]), "expires_in": 3600})
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "100000"})
        return httpx.Response(200, json={"value": [], "@odata.nextLink": "https://evil.example/steal"})

    sleeps: list[float] = []
    with _client(handler, sleeps) as client, pytest.raises(GraphError, match="outside Microsoft Graph"):
        client.get_all("things")
    assert sleeps == [120.0]


def test_graph_client_reuses_its_token_and_refreshes_once_on_401():
    state = {"tokens": 0, "first": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            state["tokens"] += 1
            return httpx.Response(200, json={"access_token": _fake_token([f"t{state['tokens']}"]), "expires_in": 3600})
        if state["first"]:
            state["first"] = False
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken", "message": "expired"}})
        return httpx.Response(200, json={"value": []})

    with _client(handler) as client:
        client.get("a")
        client.get("b")
    assert state["tokens"] == 2


def test_sign_in_failure_names_the_aadsts_code_and_never_the_secret(caplog):
    caplog.set_level(logging.DEBUG)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: abc"})

    with _client(handler) as client, pytest.raises(GraphError) as caught:
        client.access_token()
    assert "AADSTS7000215" in str(caught.value)
    assert FAKE_SECRET not in str(caught.value)
    assert FAKE_SECRET not in repr(client) and FAKE_SECRET not in repr(client.credentials)
    assert FAKE_SECRET not in caplog.text


def test_certificate_sign_in_sends_a_signed_client_assertion_with_thumbprint():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hawk-test")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=30)).sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    creds = GraphCredentials(DIRECTORY, CLIENT_ID, certificate_pem=cert_pem, private_key_pem=key_pem)
    assertion = build_client_assertion(creds)
    header = jwt.get_unverified_header(assertion)
    claims = jwt.decode(assertion, key.public_key(), algorithms=["RS256"], audience=f"https://login.microsoftonline.com/{DIRECTORY}/oauth2/v2.0/token")
    assert header["alg"] == "RS256" and header["x5t"] and header["x5t#S256"]
    assert claims["iss"] == claims["sub"] == CLIENT_ID

    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
        return httpx.Response(200, json={"access_token": _fake_token(["Application.Read.All"]), "expires_in": 3600})

    with GraphClient(creds, transport=httpx.MockTransport(handler)) as client:
        assert token_roles(client.access_token()) == ["Application.Read.All"]
    assert sent[0]["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert "client_secret" not in sent[0]


# ---- classification and risk -------------------------------------------------------------------------------------

def test_classification_uses_the_ai_catalogue_and_flags_copilot_agents():
    assert service.classify_principal({"displayName": "ChatGPT"})["ai_app_id"] == "openai_chatgpt"
    assert service.classify_principal({"displayName": "Claude for Outlook"})["ai_app_id"] == "anthropic_claude"
    assert service.classify_principal({"displayName": "Contoso File Sync"})["is_ai"] is False
    assert service.classify_principal({"displayName": "McPherson Payroll"})["is_ai"] is False  # 'mcp' only as a whole word
    studio = service.classify_principal({"displayName": "HR helper", "tags": ["PowerVirtualAgents"]})
    assert studio["is_ai"] and studio["is_copilot"] and studio["ai_app_id"] == "microsoft_copilot_studio"
    first_party = service.classify_principal({"displayName": "Microsoft 365 Copilot", "appOwnerOrganizationId": MS_TENANT})
    assert first_party["is_copilot"] and first_party["ai_app_id"] == "microsoft_copilot"


def test_risk_score_weighs_tenant_wide_write_unverified_ai_and_unused():
    score, reasons = service.score_grant(
        scopes=["Files.ReadWrite.All"], grant_type="application", consent_type="Application", publisher_verified=False,
        is_ai=True, last_sign_in_at=NOW - dt.timedelta(days=120), sign_in_known=True, unused_days=90, now=NOW,
    )
    codes = {r["code"] for r in reasons}
    assert {"tenant_wide_write", "unverified_publisher", "ai_app", "unused", "app_only"} <= codes
    assert score == 100 and service.risk_level(score) == "critical"

    low, low_reasons = service.score_grant(
        scopes=["Files.Read"], grant_type="delegated", consent_type="Principal", publisher_verified=True,
        is_ai=False, last_sign_in_at=NOW - dt.timedelta(days=1), sign_in_known=True, now=NOW,
    )
    assert low == 0 and low_reasons == [] and service.risk_level(low) == "low"

    unknown, unknown_reasons = service.score_grant(
        scopes=["Sites.Read.All"], grant_type="delegated", consent_type="AllPrincipals", publisher_verified=True,
        is_ai=False, last_sign_in_at=None, sign_in_known=False, now=NOW,
    )
    assert [r["code"] for r in unknown_reasons] == ["tenant_wide_read"] and unknown == 15


def test_file_scopes_keep_only_files_and_sites():
    assert service.file_scopes("openid User.Read Files.ReadWrite.All Sites.Selected AllSites.Write Mail.Read") == ["Files.ReadWrite.All", "Sites.Selected", "AllSites.Write"]


# ---- the API, end to end -----------------------------------------------------------------------------------------

def test_connect_test_and_sync_build_the_inventory(env, graph):
    client = env["client"]
    owner, connection, grants = _synced(env, graph)

    assert set(grants) == {"grant-chatgpt", "grant-contoso", "assign-studio", "assign-backup", "assign-spo-backup"}  # paging followed, non-file excluded
    assert graph.sleeps == [3.0]  # the 429 on page two was retried after Retry-After
    chatgpt = grants["grant-chatgpt"]
    assert chatgpt["is_ai"] and chatgpt["ai_app_id"] == "openai_chatgpt" and chatgpt["publisher_verified"]
    assert chatgpt["consented_by"] == [{"kind": "admin", "label": "All users (admin consent)"}]
    assert chatgpt["scopes"] == ["Files.ReadWrite.All"]
    assert "tenant_wide_write" in {r["code"] for r in chatgpt["risk_reasons"]}
    assert chatgpt["last_sign_in_at"] is not None
    contoso = grants["grant-contoso"]
    assert contoso["consented_by"][0]["label"] == "ada@contoso.example"
    assert {r["code"] for r in contoso["risk_reasons"]} >= {"unverified_publisher", "unused"}
    studio = grants["assign-studio"]
    assert studio["is_copilot"] and studio["grant_type"] == "application"
    assert grants["assign-spo-backup"]["resource_name"] == "Office 365 SharePoint Online"
    assert "full_control" in {r["code"] for r in grants["assign-spo-backup"]["risk_reasons"]}

    tested = client.post(f"/integrations/m365/connections/{connection['id']}/test", headers=_h(owner)).json()
    assert tested["ok"] is True and tested["missing_required"] == [] and tested["actions_available"]["revoke_delegated_grant"]

    ai_only = client.get("/integrations/m365/grants?ai_only=true", headers=_h(owner)).json()
    assert {g["external_id"] for g in ai_only["items"]} == {"grant-chatgpt", "assign-studio"}
    assert ai_only["summary"]["total"] == 5 and ai_only["summary"]["ai"] == 2 and ai_only["summary"]["copilot"] == 1
    critical = client.get("/integrations/m365/grants?risk=critical", headers=_h(owner)).json()["items"]
    assert all(g["risk_level"] == "critical" for g in critical)
    searched = client.get("/integrations/m365/grants?q=backup", headers=_h(owner)).json()["items"]
    assert {g["external_id"] for g in searched} == {"assign-backup", "assign-spo-backup"}

    # The stored credential was decrypted and handed to the client; nothing was written to Microsoft.
    assert graph.credentials[0].client_secret == FAKE_SECRET
    assert graph.write_calls == []


def test_sync_without_sign_in_reports_says_so_and_does_not_score_unused(env, graph):
    graph.sign_in_status = 403
    owner, connection, grants = _synced(env, graph)
    assert all(g["sign_in_known"] is False for g in grants.values())
    assert all("unused" not in {r["code"] for r in g["risk_reasons"]} for g in grants.values())
    view = env["client"].get("/integrations/m365/connections", headers=_h(owner)).json()["items"][0]
    assert view["last_sync_status"] == "partial" and "AuditLog.Read.All" in view["last_sync_error"]


def test_a_grant_missing_from_the_next_sync_is_marked_gone(env, graph):
    owner, connection, _ = _synced(env, graph)
    graph.grants_graph = [g for g in graph.grants_graph if g["id"] != "grant-chatgpt"]
    graph.throttle_page_two = 0
    result = env["client"].post(f"/integrations/m365/connections/{connection['id']}/sync", headers=_h(owner)).json()
    assert result["gone"] == 1
    gone = env["client"].get("/integrations/m365/grants?status=gone", headers=_h(owner)).json()["items"]
    assert [g["external_id"] for g in gone] == ["grant-chatgpt"]


def test_revoke_needs_a_dry_run_and_an_explicit_confirmation(env, graph):
    client = env["client"]
    owner, _, grants = _synced(env, graph)
    grant = grants["grant-chatgpt"]
    base = f"/integrations/m365/grants/{grant['id']}/actions"

    no_preview = client.post(f"{base}/execute", json={"action": "revoke_delegated_grant", "preview_id": "nope", "confirm": True}, headers=_h(owner))
    assert no_preview.status_code == 409

    preview = client.post(f"{base}/preview", json={"action": "revoke_delegated_grant"}, headers=_h(owner))
    assert preview.status_code == 200, preview.text
    plan = preview.json()
    assert plan["dry_run"] is True
    assert plan["request"] == {"method": "DELETE", "path": "/oauth2PermissionGrants/grant-chatgpt", "body": None}
    assert graph.write_calls == []  # a dry run sends nothing

    wrong = client.post(f"{base}/preview", json={"action": "remove_app_role_assignment"}, headers=_h(owner))
    assert wrong.status_code == 422

    unconfirmed = client.post(f"{base}/execute", json={"action": "revoke_delegated_grant", "preview_id": plan["preview_id"], "confirm": False}, headers=_h(owner))
    assert unconfirmed.status_code == 400
    assert graph.write_calls == []

    done = client.post(f"{base}/execute", json={"action": "revoke_delegated_grant", "preview_id": plan["preview_id"], "confirm": True}, headers=_h(owner))
    assert done.status_code == 200, done.text
    assert graph.write_calls == [("DELETE", "/v1.0/oauth2PermissionGrants/grant-chatgpt", None)]
    assert done.json()["grant"]["status"] == "revoked"
    assert done.json()["action"]["response"]["status_code"] == 204
    assert done.json()["action"]["actor_email"] == "contoso-owner@contoso.example"

    replay = client.post(f"{base}/execute", json={"action": "revoke_delegated_grant", "preview_id": plan["preview_id"], "confirm": True}, headers=_h(owner))
    assert replay.status_code == 409
    assert len(graph.write_calls) == 1

    with env["db"]() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.tenant_id == owner["_tenant"], AuditLog.action.like("integrations.m365.agent_access.%"))).all()
        actions = {a.action: a for a in audit}
        assert "integrations.m365.agent_access.action_previewed" in actions
        executed = actions["integrations.m365.agent_access.revoke_delegated_grant"]
        assert executed.payload["status"] == "succeeded" and executed.payload["graph_status_code"] == 204
        assert executed.payload["path"] == "/oauth2PermissionGrants/grant-chatgpt"
        assert executed.actor_user_id is not None
        rows = db.scalars(select(AgentAccessAction).where(AgentAccessAction.tenant_id == owner["_tenant"])).all()
        assert sorted((r.mode, r.status) for r in rows) == [("execute", "succeeded"), ("preview", "previewed")]


def test_remove_assignment_refused_by_microsoft_is_recorded_as_failed(env, graph):
    client = env["client"]
    owner, _, grants = _synced(env, graph)
    graph.write_status = 403
    grant = grants["assign-backup"]
    base = f"/integrations/m365/grants/{grant['id']}/actions"
    plan = client.post(f"{base}/preview", json={"action": "remove_app_role_assignment"}, headers=_h(owner)).json()
    assert plan["request"]["path"] == "/servicePrincipals/res-graph/appRoleAssignedTo/assign-backup"
    failed = client.post(f"{base}/execute", json={"action": "remove_app_role_assignment", "preview_id": plan["preview_id"], "confirm": True}, headers=_h(owner))
    assert failed.status_code == 502
    assert "Insufficient privileges" in failed.json()["detail"]
    history = client.get(f"/integrations/m365/grants/{grant['id']}/actions", headers=_h(owner)).json()["items"]
    executed = [h for h in history if h["mode"] == "execute"]
    assert executed[0]["status"] == "failed" and executed[0]["response"]["status_code"] == 403
    still = client.get("/integrations/m365/grants?q=backup", headers=_h(owner)).json()["items"]
    assert all(g["status"] == "active" for g in still)
    with env["db"]() as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "integrations.m365.agent_access.remove_app_role_assignment"))
        assert entry is not None and entry.payload["status"] == "failed" and entry.payload["graph_status_code"] == 403


def test_disable_service_principal_patches_account_enabled_false(env, graph):
    client = env["client"]
    owner, _, grants = _synced(env, graph)
    grant = grants["assign-backup"]
    base = f"/integrations/m365/grants/{grant['id']}/actions"
    plan = client.post(f"{base}/preview", json={"action": "disable_service_principal"}, headers=_h(owner)).json()
    assert plan["request"] == {"method": "PATCH", "path": "/servicePrincipals/sp-backup", "body": {"accountEnabled": False}}
    done = client.post(f"{base}/execute", json={"action": "disable_service_principal", "preview_id": plan["preview_id"], "confirm": True}, headers=_h(owner))
    assert done.status_code == 200, done.text
    assert graph.write_calls == [("PATCH", "/v1.0/servicePrincipals/sp-backup", {"accountEnabled": False})]
    backup_rows = client.get("/integrations/m365/grants?q=backup", headers=_h(owner)).json()["items"]
    assert backup_rows and all(g["account_enabled"] is False for g in backup_rows)


def test_preview_warns_when_the_permission_was_not_consented(env, graph):
    graph.roles = ["Application.Read.All", "Directory.Read.All"]
    client = env["client"]
    owner, _, grants = _synced(env, graph)
    plan = client.post(f"/integrations/m365/grants/{grants['grant-chatgpt']['id']}/actions/preview", json={"action": "revoke_delegated_grant"}, headers=_h(owner)).json()
    assert any("DelegatedPermissionGrant.ReadWrite.All" in w for w in plan["warnings"])


def test_tenants_never_see_or_touch_each_others_connections_and_grants(env, graph):
    client = env["client"]
    owner, connection, grants = _synced(env, graph)
    other = _owner(client, "fabrikam-owner@fabrikam.example")
    assert client.get("/integrations/m365/connections", headers=_h(other)).json()["items"] == []
    assert client.get("/integrations/m365/grants", headers=_h(other)).json()["items"] == []
    grant_id = grants["grant-chatgpt"]["id"]
    assert client.post(f"/integrations/m365/grants/{grant_id}/actions/preview", json={"action": "revoke_delegated_grant"}, headers=_h(other)).status_code == 404
    assert client.post(f"/integrations/m365/connections/{connection['id']}/sync", headers=_h(other)).status_code == 404
    assert client.post(f"/integrations/m365/connections/{connection['id']}/test", headers=_h(other)).status_code == 404
    assert client.delete(f"/integrations/m365/connections/{connection['id']}", headers=_h(other)).status_code == 404
    # The first tenant's preview cannot be replayed from the second tenant either.
    plan = client.post(f"/integrations/m365/grants/{grant_id}/actions/preview", json={"action": "revoke_delegated_grant"}, headers=_h(owner)).json()
    assert client.post(f"/integrations/m365/grants/{grant_id}/actions/execute", json={"action": "revoke_delegated_grant", "preview_id": plan["preview_id"], "confirm": True}, headers=_h(other)).status_code == 404
    assert graph.write_calls == []


def test_reads_need_a_session_and_changes_need_manage(env, graph):
    client = env["client"]
    assert client.get("/integrations/m365/grants").status_code in {401, 403}
    assert client.post("/integrations/m365/connections", json={"directory_tenant_id": DIRECTORY, "client_id": CLIENT_ID, "client_secret": FAKE_SECRET}).status_code in {401, 403}


def test_secrets_never_leave_through_the_api_the_database_or_the_logs(env, graph, caplog):
    caplog.set_level(logging.DEBUG)
    client = env["client"]
    owner, connection, _ = _synced(env, graph)
    assert graph.token_requests[0]["client_secret"] == FAKE_SECRET  # it is used...
    answers = [
        json.dumps(connection),
        client.get("/integrations/m365/connections", headers=_h(owner)).text,
        client.get("/integrations/m365/grants", headers=_h(owner)).text,
        client.post(f"/integrations/m365/connections/{connection['id']}/test", headers=_h(owner)).text,
        client.get("/integrations/m365/actions", headers=_h(owner)).text,
        client.get("/integrations/m365/setup", headers=_h(owner)).text,
    ]
    for text in answers:  # ...but never shown
        assert FAKE_SECRET not in text
    assert connection["has_credential"] is True and connection["credential_hint"].endswith("9X7Q")
    assert "encrypted_secrets" not in connection
    with env["db"]() as db:
        row = db.scalar(select(M365AgentAccessConnection))
        assert row.encrypted_secrets and FAKE_SECRET not in row.encrypted_secrets
        for entry in db.scalars(select(AuditLog)).all():
            assert FAKE_SECRET not in json.dumps(entry.payload, default=str)
        for grant in db.scalars(select(AgentAccessGrant)).all():
            assert FAKE_SECRET not in json.dumps(grant.raw, default=str)
    assert FAKE_SECRET not in caplog.text


def test_wrong_secret_fails_the_test_and_the_sync_honestly(env, graph):
    client = env["client"]
    owner = _owner(client, "contoso-owner@contoso.example")
    connection = _connect(client, owner)
    graph.sign_in_error = True
    tested = client.post(f"/integrations/m365/connections/{connection['id']}/test", headers=_h(owner)).json()
    assert tested["ok"] is False and "AADSTS7000215" in tested["error"]
    sync = client.post(f"/integrations/m365/connections/{connection['id']}/sync", headers=_h(owner))
    assert sync.status_code == 502
    view = client.get("/integrations/m365/connections", headers=_h(owner)).json()["items"][0]
    assert view["status"] == "error" and view["last_sync_status"] == "error"


def test_updating_a_connection_keeps_the_stored_secret_when_none_is_sent(env, graph):
    client = env["client"]
    owner = _owner(client, "contoso-owner@contoso.example")
    connection = _connect(client, owner)
    updated = client.put(
        f"/integrations/m365/connections/{connection['id']}",
        json={"directory_tenant_id": DIRECTORY, "client_id": CLIENT_ID, "credential_type": "client_secret", "unused_days": 30},
        headers=_h(owner),
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["unused_days"] == 30 and updated.json()["has_credential"] is True
    missing = client.post(
        "/integrations/m365/connections",
        json={"directory_tenant_id": "other-directory", "client_id": CLIENT_ID, "credential_type": "client_secret"},
        headers=_h(owner),
    )
    assert missing.status_code == 422


def test_background_job_syncs_due_connections(env, graph, monkeypatch):
    from app.jobs import m365_agent_access_jobs

    client = env["client"]
    owner = _owner(client, "contoso-owner@contoso.example")
    _connect(client, owner)
    monkeypatch.setattr(m365_agent_access_jobs, "SessionLocal", env["db"])
    result = m365_agent_access_jobs.sync_due_m365_agent_access.run()
    assert result == {"due": 1, "ok": 1, "error": 0}
    again = m365_agent_access_jobs.sync_due_m365_agent_access.run()
    assert again["due"] == 0  # not due again until its interval has passed
    with env["db"]() as db:
        assert db.scalars(select(AgentAccessGrant)).all()
        synced = db.scalar(select(AuditLog).where(AuditLog.action == "integrations.m365.synced"))
        assert synced is not None and synced.actor_type == "system"


def test_sync_task_is_a_licensed_task_on_the_beat_schedule():
    from app.jobs import m365_agent_access_jobs
    from app.jobs.celery_app import celery_app
    from app.jobs.licence_task import LicensedTask

    assert isinstance(m365_agent_access_jobs.sync_due_m365_agent_access, LicensedTask)
    assert isinstance(m365_agent_access_jobs.sync_m365_agent_access_connection, LicensedTask)
    assert celery_app.conf.beat_schedule["m365-agent-access-sync"]["task"] == m365_agent_access_jobs.SYNC_DUE_TASK
