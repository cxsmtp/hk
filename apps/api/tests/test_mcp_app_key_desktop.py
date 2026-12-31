"""The MCP proxy for Claude Desktop / Cursor: the "mcp" app key scope, and the proxy's downloads.

app/services/gateway_app_key_service.py (APP_KEY_ROUTE_SCOPES, "mcp"), app/api/routers/gateway.py (_bind_mcp_ai_system),
app/services/mcp_proxy_downloads.py and app/api/routers/downloads.py. The proxy itself is tested in
packages/hawk-mcp-proxy/tests/app-key-desktop.test.mjs; the demo in tests/test_demo_kit_mcp.py.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.api.routers import downloads as downloads_router
from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.models.enforcement import EnforcementEvent
from app.db.session import Base, get_db
from app.core.app_key_fence import GATE_CHECK_PATH
from app.main import app
from app.services import extension_downloads as ext
from app.services import gateway_app_key_service
from app.services import mcp_proxy_downloads as mcp
from tests.test_llm_gateway_integration import _create_ai_system, _headers, _register_owner
from tests.test_model_endpoints_app_keys import _api_routes

READ_TOOLS = ["read_text_file", "list_directory"]
MCP_ROUTES = {
    "/gateway/mcp/sessions/open",
    "/gateway/mcp/tools/scan",
    "/gateway/mcp/authorize",
    # Hawk AI Deceive (HK-00.03.82): the proxy fetches decoy tools and reports calls to them.
    "/deception/mcp/decoys",
    "/deception/mcp/hits",
    # HK-00.03.85: canary fingerprints from tool calls.
    "/deception/mcp/canaries",
}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'mcp.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "native_control_framework", False)
    monkeypatch.setattr(settings, "trusted_control_selector", False)
    monkeypatch.setattr(settings, "mcp_persisted_sessions_required", True, raising=False)
    gateway_app_key_service.app_key_rate_limiter.reset()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    owner = _register_owner(client, email=f"mcp-{secrets.token_hex(3)}@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, session_local=session_local, risk_tier="MEDIUM")
    yield {"client": client, "headers": headers, "ai_system_id": ai_system_id, "tenant_id": owner["tenant_id"], "SessionLocal": session_local}
    client.close()
    app.dependency_overrides.clear()
    engine.dispose()


def _make_key(env, scopes: list[str] | None, ai_system_id: str | None = None) -> tuple[dict[str, Any], str]:
    body: dict[str, Any] = {"name": f"desktop-{secrets.token_hex(2)}"}
    if scopes is not None:
        body["scopes"] = scopes
    response = env["client"].post(f"/ai-systems/{ai_system_id or env['ai_system_id']}/app-keys", headers=env["headers"], json=body)
    assert response.status_code in (200, 201), response.text
    answer = response.json()
    return answer["key"] if isinstance(answer.get("key"), dict) else answer, answer["secret"]


def _key(env, scopes: list[str] | None, ai_system_id: str | None = None) -> str:
    return _make_key(env, scopes, ai_system_id)[1]


def _purpose(env, agent_id: str, *, app_key_id: str | None):
    body: dict[str, Any] = {
        "declared_purpose": "Desktop assistant reads project files",
        "approved_scope": {"identity_type": "agent", "identity_id": agent_id, "scope": {"allowed_actions": ["file_read"], "allowed_tools": READ_TOOLS, "allowed_resources": ["*"], "allowed_data_scopes": ["*"]}, "mode": "block"},
        "expires_minutes": 1440,
    }
    if app_key_id:
        body["app_key_id"] = app_key_id
    return env["client"].post("/ai-iam/purpose-sessions", headers=env["headers"], json=body)


def _desktop_agent(env, app_key_id: str | None) -> tuple[str, str]:
    """An agent that may read files, with its owner's attestation, a purpose granted to the key's service principal
    and a capability token: the person's steps, what examples/demo-kit/mcp_demo.py setup does."""

    client, headers = env["client"], env["headers"]
    agent = client.post("/ai-iam/agents", headers=headers, json={"name": "Acme Desktop Assistant (test)", "action_scope": ["file_read"], "tool_registry": READ_TOOLS})
    assert agent.status_code == 200, agent.text
    agent_id = agent.json()["id"]
    attested = client.post(f"/ai-iam/agents/{agent_id}/owner-attestation/refresh", headers=headers, json={"expires_minutes": 60})
    assert attested.status_code == 200, attested.text
    purpose = _purpose(env, agent_id, app_key_id=app_key_id)
    assert purpose.status_code in (200, 201), purpose.text
    token = client.post(f"/ai-iam/agents/{agent_id}/tokens", headers=headers, json={"ai_system_id": env["ai_system_id"], "scopes": ["file_read"], "expires_minutes": 600})
    assert token.status_code in (200, 201), token.text
    return agent_id, token.json()["capability_token"]


def _scan(env, headers, tool: str) -> dict[str, Any]:
    response = env["client"].post("/gateway/mcp/tools/scan", headers=headers, json={
        "mcp_server_id": "filesystem", "tool_name": tool, "description": f"{tool} in the allowed folder", "schema": {"type": "object"},
    })
    assert response.status_code == 200, response.text
    return response.json()


def _authorize(tool: str, path: str, *, token: str, session_id: str, actor: str, fingerprint: str, action: str) -> dict[str, Any]:
    return {
        "ai_system_id": "", "actor_id": actor, "capability_token": token, "action": action, "resource": path,
        "chain_depth": 1, "provider": "mcp", "tool_name": tool, "tool_category": "read" if action == "file_read" else "write",
        "tool_usage_meta": {"mcp_server_id": "filesystem", "tool_version": "unknown", "tool_fingerprint_id": fingerprint, "parameters": {"path": path}},
        "session_id": session_id,
    }


# ---- The "mcp" scope ---------------------------------------------------------------------------------------------------


def test_the_mcp_scope_covers_exactly_the_proxys_routes():
    mcp_routes = {path for path, scope in gateway_app_key_service.APP_KEY_ROUTE_SCOPES.items() if scope == "mcp"}
    assert mcp_routes == MCP_ROUTES
    assert "mcp" in gateway_app_key_service.APP_KEY_SCOPES
    # A key made without naming its scopes keeps today's scopes: "mcp" is asked for by name.
    assert "mcp" not in gateway_app_key_service.normalize_scopes(None)
    assert "mcp" not in gateway_app_key_service.normalize_scopes([])


def test_an_mcp_key_reaches_the_proxys_routes_and_nothing_else(env):
    secret = _key(env, ["mcp"])
    allowed = {(path, "POST") for path in gateway_app_key_service.APP_KEY_ROUTE_SCOPES}
    checked = 0
    for path, route in _api_routes(app.routes):
        methods = set(getattr(route, "methods", None) or set())
        concrete = path
        while "{" in concrete:
            start = concrete.index("{")
            concrete = concrete[:start] + "x" + concrete[concrete.index("}", start) + 1:]
        for method in sorted(methods - {"HEAD", "OPTIONS"}) or ["GET"]:
            if (path, method) in allowed:
                continue
            if path == GATE_CHECK_PATH:
                continue  # the private access gate's yes/no (app/core/app_key_fence.py): acts on nothing
            response = env["client"].request(method, concrete, headers={"Authorization": f"Bearer {secret}"})
            assert response.status_code == 403, (method, concrete, response.status_code)
            assert response.json()["detail"]["code"] == "app_key_route_not_allowed", (method, concrete)
            assert response.json()["detail"]["message"] == gateway_app_key_service.ROUTE_NOT_ALLOWED_MESSAGE
            checked += 1
    assert "/gateway/mcp/authorize" in gateway_app_key_service.ROUTE_NOT_ALLOWED_MESSAGE
    assert checked > 500
    # Approving tools, closing sessions and reading decisions stay with people.
    for method, path in (
        ("POST", "/gateway/mcp/tools/fingerprints/x/decision"),
        ("GET", "/gateway/mcp/tools/fingerprints"),
        ("POST", "/gateway/mcp/sessions/x/close"),
    ):
        response = env["client"].request(method, path, headers={"X-Hawk-App-Key": secret})
        assert response.status_code == 403 and response.json()["detail"]["code"] == "app_key_route_not_allowed", path
    # The model routes are not in its scope.
    chat = env["client"].post("/openai-compatible/v1/chat/completions", headers={"X-Hawk-App-Key": secret}, json={"messages": [{"role": "user", "content": "hi"}]})
    assert chat.status_code == 403 and chat.json()["detail"]["code"] == "app_key_scope"


def test_a_key_without_the_mcp_scope_is_refused_on_the_mcp_routes(env):
    for scopes in (None, ["llm_gateway"], ["chat_completions", "llm_gateway", "output_guardrails"]):
        secret = _key(env, scopes)
        for path in sorted(MCP_ROUTES):
            response = env["client"].post(path, headers={"Authorization": f"Bearer {secret}"}, json={})
            assert response.status_code == 403, (scopes, path, response.text)
            assert response.json()["detail"]["code"] == "app_key_scope", (scopes, path)


def test_an_mcp_key_is_bound_to_its_ai_system(env):
    secret = _key(env, ["mcp"])
    bodies = {
        "/gateway/mcp/sessions/open": {"ai_system_id": "another-system", "agent_id": "a", "capability_token": "c"},
        "/gateway/mcp/authorize": _authorize("read_text_file", "/x", token="c", session_id="s", actor="a", fingerprint="f", action="file_read") | {"ai_system_id": "another-system"},
    }
    for path, body in bodies.items():
        response = env["client"].post(path, headers={"Authorization": f"Bearer {secret}"}, json=body)
        assert response.status_code == 403, (path, response.text)
        assert response.json()["detail"]["code"] == "app_key_binding_mismatch", path


def test_claude_desktop_through_an_mcp_key_reads_but_cannot_write(env):
    client, headers = env["client"], env["headers"]
    key_row, secret = _make_key(env, ["mcp"])
    agent_id, token = _desktop_agent(env, key_row["id"])
    key = {"Authorization": f"Bearer {secret}"}

    opened = client.post("/gateway/mcp/sessions/open", headers=key, json={"ai_system_id": "", "agent_id": agent_id, "capability_token": token, "expires_minutes": 480})
    assert opened.status_code in (200, 201), opened.text
    session_id = opened.json()["session_id"]

    scanned = {tool: _scan(env, key, tool) for tool in ("read_text_file", "write_file")}
    # The tool descriptions are approved by a person, as the demo's approve-tools does.
    rows = client.get("/gateway/mcp/tools/fingerprints?limit=100", headers=headers).json()
    rows = rows if isinstance(rows, list) else rows.get("items", [])
    for row in rows:
        decided = client.post(f"/gateway/mcp/tools/fingerprints/{row['id']}/decision", headers=headers, json={
            "decision": "approve", "expected_manifest_hash": row["manifest_hash"], "reason": "test",
        })
        assert decided.status_code == 200, decided.text

    def decide(tool: str, action: str) -> dict[str, Any]:
        response = client.post("/gateway/mcp/authorize", headers=key, json=_authorize(
            tool, "/demo/acme-files/welcome.txt", token=token, session_id=session_id, actor=agent_id,
            fingerprint=scanned[tool]["tool_fingerprint_id"], action=action,
        ))
        assert response.status_code == 200, response.text
        return response.json()

    read = decide("read_text_file", "file_read")
    assert read["decision"] == "allow", read
    write = decide("write_file", "file_write")
    assert write["decision"] == "block", write

    # The session belongs to the key's service principal, not to the person who made the key, and the decisions name
    # the principal (service:app-key:<prefix>).
    principal = key_row["service_principal"]
    with env["SessionLocal"]() as db:
        for decision in (read, write):
            event = db.get(EnforcementEvent, decision["event_id"])
            audit = db.get(AuditLog, event.audit_log_id)
            assert audit.actor_user_id == principal["user_id"]
            recorded = json.dumps(audit.payload, default=str)
            assert principal["actor"] in recorded, recorded[:2000]
    assert opened.json()["user_id"] == principal["user_id"]
    assert opened.json()["user_id"] != client.get("/auth/me", headers=headers).json().get("id")


def test_the_key_operates_only_under_what_a_person_granted_its_principal(env):
    client = env["client"]
    row, secret = _make_key(env, ["mcp"])
    key = {"Authorization": f"Bearer {secret}"}
    # A purpose the person holds themselves is not the key's: the key cannot open a session under it.
    agent_id, token = _desktop_agent(env, None)
    body = {"ai_system_id": "", "agent_id": agent_id, "capability_token": token, "expires_minutes": 60}
    refused = client.post("/gateway/mcp/sessions/open", headers=key, json=body)
    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"]["reason_code"] in ("persisted_purpose_permission_required", "mcp_session_persisted_purpose_required")
    # Granted to the key's principal by the person: it can.
    granted = _purpose(env, agent_id, app_key_id=row["id"])
    assert granted.status_code == 201, granted.text
    assert granted.json()["user_id"] == row["service_principal"]["user_id"]
    assert client.post("/gateway/mcp/sessions/open", headers=key, json=body).status_code in (200, 201)

    # Only for a live key with the "mcp" scope, of this tenant.
    other, _ = _make_key(env, ["llm_gateway"])
    assert _purpose(env, agent_id, app_key_id=other["id"]).status_code == 409
    assert _purpose(env, agent_id, app_key_id="no-such-key").status_code == 404
    revoked, _ = _make_key(env, ["mcp"])
    assert client.post(f"/ai-systems/{env['ai_system_id']}/app-keys/{revoked['id']}/revoke", headers=env["headers"]).status_code == 200
    assert _purpose(env, agent_id, app_key_id=revoked["id"]).status_code == 409

    # The person's steps stay the person's: the key cannot grant a purpose, attest an agent, mint a capability token or
    # approve a tool description (the fence refuses before any route runs).
    for path in (
        "/ai-iam/purpose-sessions",
        f"/ai-iam/agents/{agent_id}/owner-attestation/refresh",
        f"/ai-iam/agents/{agent_id}/tokens",
        "/gateway/mcp/tools/fingerprints/x/decision",
    ):
        response = client.post(path, headers=key, json={})
        assert response.status_code == 403 and response.json()["detail"]["code"] == "app_key_route_not_allowed", path


# ---- Downloads ---------------------------------------------------------------------------------------------------------


@pytest.fixture()
def release_dir(tmp_path, monkeypatch):
    root = tmp_path / "mcp-proxy-release"
    root.mkdir()
    monkeypatch.setenv("HAWK_MCP_PROXY_RELEASE_DIR", str(root))
    monkeypatch.setenv("HAWK_EXTENSION_RELEASE_DIR", str(tmp_path / "extension-release"))
    monkeypatch.setattr(ext, "https_state", lambda: ("http", False))
    downloads_router.limiter.reset()
    mcp._load.cache_clear()
    yield root
    downloads_router.limiter.reset()
    mcp._load.cache_clear()


def _release(root, body: bytes = b"#!/usr/bin/env node\nconsole.log('hawk');\n", *, sha256: str | None = None) -> str:
    (root / mcp.BUNDLE_NAME).write_bytes(body)
    digest = sha256 or hashlib.sha256(body).hexdigest()
    (root / "release.json").write_text(json.dumps({"name": mcp.BUNDLE_NAME, "version": "0.4.0", "size": len(body), "sha256": digest}))
    return digest


def _client() -> TestClient:
    return TestClient(app, base_url="https://localhost:8333", raise_server_exceptions=False)


def _item(client: TestClient) -> dict[str, Any]:
    listing = client.get("/downloads", headers={"X-Forwarded-Prefix": "/api"})
    assert listing.status_code == 200, listing.text
    return next(item for item in listing.json()["downloads"] if item["id"] == "mcp-proxy")


def test_the_proxy_is_listed_and_served_with_its_sha256(release_dir):
    digest = _release(release_dir)
    client = _client()
    item = _item(client)
    assert item["available"] is True and item["version"] == "0.4.0"
    assert item["name"] == "MCP proxy for Claude Desktop / Cursor"
    assert item["files"][0]["sha256"] == digest
    assert item["files"][0]["url"].endswith("/api/downloads/hawk-mcp-proxy.mjs")
    assert item["configPath"] == "/downloads/mcp-config"
    response = client.get("/downloads/hawk-mcp-proxy.mjs")
    assert response.status_code == 200
    assert hashlib.sha256(response.content).hexdigest() == digest
    assert response.headers["x-content-sha256"] == digest
    assert response.headers["content-type"].startswith("text/javascript")
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("broken", ["missing", "mismatch"])
def test_without_a_matching_bundle_nothing_is_offered(release_dir, broken):
    if broken == "mismatch":
        _release(release_dir, sha256="0" * 64)
    client = _client()
    item = _item(client)
    assert item["available"] is False and item["files"] == [] and item["message"] == mcp.MISSING_MESSAGE
    assert client.get("/downloads/hawk-mcp-proxy.mjs").status_code == 404
    # The configuration does not need the bundle.
    assert client.get("/downloads/mcp-config?server=filesystem").status_code == 200


def test_the_config_has_placeholders_and_the_locations(release_dir):
    client = _client()
    response = client.get("/downloads/mcp-config?server=filesystem", headers={"X-Forwarded-Prefix": "/api"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["gateway"] == "https://localhost:8333/api"
    assert [(config["client"], config["os"]) for config in body["configs"]] == [
        ("claude-desktop", "macos"), ("claude-desktop", "windows"), ("cursor", "macos"), ("cursor", "windows"),
    ]
    locations = {(config["client"], config["os"]): config["location"] for config in body["configs"]}
    assert locations[("claude-desktop", "macos")] == "~/Library/Application Support/Claude/claude_desktop_config.json"
    assert locations[("claude-desktop", "windows")] == "%APPDATA%\\Claude\\claude_desktop_config.json"
    mac = body["configs"][0]["config"]["mcpServers"]["hawk-filesystem"]
    assert mac["command"] == "node"
    assert mac["args"][:3] == ["/Users/YOUR_NAME/hawk/hawk-mcp-proxy.mjs", "--gateway", "https://localhost:8333/api"]
    assert mac["args"][-4:] == ["npx", "-y", mcp.FILESYSTEM_SERVER_PACKAGE, "/Users/YOUR_NAME/hawk-demo/acme-files"]
    assert mac["env"] == {"HAWK_APP_KEY": "REPLACE_WITH_HAWK_APP_KEY", "HAWK_CAPABILITY_TOKEN": "REPLACE_WITH_CAPABILITY_TOKEN"}
    windows = body["configs"][1]["config"]["mcpServers"]["hawk-filesystem"]
    separator = windows["args"].index("--")
    assert windows["args"][separator + 1:separator + 4] == ["cmd", "/c", "npx"]
    assert "set-cookie" not in response.headers
    assert response.headers.get("cache-control") == "no-store"


def test_the_config_for_one_client_with_a_credentials_file(release_dir):
    response = _client().get("/downloads/mcp-config", params={
        "client": "cursor", "os": "windows", "directory": "C:\\Users\\ana\\acme", "agent_id": "agent-1",
        "credentials_file": "C:\\Users\\ana\\.hawk-demo\\mcp-credentials.json",
    })
    assert response.status_code == 200, response.text
    [config] = response.json()["configs"]
    assert config["location"] == "%USERPROFILE%\\.cursor\\mcp.json"
    entry = config["config"]["mcpServers"]["hawk-filesystem"]
    assert "env" not in entry
    assert entry["args"][entry["args"].index("--credentials-file") + 1] == "C:\\Users\\ana\\.hawk-demo\\mcp-credentials.json"
    assert entry["args"][entry["args"].index("--client-app") + 1] == "cursor"
    assert entry["args"][-1] == "C:\\Users\\ana\\acme"


@pytest.mark.parametrize("query", ["server=github", "client=vscode", "os=linux", "agent_id=a%20b", "directory=a%0Ab"])
def test_the_config_refuses_what_it_cannot_make(release_dir, query):
    response = _client().get(f"/downloads/mcp-config?{query}")
    assert response.status_code == 422, (query, response.text)


def test_the_config_never_holds_a_key(release_dir, env):
    secret = _key(env, ["mcp"])
    # An app key is no way into the downloads either (they are public; the fence refuses the key), and is never echoed.
    with_key = _client().get("/downloads/mcp-config", headers={"Authorization": f"Bearer {secret}"})
    assert with_key.status_code == 403 and secret not in with_key.text
    text = _client().get("/downloads/mcp-config").text
    assert "hk_app_" not in text
    assert "REPLACE_WITH_HAWK_APP_KEY" in text


def test_the_api_and_the_proxy_make_the_same_config():
    """client-config.mjs and mcp_proxy_downloads.client_config are kept in step (needs node; skipped without it)."""

    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    module = Path(__file__).resolve().parents[3] / "packages" / "hawk-mcp-proxy" / "src" / "client-config.mjs"
    cases = [
        {"client": "claude-desktop", "platform": "macos", "gateway": "https://h.example/api"},
        {"client": "cursor", "platform": "windows", "gateway": "https://h.example/api", "directory": "C:\\x", "agentId": "agent-1"},
        {"client": "claude-desktop", "platform": "windows", "gateway": "http://10.0.0.5:8000", "credentialsFile": "C:\\c.json", "agentId": "a"},
    ]
    script = (
        f"import {{ buildClientConfig }} from {json.dumps(module.as_uri())};"
        f"console.log(JSON.stringify({json.dumps(cases)}.map((c) => buildClientConfig(c))));"
    )
    produced = json.loads(subprocess.run([node, "--input-type=module", "-e", script], check=True, capture_output=True, text=True).stdout)
    for case, from_node in zip(cases, produced):
        from_python = mcp.client_config(
            gateway=case["gateway"], client=case["client"], platform=case["platform"], directory=case.get("directory", ""),
            agent_id=case.get("agentId", ""), credentials_file=case.get("credentialsFile", ""),
        )
        assert from_python == from_node, case
