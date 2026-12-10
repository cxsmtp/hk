"""Deployments → AI sites (app/api/routers/extension_ai_sites.py, app/services/extension_ai_sites_service.py): the
built-in sites with their status, custom sites added and turned off per workspace or server-wide, what the extension
then gets in its policy sync and the public catalogue, the admin-only checks and the audit log."""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.models.user import UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import extension_ai_sites_service as sites
from app.services import extension_catalogue as catalogue


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'sites.sqlite3'}", connect_args={"check_same_thread": False})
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


CUSTOM = {"name": "Corp Assistant", "host_patterns": ["assistant.corp.example", "corp.example/ai"], "send_selectors": ["button.go"]}


def test_the_list_shows_every_built_in_site_and_the_hosts_for_managed_policy(env) -> None:
    client, _ = env
    headers = _register(client, "sites-owner@example.com")
    answer = client.get("/extension/ai-sites", headers=headers)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    ids = [site["appId"] for site in body["sites"]]
    for app_id in ("chatgpt", "claude", "deepseek", "mistral", "meta_ai", "character_ai", "huggingchat", "copilot", "qwen", "kimi",
                   "cursor_web", "phind", "pi", "groq", "openrouter", "google_ai_studio"):
        assert app_id in ids
    assert "generic_ai_app" not in ids
    assert all(site["kind"] == "builtin" and site["enabled"] for site in body["sites"])
    assert body["catalogueVersion"] == catalogue.SITE_PROFILES_VERSION
    assert body["builtinCatalogue"]["status"] == "verified"
    assert "*://chat.deepseek.com" in body["runtimeAllowedHosts"] and "*://huggingface.co" in body["runtimeAllowedHosts"]
    assert body["canManage"] is True and body["canManageServer"] is True


def test_a_custom_site_goes_to_this_workspace_s_extensions_and_is_audited(env) -> None:
    client, session_local = env
    headers = _register(client, "sites-a@example.com")
    other = _register(client, "sites-b@example.com")
    added = client.post("/extension/ai-sites", headers=headers, json=CUSTOM)
    assert added.status_code == 201, added.text
    site = added.json()
    assert site["appId"] == "corp_assistant" and site["kind"] == "custom" and site["scope"] == "workspace"
    assert site["hostPatterns"] == ["https://assistant.corp.example/*", "https://corp.example/ai*"]
    assert site["sendSelectors"] == ["button.go"]
    # No selectors given: the generic profile's catch typing, paste, drop and file inputs.
    assert "textarea" in site["inputSelectors"] and "input[type='file']" in site["uploadSelectors"]

    policy = client.get("/extension/policy-sync", headers=headers).json()
    profile = next(item for item in policy["site_profiles"] if item["app_id"] == "corp_assistant")
    assert catalogue.site_profile_problems(profile) == []
    assert policy["site_profiles"][-1]["app_id"] == catalogue.GENERIC_APP_ID
    assert policy["site_profiles_version"].startswith(f"{catalogue.SITE_PROFILES_VERSION}_")
    # The version is one the extension accepts (letters, digits, dot, dash, underscore; at most 40).
    assert len(policy["site_profiles_version"]) <= 40 and policy["site_profiles_version"].replace("_", "").replace(".", "").replace("-", "").isalnum()
    # Another workspace, and the public catalogue, never see it.
    assert "corp_assistant" not in [item["app_id"] for item in client.get("/extension/policy-sync", headers=other).json()["site_profiles"]]
    assert "corp_assistant" not in [item["app_id"] for item in client.get("/downloads/extension-catalogue").json()["site_profiles"]]
    hosts = client.get("/extension/ai-sites", headers=headers).json()["runtimeAllowedHosts"]
    assert "*://assistant.corp.example" in hosts and "*://corp.example" in hosts

    with session_local() as db:
        actions = [row.action for row in db.execute(select(AuditLog).where(AuditLog.resource_type == "extension_ai_site")).scalars()]
    assert actions == ["extension.ai_site.added"]


def test_turning_a_built_in_site_off_and_on(env) -> None:
    client, session_local = env
    headers = _register(client, "sites-off@example.com")
    off = client.patch("/extension/ai-sites/deepseek", headers=headers, json={"enabled": False})
    assert off.status_code == 200, off.text
    policy = client.get("/extension/policy-sync", headers=headers).json()
    assert policy["site_profiles_disabled"] == ["deepseek"]
    assert "deepseek" not in [item["app_id"] for item in policy["site_profiles"]]
    listed = {site["appId"]: site for site in client.get("/extension/ai-sites", headers=headers).json()["sites"]}
    assert listed["deepseek"]["enabled"] is False and listed["deepseek"]["scope"] == "workspace"
    # Only on or off for a built-in site; the generic profile is always on.
    assert client.patch("/extension/ai-sites/deepseek", headers=headers, json={"send_selectors": ["x"]}).status_code == 400
    assert client.patch("/extension/ai-sites/generic_ai_app", headers=headers, json={"enabled": False}).status_code == 400
    assert client.patch("/extension/ai-sites/deepseek", headers=headers, json={"enabled": True}).status_code == 200
    assert client.get("/extension/policy-sync", headers=headers).json()["site_profiles_disabled"] == []
    with session_local() as db:
        actions = [row.action for row in db.execute(select(AuditLog).where(AuditLog.resource_type == "extension_ai_site")).scalars()]
    assert actions == ["extension.ai_site.disabled", "extension.ai_site.enabled"]


def test_a_custom_site_is_changed_turned_off_and_removed(env) -> None:
    client, _ = env
    headers = _register(client, "sites-edit@example.com")
    assert client.post("/extension/ai-sites", headers=headers, json=CUSTOM).status_code == 201
    changed = client.patch("/extension/ai-sites/corp_assistant", headers=headers, json={"input_selectors": "div.editor\ntextarea#q"})
    assert changed.status_code == 200, changed.text
    assert changed.json()["inputSelectors"] == ["div.editor", "textarea#q"]
    client.patch("/extension/ai-sites/corp_assistant", headers=headers, json={"enabled": False})
    policy = client.get("/extension/policy-sync", headers=headers).json()
    assert "corp_assistant" not in [item["app_id"] for item in policy["site_profiles"]]
    assert "corp_assistant" in policy["site_profiles_disabled"]
    assert client.delete("/extension/ai-sites/corp_assistant", headers=headers).json() == {"ok": True}
    assert client.delete("/extension/ai-sites/corp_assistant", headers=headers).status_code == 404
    assert client.get("/extension/policy-sync", headers=headers).json()["site_profiles_disabled"] == []


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"name": "X", "host_patterns": ["http://chat.example.com"]}, "https sites only"),
        ({"name": "X", "host_patterns": ["*.com"]}, "not a host"),
        ({"name": "X", "host_patterns": []}, "At least one host"),
        ({"name": "", "host_patterns": ["chat.example.com"]}, "name"),
        ({"name": "X", "host_patterns": ["chat.deepseek.com"]}, "built-in site"),
        ({"name": "X", "host_patterns": ["huggingface.co/chat/models"]}, "built-in site"),
        ({"name": "X", "host_patterns": ["chat.example.com"], "send_selectors": ["a { color: red }"]}, "selector"),
        ({"name": "DeepSeek", "app_id": "deepseek", "host_patterns": ["chat.example.com"]}, "built-in site"),
    ],
)
def test_what_the_extension_would_refuse_is_refused_here(env, body, message) -> None:
    client, _ = env
    headers = _register(client, "sites-bad@example.com")
    answer = client.post("/extension/ai-sites", headers=headers, json=body)
    assert answer.status_code == 400, answer.text
    assert message in answer.json()["detail"]


def test_another_path_of_a_built_in_site_s_host_can_be_added(env) -> None:
    client, _ = env
    headers = _register(client, "sites-path@example.com")
    answer = client.post("/extension/ai-sites", headers=headers, json={"name": "HF Spaces chat", "host_patterns": ["huggingface.co/spaces"]})
    assert answer.status_code == 201, answer.text
    assert answer.json()["hostPatterns"] == ["https://huggingface.co/spaces*"]


def test_only_admins_change_sites_and_only_settings_admins_server_wide(env) -> None:
    client, session_local = env
    headers = _register(client, "sites-roles@example.com")
    # Server-wide: every workspace and the public catalogue get it.
    shared = client.post("/extension/ai-sites", headers=headers, json={**CUSTOM, "name": "Lab chat", "scope": "server"})
    assert shared.status_code == 201, shared.text
    assert shared.json()["scope"] == "server"
    other = _register(client, "sites-roles-2@example.com")
    assert "lab_chat" in [item["app_id"] for item in client.get("/extension/policy-sync", headers=other).json()["site_profiles"]]
    assert "lab_chat" in [item["app_id"] for item in client.get("/downloads/extension-catalogue").json()["site_profiles"]]
    # One workspace turns the server-wide site off for itself only.
    assert client.patch("/extension/ai-sites/lab_chat", headers=other, json={"enabled": False}).status_code == 200
    assert "lab_chat" in client.get("/extension/policy-sync", headers=other).json()["site_profiles_disabled"]
    assert "lab_chat" not in client.get("/extension/policy-sync", headers=headers).json()["site_profiles_disabled"]

    _set_role(session_local, headers, "operator")
    assert client.get("/extension/ai-sites", headers=headers).json()["canManage"] is False
    assert client.post("/extension/ai-sites", headers=headers, json=CUSTOM).status_code == 403
    assert client.patch("/extension/ai-sites/deepseek", headers=headers, json={"enabled": False}).status_code == 403
    assert client.delete("/extension/ai-sites/lab_chat?scope=server", headers=headers).status_code == 403


def test_the_rows_layer_over_the_built_in_catalogue_in_order() -> None:
    class FakeDb:
        pass

    rows = [
        {"app_id": "lab", "enabled": True, "profile": {**catalogue.SITE_PROFILES[0], "app_id": "lab", "name": "Lab", "host_patterns": ["https://lab.example.com/*"]}},
        {"app_id": "chatgpt", "enabled": False, "profile": {}},
        {"app_id": "chatgpt", "enabled": True, "profile": {}},  # the tenant's row wins over the server-wide one
        {"app_id": "broken", "enabled": True, "profile": {"app_id": "broken", "host_patterns": ["ftp://x/*"]}},
    ]
    original = sites.catalogue_layers
    sites.catalogue_layers = lambda db, tenant_id: rows  # type: ignore[assignment]
    try:
        resolved = catalogue.resolve_site_catalogue(FakeDb(), tenant_id="t1")
    finally:
        sites.catalogue_layers = original  # type: ignore[assignment]
    ids = [item["app_id"] for item in resolved["profiles"]]
    assert "chatgpt" in ids and "lab" in ids and "broken" not in ids
    assert ids[-1] == catalogue.GENERIC_APP_ID and ids.index("lab") == len(ids) - 2
    assert resolved["disabled"] == []
    assert catalogue.catalogue_payload()["site_profiles_disabled"] == []


@pytest.mark.parametrize(
    ("typed", "pattern"),
    [
        ("chat.example.com", "https://chat.example.com/*"),
        ("https://Chat.Example.com/", "https://chat.example.com/*"),
        ("*.example.ai", "https://*.example.ai/*"),
        ("example.com/assistant", "https://example.com/assistant*"),
        ("example.com/tools/", "https://example.com/tools/*"),
    ],
)
def test_host_patterns_as_administrators_type_them(typed, pattern) -> None:
    assert sites.normalize_host_pattern(typed) == pattern
