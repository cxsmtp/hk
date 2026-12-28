"""Model endpoints per AI system and application keys for the gateway.

app/services/model_endpoint_service.py, app/services/gateway_app_key_service.py, app/api/routers/ai_system_connectivity.py,
app/core/app_key_fence.py and the gateway's routing (llm_gateway_service._load_provider). The upstream model is a fake
behind httpx.MockTransport; keys and credentials are made at test time.
"""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.models.enforcement import EnforcementEvent
from app.db.models.model_endpoint import AISystemModelEndpoint, GatewayAppKey
from app.db.models.policy import PolicyVersion
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.core.app_key_fence import GATE_CHECK_PATH
from app.main import app
from app.services import gateway_app_key_service, model_endpoint_service
from app.services.connector_secret_service import decrypt_connector_secrets
from tests.test_llm_gateway_integration import _create_ai_system, _create_policy_version, _headers, _register_owner


CLEAN_TEXT = "".join(f"Control review step {index} is complete and documented. " for index in range(6))
UPSTREAM_BASE = "http://10.20.30.40:8000/v1"
GLOBAL_BASE = "https://global-llm.example.com/v1"
FT_MODEL = "llama-3-8b-hawk-ft"


def _api_routes(routes, prefix: str = ""):
    """Every route of the app as (path, route), through included routers (as tests/test_iam_equivalence.py)."""
    for route in routes:
        original = getattr(route, "original_router", None)
        if original is not None:
            yield from _api_routes(original.routes, prefix + (route.include_context.prefix or ""))
        elif getattr(route, "path", None):
            yield prefix + route.path, route


def _fake_credential() -> str:
    return "sk-test-" + secrets.token_hex(12)


class _Upstream:
    """A fake model server: records each request, answers a chat completion (or SSE when asked to stream)."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.error_body = ""

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status, content=self.error_body.encode())
        body = json.loads(request.content or b"{}")
        model = body.get("model") or "unknown"
        if body.get("stream"):
            events = [
                {"choices": [{"delta": {"role": "assistant"}}]},
                *({"choices": [{"delta": {"content": CLEAN_TEXT[i : i + 9]}}]} for i in range(0, len(CLEAN_TEXT), 9)),
                {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 9, "total_tokens": 12}},
            ]
            payload = "".join(f"data: {json.dumps(event)}\n\n" for event in events) + "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=payload.encode())
        return httpx.Response(
            200,
            json={"id": "cmpl-1", "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": CLEAN_TEXT}}]},
        )


@pytest.fixture()
def env(tmp_path, monkeypatch: pytest.MonkeyPatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'endpoints.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    upstream = _Upstream()
    real_client = httpx.Client
    monkeypatch.setattr(
        "app.services.brain.providers.openai_provider.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(upstream.handler), **kwargs),
    )
    resolved: dict[str, list[str]] = {}
    monkeypatch.setattr(model_endpoint_service, "resolve_host", lambda host: resolved.get(host, []))
    monkeypatch.setattr(settings, "native_control_framework", False)
    monkeypatch.setattr(settings, "trusted_control_selector", False)
    gateway_app_key_service.app_key_rate_limiter.reset()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    owner = _register_owner(client, email=f"endpoint-owner-{secrets.token_hex(3)}@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, session_local=session_local)
    policy_version_id = _create_policy_version(client, headers=headers)
    try:
        yield {
            "client": client,
            "SessionLocal": session_local,
            "headers": headers,
            "tenant_id": owner["tenant_id"],
            "ai_system_id": ai_system_id,
            "policy_version_id": policy_version_id,
            "upstream": upstream,
            "resolved": resolved,
            "monkeypatch": monkeypatch,
        }
    finally:
        client.close()
        app.dependency_overrides.clear()
        gateway_app_key_service.app_key_rate_limiter.reset()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _put_endpoint(env, **overrides) -> Any:
    body = {
        "provider_kind": "openai_compatible",
        "base_url": UPSTREAM_BASE,
        "model_name": FT_MODEL,
        "model_version_label": "ft-2026-11",
        "allow_plain_http": True,
        "timeout_secs": 20,
        **overrides,
    }
    return env["client"].put(f"/ai-systems/{env['ai_system_id']}/model-endpoint", headers=env["headers"], json=body)


def _chat_body(env, **extra) -> dict[str, Any]:
    return {
        "ai_system_id": env["ai_system_id"],
        "policy_version_id": env["policy_version_id"],
        "messages": [{"role": "user", "content": "Summarize approved controls."}],
        **extra,
    }


def _make_key(env, **overrides) -> tuple[dict[str, Any], str]:
    body = {"name": "claims-bot", "policy_version_id": env["policy_version_id"], **overrides}
    response = env["client"].post(f"/ai-systems/{env['ai_system_id']}/app-keys", headers=env["headers"], json=body)
    assert response.status_code == 200, response.text
    return response.json()["key"], response.json()["secret"]


# --------------------------------------------------------------------------
# Model endpoint CRUD, encryption at rest, validation
# --------------------------------------------------------------------------


def test_endpoint_crud_keeps_the_credential_encrypted_and_never_returns_it(env) -> None:
    credential = _fake_credential()
    response = _put_endpoint(env, credential=credential)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["has_credential"] is True and body["credential_last4"] == credential[-4:]
    assert credential not in response.text
    assert body["gateway_provider"] == "openai_compatible" and body["model_name"] == FT_MODEL

    with env["SessionLocal"]() as db:
        row = db.scalar(select(AISystemModelEndpoint))
        assert credential not in str(row.credential_encrypted)
        assert decrypt_connector_secrets(row.credential_encrypted) == {"api_key": credential}
        audits = db.scalars(select(AuditLog).where(AuditLog.action.like("ai_system.model_endpoint.%"))).all()
        assert [a.action for a in audits] == ["ai_system.model_endpoint.created"]
        assert credential not in json.dumps(audits[0].payload)

    got = env["client"].get(f"/ai-systems/{env['ai_system_id']}/model-endpoint", headers=env["headers"])
    assert got.status_code == 200 and credential not in got.text
    assert got.json()["endpoint"]["credential_last4"] == credential[-4:]

    # Updating without a credential keeps it; clear_credential removes it.
    updated = _put_endpoint(env, model_name="other-model")
    assert updated.json()["has_credential"] is True and updated.json()["model_name"] == "other-model"
    cleared = _put_endpoint(env, clear_credential=True)
    assert cleared.json()["has_credential"] is False

    deleted = env["client"].delete(f"/ai-systems/{env['ai_system_id']}/model-endpoint", headers=env["headers"])
    assert deleted.status_code == 200
    assert env["client"].get(f"/ai-systems/{env['ai_system_id']}/model-endpoint", headers=env["headers"]).json()["endpoint"] is None


@pytest.mark.parametrize(
    "overrides, fragment",
    [
        ({"provider_kind": "bedrock"}, "not supported yet"),
        ({"provider_kind": "cohere"}, "Provider kind must be one of"),
        ({"base_url": "ftp://10.0.0.5/v1"}, "http:// or https://"),
        ({"base_url": "http://169.254.169.254/latest"}, "metadata"),
        ({"base_url": "http://169.254.10.1:8080/v1"}, "metadata"),
        ({"base_url": "http://[fd00:ec2::254]/v1"}, "metadata"),
        ({"base_url": "http://[::ffff:169.254.169.254]/v1"}, "metadata"),
        ({"base_url": "http://metadata.google.internal/computeMetadata/v1"}, "metadata"),
        ({"base_url": "http://user:pw@10.0.0.5/v1"}, "user name or password"),
        ({"base_url": "http://10.0.0.5/v1?api_key=x"}, "query string"),
        ({"base_url": ""}, "base URL is required"),
        ({"provider_kind": "azure_openai", "base_url": "https://x.openai.azure.com", "credential": "k" * 12}, "deployment"),
        ({"provider_kind": "openai", "base_url": ""}, "credential is required"),
        ({"timeout_secs": 0}, "timeout"),
    ],
)
def test_endpoint_validation_refuses_unsafe_or_incomplete_settings(env, overrides, fragment) -> None:
    response = _put_endpoint(env, **overrides)
    assert response.status_code == 422, response.text
    assert fragment in response.json()["detail"]["message"]


def test_endpoint_refuses_names_that_resolve_to_metadata_but_allows_private_ranges(env) -> None:
    env["resolved"]["rebind.example.com"] = ["169.254.169.254"]
    refused = _put_endpoint(env, base_url="http://rebind.example.com/v1")
    assert refused.status_code == 422 and "metadata" in refused.json()["detail"]["message"]
    for url in ("http://10.0.0.5:8000/v1", "http://192.168.1.20:11434/v1", "http://172.16.4.4/v1", "http://localhost:1234/v1"):
        assert _put_endpoint(env, base_url=url).status_code == 200, url
    env["resolved"]["vllm.internal"] = ["10.1.2.3"]
    assert _put_endpoint(env, base_url="https://vllm.internal/v1").status_code == 200


def test_endpoint_routes_need_gateway_manage() -> None:
    seen = 0
    for path, route in _api_routes(app.routes):
        if hasattr(route, "dependant") and ("/model-endpoint" in path or "/app-keys" in path):
            seen += 1
            permissions = [
                getattr(dep.call, "permissions", None) for dep in route.dependant.dependencies if getattr(dep.call, "permissions", None)
            ]
            assert permissions == [("gateway.manage",)], path
    assert seen == 7


def test_connection_test_reports_latency_and_model_and_hides_upstream_bodies(env) -> None:
    credential = _fake_credential()
    _put_endpoint(env, credential=credential)
    url = f"/ai-systems/{env['ai_system_id']}/model-endpoint/test"
    ok = env["client"].post(url, headers=env["headers"])
    assert ok.status_code == 200, ok.text
    result = ok.json()
    assert result["ok"] is True and result["model_reported"] == FT_MODEL and result["latency_ms"] >= 0
    sent = env["upstream"].requests[-1]
    assert str(sent.url) == f"{UPSTREAM_BASE}/chat/completions"
    assert sent.headers["authorization"] == f"Bearer {credential}"

    env["upstream"].status = 401
    env["upstream"].error_body = f"invalid key {credential} for org secret-org"
    failed = env["client"].post(url, headers=env["headers"]).json()
    assert failed["ok"] is False
    assert "401" in failed["error"] and credential not in json.dumps(failed) and "secret-org" not in json.dumps(failed)
    stored = env["client"].get(f"/ai-systems/{env['ai_system_id']}/model-endpoint", headers=env["headers"]).json()["endpoint"]
    assert stored["last_test_ok"] is False and credential not in json.dumps(stored)


# --------------------------------------------------------------------------
# Routing: the AI system's endpoint, else the global settings; guards still apply
# --------------------------------------------------------------------------


def test_gateway_routes_calls_to_the_ai_systems_endpoint(env) -> None:
    credential = _fake_credential()
    _put_endpoint(env, credential=credential)
    response = env["client"].post(
        "/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env, model="gpt-4o")
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["choices"][0]["message"]["content"] == CLEAN_TEXT.strip()
    assert body["model"] == FT_MODEL and body["hawk"]["provider"] == "openai_compatible"
    sent = env["upstream"].requests[-1]
    assert str(sent.url) == f"{UPSTREAM_BASE}/chat/completions"
    assert sent.headers["authorization"] == f"Bearer {credential}"
    # The endpoint's model is called, whatever the caller named.
    assert json.loads(sent.content)["model"] == FT_MODEL


def test_without_an_endpoint_the_global_settings_apply(env) -> None:
    monkeypatch = env["monkeypatch"]
    monkeypatch.setattr(settings, "openai_base_url", GLOBAL_BASE)
    monkeypatch.setattr(settings, "openai_api_key", "global-" + secrets.token_hex(6))
    monkeypatch.setattr(settings, "openai_model", "gpt-global")
    response = env["client"].post("/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env))
    assert response.status_code == 200, response.text
    assert str(env["upstream"].requests[-1].url) == f"{GLOBAL_BASE}/chat/completions"
    assert response.json()["hawk"]["provider"] == "openai"


def test_plain_http_endpoint_needs_its_flag_and_the_provider_allowlist_still_applies(env) -> None:
    _put_endpoint(env, allow_plain_http=False)
    refused = env["client"].post("/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env))
    assert refused.status_code != 200
    assert env["upstream"].requests == []

    _put_endpoint(env, allow_plain_http=True)
    with env["SessionLocal"]() as db:
        policy = db.get(PolicyVersion, env["policy_version_id"])
        policy.scope = {**dict(policy.scope or {}), "llm_gateway_security": {"provider_allowlist": ["openai"]}}
        db.commit()
    blocked = env["client"].post("/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env))
    assert blocked.status_code == 403, blocked.text
    assert env["upstream"].requests == []

    with env["SessionLocal"]() as db:
        policy = db.get(PolicyVersion, env["policy_version_id"])
        policy.scope = {**dict(policy.scope or {}), "llm_gateway_security": {"provider_allowlist": ["openai_compatible"]}}
        db.commit()
    allowed = env["client"].post("/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env))
    assert allowed.status_code == 200, allowed.text


def test_turned_off_endpoint_refuses_rather_than_falling_back(env) -> None:
    _put_endpoint(env, enabled=False)
    response = env["client"].post("/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env))
    assert response.status_code == 400 and "turned off" in response.text
    assert env["upstream"].requests == []


def test_streaming_through_an_openai_compatible_endpoint(env) -> None:
    _put_endpoint(env)
    response = env["client"].post(
        "/openai-compatible/v1/chat/completions", headers=env["headers"], json=_chat_body(env, stream=True)
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/event-stream")
    frames = [block[len("data: ") :] for block in response.text.split("\n\n") if block.strip()]
    assert frames[-1] == "[DONE]"
    chunks = [json.loads(frame) for frame in frames[:-1]]
    content = "".join(c["choices"][0]["delta"].get("content") or "" for c in chunks if c.get("choices"))
    assert content == CLEAN_TEXT
    assert chunks[-1]["hawk"]["provider"] == "openai_compatible"
    assert json.loads(env["upstream"].requests[-1].content)["stream"] is True


# --------------------------------------------------------------------------
# Application keys
# --------------------------------------------------------------------------


def test_app_key_is_shown_once_and_stored_hashed(env) -> None:
    key, secret = _make_key(env)
    assert secret.startswith("hk_app_") and secret.startswith(key["key_prefix"] + "_")
    assert key["state"] == "active" and key["scopes"] == list(gateway_app_key_service.DEFAULT_APP_KEY_SCOPES)
    listing = env["client"].get(f"/ai-systems/{env['ai_system_id']}/app-keys", headers=env["headers"])
    assert listing.status_code == 200 and secret not in listing.text
    assert listing.json()["items"][0]["key_prefix"] == key["key_prefix"]
    with env["SessionLocal"]() as db:
        row = db.scalar(select(GatewayAppKey))
        assert row.key_hash == gateway_app_key_service.hash_key(secret) and secret not in row.key_hash
        audit = db.scalar(select(AuditLog).where(AuditLog.action == "ai_system.app_key.created"))
        assert audit is not None and secret not in json.dumps(audit.payload)


def test_app_key_calls_the_gateway_bound_to_its_ai_system(env) -> None:
    _put_endpoint(env)
    key, secret = _make_key(env)
    bare = {"messages": [{"role": "user", "content": "Summarize approved controls."}]}
    by_bearer = env["client"].post("/openai-compatible/v1/chat/completions", headers={"Authorization": f"Bearer {secret}"}, json=bare)
    assert by_bearer.status_code == 200, by_bearer.text
    assert by_bearer.json()["model"] == FT_MODEL
    by_header = env["client"].post("/llm-gateway/v1/chat/completions", headers={"X-Hawk-App-Key": secret}, json=bare)
    assert by_header.status_code == 200, by_header.text
    matching = env["client"].post(
        "/openai-compatible/v1/chat/completions", headers={"Authorization": f"Bearer {secret}"}, json=_chat_body(env)
    )
    assert matching.status_code == 200, matching.text

    native = env["client"].post(
        "/llm-gateway/request",
        headers={"X-Hawk-App-Key": secret},
        json={"actor_id": "claims-bot", "prompt": "Summarize approved controls."},
    )
    assert native.status_code == 200, native.text
    assert native.json()["model"] == FT_MODEL

    with env["SessionLocal"]() as db:
        assert db.get(GatewayAppKey, key["id"]).last_used_at is not None


@pytest.mark.parametrize(
    "body_patch",
    [
        {"ai_system_id": "another-system"},
        {"policy_version_id": "another-policy"},
        {"metadata": {"ai_system_id": "another-system"}},
        {"tenant_id": "another-tenant"},
    ],
)
def test_app_key_refuses_body_ids_that_differ_from_the_key(env, body_patch) -> None:
    _put_endpoint(env)
    _, secret = _make_key(env)
    body = {"messages": [{"role": "user", "content": "Summarize approved controls."}], **body_patch}
    response = env["client"].post("/openai-compatible/v1/chat/completions", headers={"Authorization": f"Bearer {secret}"}, json=body)
    assert response.status_code == 403, response.text
    assert env["upstream"].requests == []


def test_revoked_expired_unknown_and_principal_less_keys_are_refused(env) -> None:
    _put_endpoint(env)
    url = "/openai-compatible/v1/chat/completions"
    bare = {"messages": [{"role": "user", "content": "Summarize approved controls."}]}

    unknown = env["client"].post(url, headers={"Authorization": f"Bearer hk_app_{secrets.token_hex(6)}_{secrets.token_urlsafe(16)}"}, json=bare)
    assert unknown.status_code == 401

    key, secret = _make_key(env)
    revoked = env["client"].post(f"/ai-systems/{env['ai_system_id']}/app-keys/{key['id']}/revoke", headers=env["headers"])
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked"
    after = env["client"].post(url, headers={"Authorization": f"Bearer {secret}"}, json=bare)
    assert after.status_code == 401 and after.json()["detail"]["code"] == "app_key_revoked"
    with env["SessionLocal"]() as db:
        # Revoking the key turns its service principal off as well.
        assert db.get(User, key["service_principal"]["user_id"]).is_active is False
        audit = db.scalar(select(AuditLog).where(AuditLog.action == "ai_system.app_key.revoked"))
        assert audit.payload["service_principal"] == f"service:app-key:{key['key_prefix']}"

    key, secret = _make_key(env)
    with env["SessionLocal"]() as db:
        db.get(GatewayAppKey, key["id"]).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    expired = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert expired.status_code == 401 and expired.json()["detail"]["code"] == "app_key_expired"

    # A key whose service principal is off, or gone, is refused.
    key, secret = _make_key(env)
    with env["SessionLocal"]() as db:
        db.get(User, key["service_principal"]["user_id"]).is_active = False
        db.commit()
    principal_off = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert principal_off.status_code == 401 and principal_off.json()["detail"]["code"] == "app_key_without_principal"
    key, secret = _make_key(env)
    with env["SessionLocal"]() as db:
        db.get(GatewayAppKey, key["id"]).service_user_id = None
        db.commit()
    unlinked = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert unlinked.status_code == 401 and unlinked.json()["detail"]["code"] == "app_key_without_principal"
    assert env["upstream"].requests == []


# --------------------------------------------------------------------------
# The key's service principal
# --------------------------------------------------------------------------


def test_key_keeps_working_when_its_creator_loses_access_or_leaves(env) -> None:
    _put_endpoint(env)
    key, secret = _make_key(env)
    url = "/openai-compatible/v1/chat/completions"
    bare = {"messages": [{"role": "user", "content": "Summarize approved controls."}]}
    creator_id = key["created_by_user_id"]
    with env["SessionLocal"]() as db:
        # The creator no longer holds gateway.operate ...
        membership = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == creator_id))
        membership.role = "viewer"
        db.commit()
    assert env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare).status_code == 200
    with env["SessionLocal"]() as db:
        # ... and then leaves.
        db.get(User, creator_id).is_active = False
        db.commit()
    response = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert response.status_code == 200, response.text
    native = env["client"].post("/llm-gateway/request", headers={"X-Hawk-App-Key": secret}, json={"actor_id": "claims-bot", "prompt": "Summarize approved controls."})
    assert native.status_code == 200, native.text
    with env["SessionLocal"]() as db:
        row = db.get(GatewayAppKey, key["id"])
        assert row.created_by_user_id == creator_id  # kept for the audit trail
        assert row.revoked_at is None


def test_gateway_evidence_names_the_service_principal_not_the_creator(env) -> None:
    _put_endpoint(env)
    key, secret = _make_key(env)
    actor = f"service:app-key:{key['key_prefix']}"
    principal_id = key["service_principal"]["user_id"]
    assert key["service_principal"] == {
        "user_id": principal_id,
        "actor": actor,
        "display_name": "Application key: claims-bot",
        "kind": "application_key",
    }
    bare = {"messages": [{"role": "user", "content": "Summarize approved controls."}]}
    chat = env["client"].post("/openai-compatible/v1/chat/completions", headers={"X-Hawk-App-Key": secret}, json=bare)
    assert chat.status_code == 200, chat.text
    native = env["client"].post("/llm-gateway/request", headers={"X-Hawk-App-Key": secret}, json={"actor_id": "claims-bot", "prompt": "Summarize approved controls."})
    assert native.status_code == 200, native.text
    with env["SessionLocal"]() as db:
        events = db.scalars(select(EnforcementEvent).order_by(EnforcementEvent.timestamp)).all()
        assert len(events) == 2
        for event in events:
            assert event.actor_type == "system" and event.actor_id == actor
            trace = event.final_actions["_trace"]
            assert trace["identity_type"] == "service" and trace["user_id"] is None
            assert trace["service_principal"]["key_name"] == "claims-bot"
            assert trace["service_principal"]["key_prefix"] == key["key_prefix"]
            assert trace["service_principal"]["user_id"] == principal_id
            audit = db.get(AuditLog, event.audit_log_id)
            assert audit.actor_type == "system" and audit.actor_user_id == principal_id
            assert key["created_by_user_id"] not in json.dumps(trace)
        request_check = events[1].final_actions["_trace"]["pre_action_governance_check"]
        assert request_check["actor"] == {"identity_id": actor, "identity_type": "service", "user_id": None}
        assert request_check["authority"]["authority_type"] == "service_principal"
        assert request_check["authority"]["verified"] is True
        # No gateway audit entry names the person who made the key.
        assert db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.actor_user_id == key["created_by_user_id"], AuditLog.action.like("llm_gateway.%"))) == 0


def test_service_principal_cannot_sign_in_and_is_not_a_person(env, monkeypatch) -> None:
    from app.core.security import create_access_token
    from app.services import activation_service

    key, secret = _make_key(env)
    _make_key(env, name="second-bot")
    principal_id = key["service_principal"]["user_id"]
    with env["SessionLocal"]() as db:
        principal = db.get(User, principal_id)
        assert principal.is_service_account is True
        assert principal.email == f"{key['key_prefix']}@app-keys.service.invalid"
        assert principal.hashed_password.startswith("!")
        assert db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == principal_id)) is None
        email = principal.email
        # Even with a password set by someone, the principal never signs in with it.
        from app.core.security import get_password_hash

        principal.hashed_password = get_password_hash("correct-Horse-2026")
        db.commit()
    login = env["client"].post("/auth/login", json={"email": email, "password": "correct-Horse-2026"})
    assert login.status_code == 401
    # A token naming the principal is refused everywhere.
    forged = create_access_token(principal_id, tenant_id=env["tenant_id"], role="owner")
    for path in ("/auth/me", "/ai-systems"):
        response = env["client"].get(path, headers={"Authorization": f"Bearer {forged}", "X-Tenant-ID": env["tenant_id"]})
        assert response.status_code == 401, (path, response.text)
    # Not in Settings -> People ...
    people = env["client"].get("/iam/people", headers=env["headers"])
    assert people.status_code == 200, people.text
    assert "app-keys.service.invalid" not in people.text and principal_id not in people.text
    # ... not invited as one ...
    invite = env["client"].post("/iam/people", headers=env["headers"], json={"email": email, "role": "viewer"})
    assert invite.status_code == 409, invite.text
    # ... and no licence seat: with a limit of two active users, the owner and two keys' principals still leave room.
    monkeypatch.setattr(activation_service, "tenant_limits", lambda db: (None, 2))
    with env["SessionLocal"]() as db:
        activation_service.assert_may_add_member(db, env["tenant_id"])


def test_service_principal_is_refused_by_single_sign_on(env, monkeypatch) -> None:
    from app.services import account_security, oidc_auth_service

    key, _ = _make_key(env)
    with env["SessionLocal"]() as db:
        email = db.get(User, key["service_principal"]["user_id"]).email
        monkeypatch.setattr(oidc_auth_service, "identity_problem", lambda row, identity: None)
        monkeypatch.setattr(account_security, "policy", lambda db: type("P", (), {"sso_provision": "create", "sso_role": "viewer"})())

        class _Provider:
            issuer = "https://idp.example.test"
            tenant_id = env["tenant_id"]

        with pytest.raises(oidc_auth_service.OIDCError):
            oidc_auth_service.resolve_user(db, _Provider(), {"sub": "abc", "email": email, "verified": True})
        assert db.get(User, key["service_principal"]["user_id"]).sso_subject is None


def test_service_principal_does_not_pass_as_a_person_in_the_gateway(env) -> None:
    """The gateway accepts the principal only for its own key's tenant and AI system, and only while the key is live."""
    from app.services.llm_gateway_service import _resolve_gateway_actor

    key, _ = _make_key(env)
    principal_id = key["service_principal"]["user_id"]
    with env["SessionLocal"]() as db:
        actor_type, actor_id, _, service = _resolve_gateway_actor(
            db, tenant_id=env["tenant_id"], trusted_actor_user_id=principal_id, claimed_actor_type="human",
            claimed_actor_id="", ai_system_id=env["ai_system_id"],
        )
        assert (actor_type, actor_id) == ("system", f"service:app-key:{key['key_prefix']}") and service is not None
        for tenant_id, ai_system_id in ((env["tenant_id"], "another-system"), ("another-tenant", env["ai_system_id"])):
            with pytest.raises(ValueError):
                _resolve_gateway_actor(
                    db, tenant_id=tenant_id, trusted_actor_user_id=principal_id, claimed_actor_type="human",
                    claimed_actor_id="", ai_system_id=ai_system_id,
                )
        db.get(GatewayAppKey, key["id"]).revoked_at = datetime.now(timezone.utc)
        db.flush()
        with pytest.raises(ValueError):
            _resolve_gateway_actor(
                db, tenant_id=env["tenant_id"], trusted_actor_user_id=principal_id, claimed_actor_type="human",
                claimed_actor_id="", ai_system_id=env["ai_system_id"],
            )


def test_app_key_scopes_and_rate_limit(env) -> None:
    _put_endpoint(env)
    bare = {"messages": [{"role": "user", "content": "Summarize approved controls."}]}
    _, narrow = _make_key(env, scopes=["llm_gateway"])
    out_of_scope = env["client"].post("/openai-compatible/v1/chat/completions", headers={"X-Hawk-App-Key": narrow}, json=bare)
    assert out_of_scope.status_code == 403 and out_of_scope.json()["detail"]["code"] == "app_key_scope"

    _, limited = _make_key(env, rate_limit_per_minute=2)
    statuses = [
        env["client"].post("/openai-compatible/v1/chat/completions", headers={"X-Hawk-App-Key": limited}, json=bare).status_code
        for _ in range(3)
    ]
    assert statuses == [200, 200, 429]


def test_app_key_cannot_reach_any_other_route(env) -> None:
    _, secret = _make_key(env)
    allowed = {(path, "POST") for path in gateway_app_key_service.APP_KEY_ROUTE_SCOPES}
    checked = 0
    for path, route in _api_routes(app.routes):
        methods = set(getattr(route, "methods", None) or set())
        concrete = path
        while "{" in concrete:
            start = concrete.index("{")
            concrete = concrete[:start] + "x" + concrete[concrete.index("}", start) + 1 :]
        for method in sorted(methods - {"HEAD", "OPTIONS"}) or ["GET"]:
            if (path, method) in allowed:
                continue
            if path == GATE_CHECK_PATH:
                continue  # the private access gate's yes/no (app/core/app_key_fence.py): acts on nothing
            for headers in ({"Authorization": f"Bearer {secret}"}, {"X-Hawk-App-Key": secret}):
                response = env["client"].request(method, concrete, headers=headers)
                assert response.status_code == 403, (method, concrete, response.status_code)
                assert response.json()["detail"]["code"] == "app_key_route_not_allowed", (method, concrete)
                checked += 1
    assert checked > 500
    # The same key with a tenant header, and next to a person's own token, still reaches nothing else.
    for headers in (
        {"X-Hawk-App-Key": secret, "X-Tenant-ID": env["tenant_id"]},
        {"X-Hawk-App-Key": secret, **env["headers"]},
    ):
        assert env["client"].get("/ai-systems", headers=headers).status_code == 403
        assert env["client"].post(f"/ai-systems/{env['ai_system_id']}/app-keys", headers=headers, json={"name": "x"}).status_code == 403


def test_native_routes_still_require_ids_without_an_app_key(env) -> None:
    response = env["client"].post(
        "/llm-gateway/request",
        headers=env["headers"],
        json={"tenant_id": env["tenant_id"], "ai_system_id": env["ai_system_id"], "actor_id": "a", "prompt": "hello"},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "policy_version_id"]


def test_python_helper_calls_the_gateway_with_an_app_key() -> None:
    """packages/hawk-sdk-python/hawk_gateway.py against a fake gateway."""
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "hawk_gateway", Path(__file__).resolve().parents[3] / "packages" / "hawk-sdk-python" / "hawk_gateway.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    app_key = f"hk_app_{secrets.token_hex(6)}_{secrets.token_urlsafe(16)}"
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if json.loads(request.content)["messages"][0]["content"] == "blocked":
            return httpx.Response(403, json={"detail": {"error": {"code": "hawk_policy_block"}}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "hawk": {"final_decision": "allow"}})

    with module.HawkGateway("http://hawk.test/", app_key=app_key, transport=httpx.MockTransport(handler)) as gateway:
        answer = gateway.chat_completions([{"role": "user", "content": "hi"}])
        assert answer["hawk"]["final_decision"] == "allow"
        with pytest.raises(module.HawkGatewayError) as refused:
            gateway.chat_completions([{"role": "user", "content": "blocked"}])
        assert refused.value.status == 403
    assert str(seen[0].url) == "http://hawk.test/openai-compatible/v1/chat/completions"
    assert seen[0].headers["authorization"] == f"Bearer {app_key}"
    with pytest.raises(ValueError):
        module.HawkGateway("http://hawk.test", app_key="not-a-key")


def test_migration_0119_gives_every_key_a_service_principal_and_downgrades(tmp_path) -> None:
    from importlib import import_module
    from pathlib import Path

    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect, text

    api_root = Path(__file__).resolve().parents[1]
    config = Config(str(api_root / "app/db/migrations/alembic.ini"))
    config.set_main_option("script_location", str(api_root / "app/db/migrations"))
    script = ScriptDirectory.from_config(config)
    assert script.get_revision("0119_app_key_service_principals").down_revision == "0118_output_drift"

    migration = import_module("app.db.migrations.versions.0119_app_key_service_principals")
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    with engine.begin() as connection:
        # The two tables as 0118 left them (the columns this migration reads and writes).
        connection.execute(text(
            "CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, email VARCHAR(320) NOT NULL UNIQUE, hashed_password VARCHAR(255) NOT NULL,"
            " full_name VARCHAR(255) NOT NULL, is_active BOOLEAN NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE gateway_app_keys (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255) NOT NULL, key_prefix VARCHAR(32) NOT NULL,"
            " created_by_user_id VARCHAR(36) NOT NULL, revoked_at DATETIME)"
        ))
        connection.execute(text(
            "INSERT INTO users VALUES ('creator', 'creator@example.com', 'x', 'Creator', 1, '2026-01-01', '2026-01-01')"
        ))
        connection.execute(text(
            "INSERT INTO gateway_app_keys VALUES ('k1', 'claims-bot', 'hk_app_aaaaaaaaaaaa', 'creator', NULL),"
            " ('k2', 'old-bot', 'hk_app_bbbbbbbbbbbb', 'creator', '2026-02-01')"
        ))
        migration.op = Operations(MigrationContext.configure(connection))  # type: ignore[attr-defined]
        migration.upgrade()
        assert "is_service_account" in {column["name"] for column in inspect(connection).get_columns("users")}
        links = dict(connection.execute(text("SELECT id, service_user_id FROM gateway_app_keys")).all())
        assert all(links.values()) and len(set(links.values())) == 2
        principals = {
            row.id: row
            for row in connection.execute(
                text("SELECT id, email, hashed_password, full_name, is_active FROM users WHERE is_service_account = 1")
            )
        }
        assert set(principals) == set(links.values())
        live, revoked = principals[links["k1"]], principals[links["k2"]]
        assert live.email == "hk_app_aaaaaaaaaaaa@app-keys.service.invalid" and live.full_name == "Application key: claims-bot"
        assert live.hashed_password.startswith("!") and live.is_active and not revoked.is_active
        assert connection.execute(text("SELECT is_service_account FROM users WHERE id = 'creator'")).scalar() == 0

        migration.downgrade()
        assert "service_user_id" not in {column["name"] for column in inspect(connection).get_columns("gateway_app_keys")}
        assert "is_service_account" not in {column["name"] for column in inspect(connection).get_columns("users")}
        # Kept (the audit log may name them) and turned off.
        assert connection.execute(text("SELECT COUNT(*) FROM users")).scalar() == 3
        assert connection.execute(
            text("SELECT COUNT(*) FROM users WHERE email LIKE '%@app-keys.service.invalid' AND is_active = 1")
        ).scalar() == 0

        # Up again: the same principals are linked again.
        migration.upgrade()
        assert dict(connection.execute(text("SELECT id, service_user_id FROM gateway_app_keys")).all()) == links
        assert connection.execute(text("SELECT is_active FROM users WHERE id = :id"), {"id": links["k1"]}).scalar() == 1


def test_an_app_key_prefix_is_never_taken_for_a_phone_number() -> None:
    from app.services.privacy_sanitizer import redact_sensitive_text

    # A key's 12 random hex characters can hold a long digit run (hk_app_e627763269bd).
    assert redact_sensitive_text("service:app-key:hk_app_e627763269bd") == "service:app-key:hk_app_e627763269bd"
    assert redact_sensitive_text("call +1 415 555 0100") == "call [phone]"
