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
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.models.model_endpoint import AISystemModelEndpoint, GatewayAppKey
from app.db.models.policy import PolicyVersion
from app.db.models.user import User
from app.db.session import Base, get_db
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
    assert key["state"] == "active" and key["scopes"] == list(gateway_app_key_service.APP_KEY_SCOPES)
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


def test_revoked_expired_unknown_and_orphaned_keys_are_refused(env) -> None:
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

    key, secret = _make_key(env)
    with env["SessionLocal"]() as db:
        db.get(GatewayAppKey, key["id"]).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    expired = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert expired.status_code == 401 and expired.json()["detail"]["code"] == "app_key_expired"

    key, secret = _make_key(env)
    with env["SessionLocal"]() as db:
        db.get(User, key["created_by_user_id"]).is_active = False
        db.commit()
    orphaned = env["client"].post(url, headers={"X-Hawk-App-Key": secret}, json=bare)
    assert orphaned.status_code == 401
    assert env["upstream"].requests == []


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
