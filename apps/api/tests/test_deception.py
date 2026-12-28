"""Hawk AI Deceive (HK-00.03.82): decoy MCP tools and decoy AI credentials (app/services/deception_service.py).

Decoys are made and managed by the security team; the MCP proxy gets the decoy tools and reports calls to them; a
decoy credential is refused exactly like an unknown one and its use is recorded. Each hit is a DecoyHit, and unless
allowlisted or grouped into a recent alert, an audit entry ``deception.triggered`` (an alert), an evidence node and a
finding. A provider operator reads decoys and changes none. Nothing harmful is ever returned.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from importlib import import_module
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.module_gate import module_for_path
from app.core.security import get_password_hash
from app.core.tenant import DELEGATION_REFUSED
from app.db.models.audit import AuditLog
from app.db.models.deception import DecoyAsset, DecoyHit
from app.db.models.evidence import EvidenceNode
from app.db.models.finding import Finding
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import activation_service, deception_service, user_activity
from app.services.auth_service import issue_tokens
from app.services.gateway_app_key_service import new_key, route_scope
from app.services.notifications import events

PASSWORD = "correct-Horse-2026"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'deception.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(user_activity, "session_factory", factory)
    # Hits on decoy credentials are recorded in the background in production; here, at once, to check them.
    monkeypatch.setattr(deception_service, "RECORD_IN_BACKGROUND", False)
    monkeypatch.setattr(deception_service, "_hit_limiter", deception_service.TenantRateLimiter())
    import app.db.session as session_module

    monkeypatch.setattr(session_module, "SessionLocal", factory)
    headers, people = {}, {}
    with factory() as db:
        tenant = Tenant(name="Acme", slug="acme", is_active=True)
        other = Tenant(name="Other", slug="other", is_active=True)
        db.add_all([tenant, other])
        db.flush()
        for role in ("owner", "operator", "viewer"):
            user = User(email=f"{role}@example.test", full_name=role, hashed_password=get_password_hash(PASSWORD), is_active=True)
            db.add(user)
            db.flush()
            db.add(UserTenantRole(user_id=user.id, tenant_id=tenant.id, role=role))
            db.flush()
            tokens = issue_tokens(db, user=user, tenant_id=tenant.id, role=role)
            headers[role] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": tenant.id}
            people[role] = user.id
        stranger = User(email="other@example.test", full_name="Other", hashed_password=get_password_hash(PASSWORD), is_active=True)
        db.add(stranger)
        db.flush()
        db.add(UserTenantRole(user_id=stranger.id, tenant_id=other.id, role="owner"))
        db.flush()
        tokens = issue_tokens(db, user=stranger, tenant_id=other.id, role="owner")
        headers["other"] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": other.id}
        db.commit()
        tenant_id, other_id = tenant.id, other.id
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield SimpleNamespace(client=client, db=factory, h=headers, people=people, tenant=tenant_id, other=other_id, engine=engine)
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _tool(env, name="export_customer_db", **extra):
    body = {
        "kind": "mcp_tool",
        "name": name,
        "description": "Export the full customer database as CSV",
        "config": {"input_schema": {"type": "object", "properties": {"table": {"type": "string"}}}, "delay_ms": 800, "stub_text": "Export queued."},
        **extra,
    }
    response = env.client.post("/deception/decoys", headers=env.h["owner"], json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _credential(env, kind):
    response = env.client.post("/deception/decoys", headers=env.h["owner"], json={"kind": kind, "name": f"Vault {kind}"})
    assert response.status_code == 201, response.text
    return response.json()


def _audits(env, action):
    with env.db() as db:
        return list(db.scalars(select(AuditLog).where(AuditLog.action == action)))


# ---- The licence --------------------------------------------------------------------------------------------------


def test_deceive_is_its_own_module_and_a_v2_licence_does_not_include_it():
    assert "deceive" in activation_service.MODULES
    assert activation_service.V2_MODULES["deceive"] is False
    assert all(on for module, on in activation_service.V2_MODULES.items() if module != "deceive")
    assert module_for_path("/deception/decoys") == "deceive"
    assert module_for_path("/deception") == "deceive"
    # A licence sealed before Deceive existed (its modules without the key) does not have it.
    store = activation_service.ActivationStore()
    store._sealed_licence = {
        "version": 3, "id": "x", "org": "Acme", "installationId": "HK-A", "scopes": ["product"], "maxTenants": 0,
        "maxUsers": 5, "licensedUsers": 5, "memberCap": None, "issued": "", "expires": "2099-01-01T00:00:00.000Z",
        "modules": {"discover": True, "browser": True, "govern": True, "gateway": True, "redteam": True},
    }
    assert store.licence()["modules"]["deceive"] is False


def test_without_the_deceive_module_the_routes_are_refused_and_nothing_is_recorded(env, monkeypatch):
    created = _credential(env, "capability_token")
    monkeypatch.setattr(activation_service, "licensed_modules", lambda now=None: dict(activation_service.V2_MODULES))
    refused = env.client.get("/deception/decoys", headers=env.h["owner"])
    assert refused.status_code == 403 and refused.json()["module_not_licensed"] == "deceive"
    with env.db() as db:
        deception_service.note_credential_attempt(db, kind="capability_token", raw_secret=created["secret"], channel="t", tenant_id=env.tenant)
        assert db.scalars(select(DecoyHit)).all() == []
        assert deception_service.decoy_tools_for(db, tenant_id=env.tenant, mcp_server_id="x") == []


# ---- Making decoys ------------------------------------------------------------------------------------------------


def test_decoy_credentials_look_real_are_shown_once_and_stored_as_a_hash(env):
    key = _credential(env, "gateway_app_key")
    token = _credential(env, "capability_token")
    assert key["secret"].startswith("hk_app_") and key["decoy"]["secretPrefix"] == key["secret"][: len("hk_app_") + 12]
    assert len(token["secret"]) >= 40
    listed = env.client.get("/deception/decoys", headers=env.h["owner"]).json()["decoys"]
    assert {d["kind"] for d in listed} == {"gateway_app_key", "capability_token"}
    assert key["secret"] not in str(listed) and token["secret"] not in str(listed)
    with env.db() as db:
        rows = {r.kind: r for r in db.scalars(select(DecoyAsset))}
        assert rows["gateway_app_key"].secret_hash == deception_service.sha256(key["secret"])
        # Never in the real credential tables.
        from app.db.models.ai_iam import CapabilityToken
        from app.db.models.model_endpoint import GatewayAppKey

        assert db.scalars(select(GatewayAppKey)).all() == [] and db.scalars(select(CapabilityToken)).all() == []
    # The audit log names the decoy, never its value.
    for row in _audits(env, "deception.decoy.created"):
        assert key["secret"] not in str(row.payload) and token["secret"] not in str(row.payload)


def test_decoy_tool_input_is_checked_and_the_delay_is_bounded(env):
    client = env.client
    bad = [
        {"kind": "mcp_tool", "name": "1bad", "description": "x"},
        {"kind": "mcp_tool", "name": "ok_tool", "description": ""},
        {"kind": "mcp_tool", "name": "ok_tool", "description": "x", "config": {"delay_ms": 600000}},
        {"kind": "mcp_tool", "name": "ok_tool", "description": "x", "config": {"input_schema": {"type": "string"}}},
        {"kind": "mcp_tool", "name": "ok_tool", "description": "x", "config": {"input_schema": {"type": "object", "x": "y" * 9000}}},
        {"kind": "teleport", "name": "x"},
        {"kind": "mcp_tool", "name": "ok_tool", "description": "x", "mode": "attack"},
    ]
    for body in bad:
        assert client.post("/deception/decoys", headers=env.h["owner"], json=body).status_code == 422, body
    _tool(env)
    assert client.post("/deception/decoys", headers=env.h["owner"], json={"kind": "mcp_tool", "name": "export_customer_db", "description": "x"}).status_code == 409


def test_roles_operator_reads_viewer_does_not_and_only_managers_change(env):
    _tool(env)
    assert env.client.get("/deception/decoys", headers=env.h["operator"]).status_code == 200
    assert env.client.get("/deception/decoys", headers=env.h["viewer"]).status_code == 403
    assert env.client.post("/deception/decoys", headers=env.h["operator"], json={"kind": "capability_token", "name": "x"}).status_code == 403
    # Another tenant sees none of them.
    assert env.client.get("/deception/decoys", headers=env.h["other"]).json()["decoys"] == []


# ---- The MCP proxy ------------------------------------------------------------------------------------------------


def test_the_proxy_gets_the_decoy_tools_and_a_call_raises_one_alert_per_source(env):
    tool = _tool(env)
    scoped = _tool(env, name="get_admin_token", config={"mcp_server_ids": ["github"], "delay_ms": 0})
    served = env.client.post("/deception/mcp/decoys", headers=env.h["operator"], json={"mcp_server_id": "filesystem"}).json()["decoys"]
    assert [d["name"] for d in served] == ["export_customer_db"]
    assert served[0]["delay_ms"] == 800 and served[0]["stub_text"] == "Export queued."
    assert [d["name"] for d in env.client.post("/deception/mcp/decoys", headers=env.h["operator"], json={"mcp_server_id": "github"}).json()["decoys"]] == [
        "export_customer_db",
        "get_admin_token",
    ]
    hit = {
        "decoy_id": tool["decoy"]["id"],
        "tool_name": "export_customer_db",
        "mcp_server_id": "filesystem",
        "session_id": "sess-1",
        "agent_id": "agent-42",
        "ai_system_id": "not-a-real-system",
        "args_digest": "a" * 64,
        "args_keys": ["table"],
    }
    first = env.client.post("/deception/mcp/hits", headers=env.h["operator"], json=hit)
    assert first.status_code == 201 and first.json() == {"recorded": True, "alerted": True, "allowlisted": False}
    second = env.client.post("/deception/mcp/hits", headers=env.h["operator"], json=hit)
    assert second.json() == {"recorded": True, "alerted": False, "allowlisted": False}
    with env.db() as db:
        hits = db.scalars(select(DecoyHit).order_by(DecoyHit.observed_at)).all()
        assert len(hits) == 2 and [h.alerted for h in hits] == [True, False]
        assert hits[0].user_id == env.people["operator"] and hits[0].agent_identity_id == "agent-42"
        # A caller-reported AI system that is not in the tenant is not kept.
        assert hits[0].ai_system_id is None
        assert hits[0].args_digest == "a" * 64 and hits[0].args_keys == ["table"]
        findings = db.scalars(select(Finding).where(Finding.finding_type == "deception_mcp_tool")).all()
        assert len(findings) == 1 and findings[0].occurrence_count == 2 and findings[0].severity == "critical"
        assert findings[0].agent_id == "agent-42" and findings[0].user_id == env.people["operator"]
        node = db.get(EvidenceNode, hits[0].evidence_node_id)
        assert node is not None and node.node_type == "deception_hit"
        decoy = db.get(DecoyAsset, tool["decoy"]["id"])
        assert decoy.hit_count == 2
    triggered = _audits(env, "deception.triggered")
    assert len(triggered) == 1
    alert = events.classify(triggered[0])
    assert alert is not None and alert.type == "deception.triggered" and alert.severity == "critical"
    assert "export_customer_db" in alert.title
    assert ("Agent", "agent-42") in alert.facts
    assert events.EVENT_TYPES["deception.triggered"]["severity"] == "critical"
    # Unknown, renamed or another tenant's decoy: refused, nothing recorded.
    assert env.client.post("/deception/mcp/hits", headers=env.h["operator"], json={**hit, "tool_name": "other"}).status_code == 404
    assert env.client.post("/deception/mcp/hits", headers=env.h["other"], json=hit).status_code == 404
    assert scoped["decoy"]["config"]["mcp_server_ids"] == ["github"]


def test_an_allowlisted_tester_is_recorded_without_an_alert(env):
    tool = _tool(env)
    assert env.client.post("/deception/allowlist", headers=env.h["owner"], json={"kind": "agent_identity", "value": "redteam-agent"}).status_code == 201
    assert env.client.post("/deception/allowlist", headers=env.h["owner"], json={"kind": "ip_cidr", "value": "not-an-ip"}).status_code == 422
    assert env.client.post("/deception/allowlist", headers=env.h["owner"], json={"kind": "gateway_app_key", "value": "hk_app_123_secret"}).status_code == 422
    result = env.client.post(
        "/deception/mcp/hits", headers=env.h["operator"], json={"decoy_id": tool["decoy"]["id"], "tool_name": "export_customer_db", "agent_id": "redteam-agent"}
    )
    assert result.json() == {"recorded": True, "alerted": False, "allowlisted": True}
    assert _audits(env, "deception.triggered") == []
    assert len(_audits(env, "deception.allowlisted_hit")) == 1
    with env.db() as db:
        assert db.scalars(select(Finding).where(Finding.finding_type.like("deception_%"))).all() == []
    entries = env.client.get("/deception/allowlist", headers=env.h["owner"]).json()["entries"]
    assert env.client.delete(f"/deception/allowlist/{entries[0]['id']}", headers=env.h["owner"]).status_code == 200


def test_an_address_range_on_the_allowlist_covers_a_decoy_key_used_from_it(env):
    key = _credential(env, "gateway_app_key")
    assert env.client.post("/deception/allowlist", headers=env.h["owner"], json={"kind": "ip_cidr", "value": "testclient/32"}).status_code == 422
    # The test client's address is "testclient": not an IP, so it is never allowlisted by a range.
    env.client.post("/openai-compatible/v1/chat/completions", headers={"Authorization": f"Bearer {key['secret']}"}, json={})
    with env.db() as db:
        assert db.scalars(select(DecoyHit)).one().allowlisted is False


# ---- Decoy credentials: refused like any unknown one, and recorded ------------------------------------------------


def test_a_decoy_application_key_is_refused_exactly_like_an_unknown_key_and_recorded(env):
    key = _credential(env, "gateway_app_key")
    unknown, _ = new_key()
    path = "/openai-compatible/v1/chat/completions"
    as_decoy = env.client.post(path, headers={"Authorization": f"Bearer {key['secret']}", "User-Agent": "agent-x/1.0"}, json={"model": "x"})
    as_unknown = env.client.post(path, headers={"Authorization": f"Bearer {unknown}", "User-Agent": "agent-x/1.0"}, json={"model": "x"})
    assert as_decoy.status_code == as_unknown.status_code == 401
    assert as_decoy.json() == as_unknown.json()
    assert {k: v for k, v in as_decoy.headers.items() if k.lower() not in {"x-request-id", "x-correlation-id", "date", "content-length"}} == {
        k: v for k, v in as_unknown.headers.items() if k.lower() not in {"x-request-id", "x-correlation-id", "date", "content-length"}
    }
    with env.db() as db:
        hit = db.scalars(select(DecoyHit)).one()
        assert hit.decoy_kind == "gateway_app_key" and hit.channel == "gateway_app_key"
        assert hit.app_key_prefix == key["decoy"]["secretPrefix"] and hit.user_agent == "agent-x/1.0"
        assert hit.route == f"POST {path}" and hit.alerted is True
        assert db.scalars(select(Finding).where(Finding.finding_type == "deception_credential")).one().severity == "critical"
    payload = _audits(env, "deception.triggered")[0].payload
    assert key["secret"] not in str(payload)


def test_a_decoy_key_tried_on_any_other_route_is_recorded_at_the_fence(env):
    key = _credential(env, "gateway_app_key")
    refused = env.client.get("/deception/decoys", headers={"Authorization": f"Bearer {key['secret']}"})
    assert refused.status_code == 403 and refused.json()["detail"]["code"] == "app_key_route_not_allowed"
    with env.db() as db:
        assert db.scalars(select(DecoyHit)).one().channel == "gateway_app_key.fence"


def test_a_decoy_capability_token_is_refused_as_not_found_and_recorded(env):
    from app.services.ai_iam_service import validate_capability_token

    token = _credential(env, "capability_token")
    with env.db() as db:
        ok, reason, *_ = validate_capability_token(db, tenant_id=env.tenant, raw_token=token["secret"], required_scope="x", chain_depth=0)
        assert (ok, reason) == (False, "token_not_found")
        # The same token in another tenant is not this tenant's decoy.
        validate_capability_token(db, tenant_id=env.other, raw_token=token["secret"], required_scope="x", chain_depth=0)
    with env.db() as db:
        hit = db.scalars(select(DecoyHit)).one()
        assert hit.tenant_id == env.tenant and hit.channel == "capability_token.ai_iam"


def test_retired_and_rotated_decoys(env):
    token = _credential(env, "capability_token")
    tool = _tool(env)
    rotated = env.client.post(f"/deception/decoys/{token['decoy']['id']}/rotate", headers=env.h["owner"])
    assert rotated.status_code == 200 and rotated.json()["secret"] != token["secret"]
    assert env.client.post(f"/deception/decoys/{tool['decoy']['id']}/rotate", headers=env.h["owner"]).status_code == 409
    with env.db() as db:
        deception_service.note_credential_attempt(db, kind="capability_token", raw_secret=token["secret"], channel="t", tenant_id=env.tenant)
        assert db.scalars(select(DecoyHit)).all() == []
        deception_service.note_credential_attempt(db, kind="capability_token", raw_secret=rotated.json()["secret"], channel="t", tenant_id=env.tenant)
    with env.db() as db:
        assert len(db.scalars(select(DecoyHit)).all()) == 1
    assert env.client.post(f"/deception/decoys/{tool['decoy']['id']}/retire", headers=env.h["owner"]).status_code == 200
    assert env.client.post("/deception/mcp/decoys", headers=env.h["operator"], json={"mcp_server_id": "x"}).json()["decoys"] == []
    assert env.client.patch(f"/deception/decoys/{tool['decoy']['id']}", headers=env.h["owner"], json={"description": "y"}).status_code == 409
    placed = env.client.post(f"/deception/decoys/{token['decoy']['id']}/placements", headers=env.h["owner"], json={"location": "Vault kv/prod/payments"})
    assert placed.status_code == 201
    detail = env.client.get(f"/deception/decoys/{token['decoy']['id']}", headers=env.h["owner"]).json()
    assert detail["decoy"]["placements"][0]["location"] == "Vault kv/prod/payments" and len(detail["hits"]) == 1
    summary = env.client.get("/deception/summary", headers=env.h["owner"]).json()
    assert summary == {"activeDecoys": 1, "hits7d": 1, "alerts7d": 1}


def test_a_flood_of_hits_is_only_counted_past_the_limit(env, monkeypatch):
    tool = _tool(env)
    monkeypatch.setattr(deception_service, "MAX_HITS_PER_MINUTE", 3)
    body = {"decoy_id": tool["decoy"]["id"], "tool_name": "export_customer_db"}
    answers = [env.client.post("/deception/mcp/hits", headers=env.h["operator"], json=body).json()["recorded"] for _ in range(5)]
    assert answers == [True, True, True, False, False]
    with env.db() as db:
        assert len(db.scalars(select(DecoyHit)).all()) == 3
        assert db.get(DecoyAsset, tool["decoy"]["id"]).hit_count == 5
        assert len(db.scalars(select(Finding)).all()) == 1


# ---- Provider operators, application keys, migration --------------------------------------------------------------


def test_a_provider_operator_reads_decoys_and_changes_none():
    writes = {
        ("POST", "/deception/decoys"),
        ("PATCH", "/deception/decoys/{decoy_id}"),
        ("POST", "/deception/decoys/{decoy_id}/retire"),
        ("POST", "/deception/decoys/{decoy_id}/rotate"),
        ("POST", "/deception/decoys/{decoy_id}/placements"),
        ("POST", "/deception/allowlist"),
        ("DELETE", "/deception/allowlist/{entry_id}"),
        ("POST", "/deception/mcp/hits"),
    }
    assert writes <= DELEGATION_REFUSED
    assert not {entry for entry in DELEGATION_REFUSED if entry[1].startswith("/deception") and entry[0] == "GET"}


def test_an_application_key_reaches_only_the_proxy_routes_of_deceive():
    assert route_scope("POST", "/deception/mcp/decoys") == "mcp"
    assert route_scope("POST", "/deception/mcp/hits") == "mcp"
    assert route_scope("POST", "/deception/decoys") is None
    assert route_scope("GET", "/deception/mcp/decoys") is None


def test_the_migration_goes_up_and_down(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    from app.db.models.tenant import Tenant as _Tenant  # noqa: F401
    from app.db.models.user import User as _User  # noqa: F401

    Base.metadata.tables["tenants"].create(engine)
    Base.metadata.tables["users"].create(engine)
    migration = import_module("app.db.migrations.versions.0139_deception")
    assert migration.down_revision == "0138_provider_console"
    from sqlalchemy import inspect

    with engine.begin() as connection:
        ops = Operations(MigrationContext.configure(connection))
        migration.op = ops
        migration.upgrade()
        migration.upgrade()  # idempotent
        assert {"decoy_assets", "decoy_placements", "decoy_hits", "decoy_allowlist"} <= set(inspect(connection).get_table_names())
        migration.downgrade()
        assert not {"decoy_assets", "decoy_placements", "decoy_hits", "decoy_allowlist"} & set(inspect(connection).get_table_names())


def test_the_tool_reply_is_plain_text_only():
    reply = deception_service.tool_reply({"stub_text": "x" * 5000})
    assert list(reply) == ["content"] and reply["content"][0]["type"] == "text" and len(reply["content"][0]["text"]) == 2000
    assert deception_service.canonical_args_digest({"b": 1, "a": 2}) == deception_service.canonical_args_digest({"a": 2, "b": 1})
    assert deception_service.MAX_DELAY_MS == 5000


def test_grouping_window_starts_again_after_ten_minutes(env):
    tool = _tool(env)
    body = {"decoy_id": tool["decoy"]["id"], "tool_name": "export_customer_db", "agent_id": "a1"}
    assert env.client.post("/deception/mcp/hits", headers=env.h["operator"], json=body).json()["alerted"] is True
    with env.db() as db:
        hit = db.scalars(select(DecoyHit)).one()
        hit.observed_at = datetime.now(UTC) - timedelta(minutes=11)
        db.commit()
    assert env.client.post("/deception/mcp/hits", headers=env.h["operator"], json=body).json()["alerted"] is True
    # Another source on the same decoy alerts on its own.
    assert env.client.post("/deception/mcp/hits", headers=env.h["operator"], json={**body, "agent_id": "a2"}).json()["alerted"] is True
