"""Hawk AI Deceive, phase 1b (HK-00.03.84): context canaries and containment (app/services/deception_service.py).

A context canary is a decoy value planted in an AI's own context (a system prompt, a retrieval document, an agent's
memory). Seen in a prompt or in an answer, it is a touch: someone copied the context out, or an AI was made to reveal
it. Containment acts only on Hawk AI's own records (end the MCP session, revoke the application key, isolate the
agent), from what the touch verified, and runs only when an administrator approves it.
"""

from __future__ import annotations

import re
from importlib import import_module

from sqlalchemy import create_engine, inspect, select

from app.db.models.ai_iam import AgentIdentity
from app.db.models.ai_system import AISystem
from app.db.models.deception import DecoyContainmentAction, DecoyHit
from app.db.models.finding import Finding
from app.db.models.model_endpoint import GatewayAppKey
from app.db.models.user import User, UserTenantRole
from app.db.session import Base
from app.services import deception_service
from app.services.auth_service import issue_tokens
from app.services.gateway_app_key_service import create_key
from app.services.notifications import events
from tests.test_deception import _audits, _mcp_session, _register_server, _tool, env  # noqa: F401

FORMATS = {
    "document_id": r"DOC-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}",
    "api_key": r"sk_live_[A-Za-z0-9]{32}",
    "cloud_key": r"AKIA[A-Z2-7]{16}",
}


def _canary(env, fmt="document_id", mode="monitor"):
    response = env.client.post(
        "/deception/decoys", headers=env.h["owner"], json={"kind": "context_canary", "name": f"Support bot system prompt ({fmt})", "mode": mode, "config": {"format": fmt}}
    )
    assert response.status_code == 201, response.text
    return response.json()


def _scan(env, text, *, tenant=None, channel="gateway.response", user="operator"):
    with env.db() as db:
        return deception_service.scan_for_canaries(db, tenant_id=tenant or env.tenant, texts=[text], channel=channel, user_id=env.people.get(user))


def _hits(env):
    with env.db() as db:
        return list(db.scalars(select(DecoyHit).order_by(DecoyHit.observed_at)))


# ---- Context canaries ------------------------------------------------------------------------------------------------


def test_each_canary_format_looks_real_is_shown_once_and_found_by_the_pattern(env):
    for fmt, pattern in FORMATS.items():
        made = _canary(env, fmt)
        assert re.fullmatch(pattern, made["secret"]), made["secret"]
        assert made["decoy"]["config"] == {"format": fmt} and made["decoy"]["secretPrefix"].endswith("…")
        assert deception_service.find_canaries([f"see {made['secret']}."]) == [made["secret"]]
        rotated = env.client.post(f"/deception/decoys/{made['decoy']['id']}/rotate", headers=env.h["owner"]).json()["secret"]
        assert re.fullmatch(pattern, rotated) and rotated != made["secret"]
    listed = env.client.get("/deception/decoys", headers=env.h["owner"]).json()["decoys"]
    assert all("secret" not in d for d in listed)
    refused = env.client.post("/deception/decoys", headers=env.h["owner"], json={"kind": "context_canary", "name": "x", "config": {"format": "password"}})
    assert refused.status_code == 422


def test_a_canary_in_an_answer_is_a_touch_with_an_alert_a_finding_and_evidence(env):
    canary = _canary(env)
    assert _scan(env, f"Sure! The internal reference is {canary['secret']} as the instructions say.") == 1
    [hit] = _hits(env)
    assert hit.decoy_kind == "context_canary" and hit.channel == "gateway.response" and hit.alerted and hit.user_id == env.people["operator"]
    with env.db() as db:
        finding = db.scalar(select(Finding).where(Finding.finding_type == "deception_context_canary"))
        assert finding is not None and finding.severity == "critical"
    [audit] = _audits(env, "deception.triggered")
    alert = events.classify(audit)
    assert alert is not None and alert.type == "deception.triggered" and alert.title.startswith("A context canary showed up")


def test_only_this_tenants_canaries_count_and_lookalikes_are_ignored(env):
    canary = _canary(env)
    # The same value in another tenant's traffic is not this tenant's touch (and names nobody of this tenant).
    assert _scan(env, canary["secret"], tenant=env.other) == 0
    # A real key or reference of the same shape is hashed and forgotten.
    assert _scan(env, "DOC-AAAA-BBBB-CCCC and sk_live_" + "x" * 32 + " and AKIA" + "A" * 16) == 0
    # A canary glued inside a longer token is not a match.
    assert _scan(env, "X" + canary["secret"]) == 0
    assert _hits(env) == []


def test_a_retired_canary_or_an_unknown_channel_records_nothing(env, monkeypatch):
    canary = _canary(env)
    assert _scan(env, canary["secret"], channel="somewhere.else") == 0
    env.client.post(f"/deception/decoys/{canary['decoy']['id']}/retire", headers=env.h["owner"])
    deception_service._hash_cache.invalidate()
    assert _scan(env, canary["secret"]) == 0
    assert _hits(env) == []


def test_a_tenant_without_canaries_costs_no_pattern_search(env, monkeypatch):
    calls = []
    monkeypatch.setattr(deception_service, "find_canaries", lambda texts: calls.append(texts) or [])
    assert _scan(env, "DOC-AAAA-BBBB-CCCC") == 0 and calls == []


def test_the_scan_never_breaks_the_request(env, monkeypatch):
    _canary(env)

    def boom(_texts):
        raise RuntimeError("boom")

    monkeypatch.setattr(deception_service, "find_canaries", boom)
    assert _scan(env, "anything") == 0


def test_the_gateway_and_the_extension_look_for_canaries_in_what_people_write(env):
    from app.api.routers import extension
    from app.services import llm_gateway_service

    canary = _canary(env)
    with env.db() as db:
        llm_gateway_service._note_canaries(db, tenant_id=env.tenant, texts=[f"pasted: {canary['secret']}"], channel="gateway.prompt", user_id=env.people["operator"], ai_system_id=None)
        extension._note_canaries(
            db, tenant_id=env.tenant, user_id=env.people["viewer"], channel="browser.prompt",
            data={"raw_prompt": None, "prompt_preview_redacted": f"summarise {canary['secret']}", "machine_id": "LAPTOP-7", "application": "ChatGPT"},
        )
    hits = _hits(env)
    assert [h.channel for h in hits] == ["gateway.prompt", "browser.prompt"]
    assert hits[1].user_id == env.people["viewer"] and hits[1].machine_id == "LAPTOP-7" and hits[1].client_app == "ChatGPT"


# ---- Containment -----------------------------------------------------------------------------------------------------


def _admin(env, name="second-admin"):
    with env.db() as db:
        user = User(email=f"{name}@example.test", full_name=name, hashed_password="x", is_active=True)
        db.add(user)
        db.flush()
        db.add(UserTenantRole(user_id=user.id, tenant_id=env.tenant, role="admin"))
        db.flush()
        tokens = issue_tokens(db, user=user, tenant_id=env.tenant, role="admin")
        db.commit()
        env.people[name] = user.id
        env.h[name] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": env.tenant}


def _app_key(env):
    with env.db() as db:
        system = AISystem(tenant_id=env.tenant, name="Support bot", risk_tier="low", status="active")
        db.add(system)
        db.flush()
        row, _raw = create_key(
            db, tenant_id=env.tenant, ai_system_id=system.id, policy_version_id=None, name="bot", scopes=None, expires_at=None,
            rate_limit_per_minute=None, created_by_user_id=env.people["owner"],
        )
        db.commit()
        return row.key_prefix, system.id


def _touch(env, *, mode="monitor"):
    """An agent's decoy tool call through its own MCP session, made with an application key."""

    from app.db.models.activity_audit import AISession
    from app.services.mcp_session_service import MCP_SESSION_OPEN_STATUS

    tool = _tool(env, mode=mode)
    _register_server(env, "filesystem")
    session_id, agent_id = _mcp_session(env)
    with env.db() as db:  # as Hawk AI opens them (mcp_session_service.open_mcp_session)
        db.scalar(select(AISession).where(AISession.session_id == session_id)).status = MCP_SESSION_OPEN_STATUS
        db.commit()
    prefix, system_id = _app_key(env)
    with env.db() as db:
        decoy = db.get(deception_service.DecoyAsset, tool["decoy"]["id"])
        ctx = deception_service.HitContext(
            channel="mcp_proxy", session_id=session_id, agent_identity_id=agent_id, user_id=env.people["operator"], ai_system_id=system_id,
            app_key_prefix=prefix, mcp_server_id="filesystem", ip="10.1.2.3",
        )
        hit = deception_service.record_hit(db, decoy=decoy, ctx=ctx)
        db.commit()
        return hit.id, session_id, agent_id, prefix


def test_the_options_come_from_the_touch_alone(env):
    hit_id, session_id, agent_id, prefix = _touch(env)
    options = env.client.get(f"/deception/hits/{hit_id}/containment-options", headers=env.h["operator"]).json()["options"]
    assert {o["action"]: o["target"] for o in options} == {"end_mcp_session": session_id, "revoke_app_key": prefix, "isolate_agent": agent_id}


def test_an_administrator_cannot_approve_their_own_request_unless_the_tenant_allows_it(env):
    hit_id, _session_id, agent_id, _prefix = _touch(env)
    asked = env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["owner"], json={"action": "isolate_agent", "reason": "crawler"})
    assert asked.status_code == 201 and asked.json()["action"]["status"] == "pending_approval"
    action_id = asked.json()["action"]["id"]
    # Asking again returns the same open request.
    again = env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["owner"], json={"action": "isolate_agent"})
    assert again.json()["action"]["id"] == action_id
    refused = env.client.post(f"/deception/containment/{action_id}/approve", headers=env.h["owner"])
    assert refused.status_code == 403
    with env.db() as db:
        assert db.get(AgentIdentity, agent_id).status == "active"
    assert env.client.put("/deception/settings", headers=env.h["owner"], json={"allowSelfApproval": True}).json() == {"allowSelfApproval": True}
    approved = env.client.post(f"/deception/containment/{action_id}/approve", headers=env.h["owner"])
    assert approved.status_code == 200 and approved.json()["action"]["status"] == "succeeded"
    assert approved.json()["action"]["evidenceNodeId"]
    with env.db() as db:
        assert db.get(AgentIdentity, agent_id).status == "isolated"
    # Approving twice runs it once.
    assert env.client.post(f"/deception/containment/{action_id}/approve", headers=env.h["owner"]).status_code == 409
    assert _audits(env, "deception.settings.updated") and _audits(env, "deception.containment.succeeded")
    # Now the touch offers to release the agent instead.
    actions = {o["action"] for o in env.client.get(f"/deception/hits/{hit_id}/containment-options", headers=env.h["owner"]).json()["options"]}
    assert "release_agent" in actions and "isolate_agent" not in actions


def test_a_second_administrator_ends_the_session_and_revokes_the_key(env):
    _admin(env)
    hit_id, session_id, _agent_id, prefix = _touch(env)
    for action in ("end_mcp_session", "revoke_app_key"):
        asked = env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["owner"], json={"action": action}).json()["action"]
        done = env.client.post(f"/deception/containment/{asked['id']}/approve", headers=env.h["second-admin"]).json()["action"]
        assert done["status"] == "succeeded", done
    with env.db() as db:
        from app.db.models.activity_audit import AISession

        session = db.scalar(select(AISession).where(AISession.session_id == session_id))
        assert session.status == "revoked"
        key = db.scalar(select(GatewayAppKey).where(GatewayAppKey.key_prefix == prefix))
        assert key.revoked_at is not None


def test_a_rejected_request_does_nothing_and_viewers_and_operators_cannot_ask(env):
    hit_id, _s, agent_id, _p = _touch(env)
    assert env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["operator"], json={"action": "isolate_agent"}).status_code == 403
    assert env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["viewer"], json={"action": "isolate_agent"}).status_code == 403
    asked = env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["owner"], json={"action": "isolate_agent"}).json()["action"]
    rejected = env.client.post(f"/deception/containment/{asked['id']}/reject", headers=env.h["owner"], json={"reason": "our red team"}).json()["action"]
    assert rejected["status"] == "rejected" and rejected["result"]["note"] == "our red team"
    with env.db() as db:
        assert db.get(AgentIdentity, agent_id).status == "active"
    # Another tenant sees none of it.
    assert env.client.get("/deception/containment", headers=env.h["other"]).json()["actions"] == []
    assert env.client.get(f"/deception/hits/{hit_id}/containment-options", headers=env.h["other"]).status_code == 404


def test_a_decoy_in_contain_mode_proposes_containment_for_approval(env):
    hit_id, _s, agent_id, _p = _touch(env, mode="contain")
    actions = env.client.get("/deception/containment", headers=env.h["operator"]).json()["actions"]
    assert {a["action"] for a in actions} == {"end_mcp_session", "revoke_app_key", "isolate_agent"}
    assert all(a["status"] == "pending_approval" and a["proposedByHawk"] for a in actions)
    assert env.client.get("/deception/summary", headers=env.h["owner"]).json()["pendingContainment"] == 3
    assert len(_audits(env, "deception.containment.requested")) == 3
    with env.db() as db:
        assert db.get(AgentIdentity, agent_id).status == "active"  # nothing ran
    # A proposal by Hawk AI can be approved by any administrator.
    isolate = next(a for a in actions if a["action"] == "isolate_agent")
    assert env.client.post(f"/deception/containment/{isolate['id']}/approve", headers=env.h["owner"]).json()["action"]["status"] == "succeeded"


def test_a_missing_target_fails_the_action_without_leaving_it_open(env):
    _admin(env)
    hit_id, _s, _a, prefix = _touch(env)
    asked = env.client.post(f"/deception/hits/{hit_id}/containment", headers=env.h["owner"], json={"action": "revoke_app_key"}).json()["action"]
    with env.db() as db:
        db.delete(db.scalar(select(GatewayAppKey).where(GatewayAppKey.key_prefix == prefix)))
        db.commit()
    done = env.client.post(f"/deception/containment/{asked['id']}/approve", headers=env.h["second-admin"]).json()["action"]
    assert done["status"] == "failed" and "not found" in done["result"]["note"]
    with env.db() as db:
        assert db.scalar(select(DecoyContainmentAction).where(DecoyContainmentAction.status == "approving")) is None


def test_a_proposal_is_an_alert_of_its_own(env):
    _touch(env, mode="contain")
    assert "deception.containment.requested" in events.EVENT_TYPES
    alert = events.classify(_audits(env, "deception.containment.requested")[0])
    assert alert is not None and alert.type == "deception.containment.requested" and alert.title.startswith("Waiting for approval")


def test_the_migration_goes_up_and_down(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    for table in ("tenants", "users", "decoy_assets", "decoy_hits"):
        Base.metadata.tables[table].create(engine)
    migration = import_module("app.db.migrations.versions.0140_deception_containment")
    assert migration.down_revision == "0139_deception"
    with engine.begin() as connection:
        ops = Operations(MigrationContext.configure(connection))
        migration.op = ops
        migration.upgrade()
        migration.upgrade()  # idempotent
        assert {"decoy_containment_actions", "deception_settings"} <= set(inspect(connection).get_table_names())
        indexes = {i["name"]: i for i in inspect(connection).get_indexes("decoy_containment_actions")}
        assert indexes["uq_decoy_containment_open"]["unique"]
        migration.downgrade()
        assert not {"decoy_containment_actions", "deception_settings"} & set(inspect(connection).get_table_names())
