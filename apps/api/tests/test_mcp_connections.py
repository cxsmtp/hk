"""Connect an MCP client in one step: POST /ai-systems/{id}/mcp-connections (app/services/mcp_connection_service.py).

The answer's application key, capability token and agent open an MCP session through /gateway/mcp/sessions/open as
they are, with nothing else set up by hand; inactive systems and people without identities.manage are refused;
high-risk systems wait for a JIT approval; the owner attestation is bounded and renewable; every part is audited and no
secret is stored or logged whole.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.security import token_hash
from app.db.models.ai_iam import AgentIdentity, CapabilityToken
from app.db.models.ai_system import AISystem
from app.db.models.audit import AuditLog
from app.db.models.model_endpoint import GatewayAppKey
from app.db.models.policy import BusinessPurposeSession
from app.db.models.user import UserTenantRole
from app.services import gateway_app_key_service
from app.services import mcp_connection_service as connections
from tests.test_llm_gateway_integration import _create_ai_system
from tests.test_mcp_app_key_desktop import _authorize, _scan, env  # noqa: F401 - env is a fixture

PARTS = {
    "ai_iam.agent.create",
    "ai_iam.agent.owner_attestation.refresh",
    "ai_iam.token.mint",
    "ai_system.app_key.created",
    "ai_iam.purpose_session.create",
    "ai_system.mcp_connection.created",
}


def _connect(env, ai_system_id: str | None = None, **body: Any):
    payload = {"name": "Ana's laptop", **body}
    return env["client"].post(f"/ai-systems/{ai_system_id or env['ai_system_id']}/mcp-connections", headers=env["headers"], json=payload)


def _open(env, made: dict[str, Any]):
    return env["client"].post(
        "/gateway/mcp/sessions/open",
        headers={"Authorization": f"Bearer {made['app_key']}"},
        json={"ai_system_id": "", "agent_id": made["agent_id"], "capability_token": made["capability_token"], "expires_minutes": 480},
    )


def _approve_tools(env) -> None:
    rows = env["client"].get("/gateway/mcp/tools/fingerprints?limit=100", headers=env["headers"]).json()
    for row in rows.get("items", []):
        if row["trust_status"] == "approved":
            continue
        decided = env["client"].post(f"/gateway/mcp/tools/fingerprints/{row['id']}/decision", headers=env["headers"], json={
            "decision": "approve", "expected_manifest_hash": row["manifest_hash"], "reason": "test",
        })
        assert decided.status_code == 200, decided.text


def _decide(env, made: dict[str, Any], session_id: str, tool: str, action: str, fingerprint: str) -> dict[str, Any]:
    response = env["client"].post("/gateway/mcp/authorize", headers={"Authorization": f"Bearer {made['app_key']}"}, json=_authorize(
        tool, "/Users/ana/hawk-demo/notes.txt", token=made["capability_token"], session_id=session_id, actor=made["agent_id"],
        fingerprint=fingerprint, action=action,
    ))
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("access", ["read", "read_write"])
def test_the_answer_opens_a_session_and_decides_tool_calls_as_is(env, access):
    response = _connect(env, access=access)
    assert response.status_code == 201, response.text
    made = response.json()
    assert made["app_key"].startswith("hk_app_") and len(made["capability_token"]) >= 32
    assert made["ai_system_id"] == env["ai_system_id"] and made["tenant_id"] == env["tenant_id"]
    assert made["gateway"] == "http://testserver"
    assert made["agent_created"] is True and made["access"] == access
    now = datetime.now(timezone.utc)
    token_expiry = datetime.fromisoformat(made["token_expires_at"])
    attestation_expiry = datetime.fromisoformat(made["owner_attestation_expires_at"])
    assert timedelta(days=89) < token_expiry - now <= timedelta(days=90)
    assert timedelta(minutes=55) < attestation_expiry - now <= timedelta(minutes=60)
    assert datetime.fromisoformat(made["app_key_expires_at"]) == token_expiry

    opened = _open(env, made)
    assert opened.status_code == 201, opened.text
    session_id = opened.json()["session_id"]
    key = {"Authorization": f"Bearer {made['app_key']}"}
    read = _scan(env, key, "read_text_file")
    write = _scan(env, key, "write_file")
    _approve_tools(env)
    assert _decide(env, made, session_id, "read_text_file", "file_read", read["tool_fingerprint_id"])["decision"] == "allow"
    written = _decide(env, made, session_id, "write_file", "file_write", write["tool_fingerprint_id"])
    if access == "read":
        # Outside the connection's authority.
        assert written["decision"] == "block" and written["reason"] == "scope_denied", written
    else:
        # Within its authority (file_write and write_file are granted), so the session lets it through to Hawk's own
        # checks, which still decide each change: today the MCP integrity check holds a write as a high-risk action.
        assert written["effective_scopes"] == ["file_read", "file_write"]
        assert "write_file" in written["session"]["bounds_enforcement"]["allowed_tools"]
        assert written["reason"] != "scope_denied"


def test_every_part_is_audited_and_no_secret_is_stored_or_logged_whole(env):
    made = _connect(env).json()
    with env["SessionLocal"]() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.tenant_id == env["tenant_id"])).all()
        actions = {row.action for row in rows if (row.payload or {}).get("source") == "mcp_connection"}
        assert PARTS <= actions, actions
        recorded = json.dumps([row.payload for row in rows], default=str)
        assert made["app_key"] not in recorded and made["capability_token"] not in recorded
        summary = next(row for row in rows if row.action == "ai_system.mcp_connection.created")
        assert summary.payload["app_key_prefix"] == made["app_key_prefix"] and summary.actor_user_id
        key = db.get(GatewayAppKey, made["app_key_id"])
        assert key.key_hash == gateway_app_key_service.hash_key(made["app_key"]) and key.scopes == ["mcp"]
        token = db.get(CapabilityToken, made["capability_token_id"])
        assert token.token_hash == token_hash(made["capability_token"]) and token.ai_system_id == env["ai_system_id"]
        agent = db.get(AgentIdentity, made["agent_id"])
        assert agent.agent_type == connections.AGENT_TYPE and agent.action_scope == ["file_read"]
        purpose = db.get(BusinessPurposeSession, made["purpose_session_id"])
        assert purpose.user_id == key.service_user_id and purpose.approved_scope["identity_id"] == agent.id
    listing = env["client"].get(f"/ai-systems/{env['ai_system_id']}/mcp-connections", headers=env["headers"])
    assert listing.status_code == 200, listing.text
    [item] = listing.json()["items"]
    assert item["agent_id"] == made["agent_id"] and item["app_key_prefixes"] == [made["app_key_prefix"]]
    assert made["app_key"] not in listing.text and made["capability_token"] not in listing.text


def test_an_inactive_ai_system_is_refused_and_nothing_is_made(env):
    with env["SessionLocal"]() as db:
        system = db.get(AISystem, env["ai_system_id"])
        system.status = "draft"
        system.metadata_json = {**dict(system.metadata_json or {}), "lifecycle_state": "PENDING_REVIEW"}
        db.commit()
    response = _connect(env)
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == "mcp_connection_ai_system_not_active"
    assert "not active" in response.json()["detail"]["message"]
    with env["SessionLocal"]() as db:
        assert db.scalars(select(AgentIdentity).where(AgentIdentity.agent_type == connections.AGENT_TYPE)).all() == []
        assert db.scalars(select(GatewayAppKey)).all() == []


def test_a_person_without_identities_manage_is_refused(env):
    with env["SessionLocal"]() as db:
        membership = db.scalar(select(UserTenantRole).where(UserTenantRole.tenant_id == env["tenant_id"]))
        membership.role = "operator"
        db.commit()
    assert _connect(env).status_code == 403
    assert env["client"].get(f"/ai-systems/{env['ai_system_id']}/mcp-connections", headers=env["headers"]).status_code == 403


def test_an_app_key_cannot_make_a_connection(env):
    made = _connect(env).json()
    response = env["client"].post(
        f"/ai-systems/{env['ai_system_id']}/mcp-connections",
        headers={"Authorization": f"Bearer {made['app_key']}"},
        json={"name": "x"},
    )
    assert response.status_code == 403 and response.json()["detail"]["code"] == "app_key_route_not_allowed"


def test_a_high_risk_system_waits_for_a_jit_approval_then_finishes(env):
    high = _create_ai_system(env["client"], headers=env["headers"], session_local=env["SessionLocal"], risk_tier="HIGH")
    first = _connect(env, high)
    assert first.status_code == 409, first.text
    detail = first.json()["detail"]
    assert detail["code"] == "jit_approval_required" and detail["approval_request_id"] and detail["agent_id"]
    assert "approval" in detail["message"]
    # Not approved yet: refused again, never bypassed.
    unapproved = _connect(env, high, agent_id=detail["agent_id"], approval_request_id=detail["approval_request_id"])
    assert unapproved.status_code == 409 and unapproved.json()["detail"]["code"] == "mcp_connection_token_refused"
    with env["SessionLocal"]() as db:
        assert db.scalars(select(GatewayAppKey).where(GatewayAppKey.ai_system_id == high)).all() == []
    decided = env["client"].post(f"/enforcement/approvals/{detail['approval_request_id']}/decision", headers=env["headers"], json={"decision": "approve"})
    assert decided.status_code == 200, decided.text
    finished = _connect(env, high, agent_id=detail["agent_id"], approval_request_id=detail["approval_request_id"])
    assert finished.status_code == 201, finished.text
    made = finished.json()
    assert made["agent_id"] == detail["agent_id"] and made["agent_created"] is False
    assert made["approval_request_id"] == detail["approval_request_id"]
    assert _open(env, made).status_code == 201
    # The approval is used once.
    again = _connect(env, high, agent_id=detail["agent_id"], approval_request_id=detail["approval_request_id"])
    assert again.status_code == 409


def _expire_sign_off(env, agent_id: str) -> None:
    with env["SessionLocal"]() as db:
        agent = db.get(AgentIdentity, agent_id)
        agent.owner_attested_at = datetime.now(timezone.utc) - timedelta(hours=2)
        agent.owner_attestation_expiry = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()


def test_the_attestation_is_bounded_and_renewed_without_a_new_key(env, monkeypatch):
    # The manual Renew button, with the backend's own renewal switched off.
    monkeypatch.setattr(connections, "auto_renew_if_due", lambda *args, **kwargs: False)
    assert _connect(env, attestation_minutes=61).status_code == 422
    made = _connect(env, attestation_minutes=30).json()
    assert _open(env, made).status_code == 201
    with env["SessionLocal"]() as db:
        agent = db.get(AgentIdentity, made["agent_id"])
        agent.owner_attested_at = datetime.now(timezone.utc) - timedelta(hours=2)
        agent.owner_attestation_expiry = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    expired = _open(env, made)
    assert expired.status_code == 403 and expired.json()["detail"]["reason_code"] == "mcp_session_owner_attestation_expired"
    listed = env["client"].get(f"/ai-systems/{env['ai_system_id']}/mcp-connections", headers=env["headers"]).json()["items"][0]
    assert listed["owner_attestation_valid"] is False

    renewed = env["client"].post(f"/ai-systems/{env['ai_system_id']}/mcp-connections/{made['agent_id']}/renew", headers=env["headers"], json={})
    assert renewed.status_code == 200, renewed.text
    assert renewed.json()["app_key_prefixes"] == [made["app_key_prefix"]]
    assert _open(env, made).status_code == 201
    too_long = env["client"].post(f"/ai-systems/{env['ai_system_id']}/mcp-connections/{made['agent_id']}/renew", headers=env["headers"], json={"attestation_minutes": 61})
    assert too_long.status_code == 422

    # A server administrator may allow longer (a product decision, off by default); never beyond 90 days.
    monkeypatch.setattr(settings, "mcp_connection_attestation_max_minutes", 24 * 60)
    longer = _connect(env, attestation_minutes=24 * 60)
    assert longer.status_code == 201, longer.text
    monkeypatch.setattr(settings, "mcp_connection_attestation_max_minutes", 10**9)
    assert connections.attestation_max_minutes() == connections.ATTESTATION_CEILING_MINUTES


def test_another_computer_reuses_the_connection_agent_only(env):
    made = _connect(env).json()
    second = _connect(env, agent_id=made["agent_id"])
    assert second.status_code == 201, second.text
    assert second.json()["agent_id"] == made["agent_id"] and second.json()["app_key"] != made["app_key"]
    assert _open(env, second.json()).status_code == 201
    assert _connect(env, agent_id=made["agent_id"], access="read_write").status_code == 409
    other = env["client"].post("/ai-iam/agents", headers=env["headers"], json={"name": "plain agent"}).json()
    refused = _connect(env, agent_id=other["id"])
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "mcp_connection_agent_not_a_connection"
    assert _connect(env, token_days=366).status_code == 422
    assert _connect(env, access="admin").status_code == 422


def test_a_self_signed_server_reports_its_certificate_but_never_its_key(env, monkeypatch):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from app.services import extension_downloads as ext
    from app.services import https_runtime, tls_service

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hawk.local")])
    cert = tls_service.make_certificate(subject=name, public_key=key.public_key(), signer_key=key, names=["hawk.local"], now=dt.datetime.now(dt.timezone.utc))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    class Active:
        def load(self):
            return tls_service.Pem(cert=cert, key=key_pem)

    class Manager:
        def _certificate(self, make=True):
            assert make is False
            return Active()

    monkeypatch.setattr(ext, "https_state", lambda: ("https", True))
    monkeypatch.setattr(https_runtime, "manager", lambda: Manager())
    made = _connect(env).json()
    assert made["server_certificate_self_signed"] is True
    assert made["server_certificate_pem"] == cert.decode("ascii")
    assert "PRIVATE KEY" not in json.dumps(made)
    monkeypatch.setattr(ext, "https_state", lambda: ("https", False))
    assert _connect(env).json()["server_certificate_pem"] is None


def test_the_backend_renews_the_sign_off_while_the_administrator_and_the_keys_last(env):
    made = _connect(env).json()
    _expire_sign_off(env, made["agent_id"])
    # Nobody presses Renew: opening a session renews the sign-off for an hour, and the purpose with it.
    assert _open(env, made).status_code == 201
    now = datetime.now(timezone.utc)
    with env["SessionLocal"]() as db:
        agent = db.get(AgentIdentity, made["agent_id"])
        expiry = connections._aware(agent.owner_attestation_expiry)
        assert timedelta(minutes=55) < expiry - now <= timedelta(minutes=60)
        purpose = db.get(BusinessPurposeSession, made["purpose_session_id"])
        assert connections._aware(purpose.expires_at) == expiry
        renewal = db.scalars(
            select(AuditLog).where(AuditLog.tenant_id == env["tenant_id"], AuditLog.action == "ai_system.mcp_connection.auto_renewed")
        ).all()
        assert len(renewal) == 1
        assert renewal[0].payload["vouched_by_user_id"] == renewal[0].actor_user_id
        assert renewal[0].payload["capability_token_id"] == made["capability_token_id"]
        # Far from its end, the sign-off is left as it is.
        assert connections.auto_renew_if_due(db, tenant_id=env["tenant_id"], agent=agent) is False


def test_the_backend_stops_renewing_once_the_administrator_is_no_longer_one(env):
    made = _connect(env).json()
    with env["SessionLocal"]() as db:
        issuer = db.get(CapabilityToken, made["capability_token_id"]).issued_by_user_id
        role = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == issuer, UserTenantRole.tenant_id == env["tenant_id"]))
        role.role = "viewer"
        db.commit()
    _expire_sign_off(env, made["agent_id"])
    refused = _open(env, made)
    assert refused.status_code == 403 and refused.json()["detail"]["reason_code"] == "mcp_session_owner_attestation_expired"


def test_the_backend_does_not_renew_a_revoked_key_or_an_agent_made_by_hand(env):
    made = _connect(env).json()
    _expire_sign_off(env, made["agent_id"])
    with env["SessionLocal"]() as db:
        db.get(GatewayAppKey, made["app_key_id"]).revoked_at = datetime.now(timezone.utc)
        db.commit()
        agent = db.get(AgentIdentity, made["agent_id"])
        assert connections.auto_renew_if_due(db, tenant_id=env["tenant_id"], agent=agent) is False
        assert connections._aware(agent.owner_attestation_expiry) < datetime.now(timezone.utc)
        agent.agent_type = "custom"
        db.get(GatewayAppKey, made["app_key_id"]).revoked_at = None
        db.commit()
        assert connections.auto_renew_if_due(db, tenant_id=env["tenant_id"], agent=agent) is False
