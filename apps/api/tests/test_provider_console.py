"""The provider console (HK-00.03.78): provider operators, delegated sessions, tenant isolation and the audit trail."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.cli import provider_operator as provider_cli
from app.core.config import settings
from app.db.models.audit import AuditLog
from app.db.models.provider import ProviderDelegation
from app.db.models.tenant import Tenant
from app.db.models.user import User
from app.db.session import Base, get_db
from app.main import app
from app.services import provider_service, user_activity

PASSWORD = "Password123!"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'provider.sqlite3'}", connect_args={"check_same_thread": False})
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
    monkeypatch.setattr(settings, "provider_require_two_step", False)
    client = TestClient(app)
    people = {}
    for key in ("provider", "alpha", "beta"):
        response = client.post("/auth/register", json={"email": f"{key}@{key}.example", "password": PASSWORD, "full_name": key.title()})
        assert response.status_code == 200, response.text
        body = response.json()
        people[key] = {"token": body["access_token"], "tenant": body["tenants"][0]["id"], "user": body["user"]["id"], "email": f"{key}@{key}.example"}
        if key == "provider":
            # The server's own tenant is the first one made.
            with factory() as db:
                db.get(Tenant, people[key]["tenant"]).created_at = datetime(2020, 1, 1, tzinfo=UTC)
                db.commit()
    assert provider_cli.main(["grant", people["provider"]["email"]], session_factory=factory) == 0
    try:
        yield {"client": client, "db": factory, "people": people}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _h(person: dict, tenant: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {person['token']}", "X-Tenant-ID": tenant or person["tenant"]}


def _enter(env, tenant: str, minutes: int = 60):
    p = env["people"]["provider"]
    return env["client"].post(f"/provider/tenants/{tenant}/sessions", headers=_h(p), json={"reason": "Ticket CQ-1234 rollout help", "minutes": minutes})


def _approve(env, owner_key: str, delegation_id: str):
    owner = env["people"][owner_key]
    return env["client"].post(f"/settings/provider-access/requests/{delegation_id}/approve", headers=_h(owner))


def _active_in_alpha(env) -> str:
    alpha = env["people"]["alpha"]
    asked = _enter(env, alpha["tenant"])
    assert asked.status_code == 201, asked.text
    assert asked.json()["session"]["status"] == "pending"
    approved = _approve(env, "alpha", asked.json()["session"]["id"])
    assert approved.status_code == 200, approved.text
    assert approved.json()["session"]["status"] == "active"
    return asked.json()["session"]["id"]


def test_only_operators_see_the_provider_console(env):
    client, people = env["client"], env["people"]
    for key in ("alpha", "beta"):
        assert client.get("/provider/overview", headers=_h(people[key])).status_code == 404
        assert client.post(f"/provider/tenants/{people['beta']['tenant']}/sessions", headers=_h(people[key]), json={"reason": "x" * 20}).status_code == 404
    assert client.get("/auth/me", headers=_h(people["alpha"])).json()["provider_operator"] is False
    assert client.get("/auth/me", headers=_h(people["provider"])).json()["provider_operator"] is True
    overview = client.get("/provider/overview", headers=_h(people["provider"]))
    assert overview.status_code == 200
    body = overview.json()
    rows = {row["id"]: row for row in body["tenants"]}
    assert set(rows) == {people[k]["tenant"] for k in ("provider", "alpha", "beta")}
    assert rows[people["provider"]["tenant"]]["installation"] is True
    assert rows[people["alpha"]["tenant"]]["people"] == 1
    # Counts and settings only: nothing from inside a tenant.
    allowed = {"id", "name", "slug", "active", "installation", "protectionMode", "providerAccess", "createdByProvider", "people", "seatCap", "browsers", "endpoints", "openCritical", "connectorErrors", "lastActivity", "providerSession", "createdAt"}
    assert set(rows[people["alpha"]["tenant"]]) <= allowed
    assert body["licence"]["activeTenants"] == 3


def test_no_access_without_a_session_and_approval_is_needed(env):
    client, people = env["client"], env["people"]
    provider = people["provider"]
    assert client.get("/iam/people", headers=_h(provider, people["alpha"]["tenant"])).status_code == 403
    asked = _enter(env, people["alpha"]["tenant"])
    assert asked.json()["session"]["status"] == "pending"
    # Pending is not in force.
    assert client.get("/iam/people", headers=_h(provider, people["alpha"]["tenant"])).status_code == 403
    # Another tenant's admin cannot approve it.
    assert client.post(f"/settings/provider-access/requests/{asked.json()['session']['id']}/approve", headers=_h(people["beta"])).status_code == 404
    assert _approve(env, "alpha", asked.json()["session"]["id"]).status_code == 200
    assert client.get("/iam/people", headers=_h(provider, people["alpha"]["tenant"])).status_code == 200


def test_a_delegated_session_reaches_one_tenant_only(env):
    client, people = env["client"], env["people"]
    provider = people["provider"]
    _active_in_alpha(env)
    for route in ("/iam/people", "/settings/me", "/settings/provider-access", "/findings"):
        assert client.get(route, headers=_h(provider, people["beta"]["tenant"])).status_code == 403, route
    assert client.get("/iam/people", headers=_h(provider, people["alpha"]["tenant"])).status_code == 200


def test_tenant_a_cannot_read_tenant_b(env):
    client, people = env["client"], env["people"]
    alpha, beta = people["alpha"], people["beta"]
    team = client.post("/iam/teams", headers=_h(beta), json={"name": "Beta risk"})
    assert team.status_code in (200, 201), team.text
    team_id = (team.json().get("team") or team.json()).get("id")
    for route in ("/iam/people", "/settings/me", "/settings/provider-access", "/findings", "/ai-systems"):
        assert client.get(route, headers=_h(alpha, beta["tenant"])).status_code == 403, route
    # Beta's team through Alpha's own tenant: not there.
    changed = client.put(f"/iam/teams/{team_id}", headers=_h(alpha), json={"name": "Taken"})
    assert changed.status_code in (403, 404), changed.text
    names = [t.get("name") for t in client.get("/iam/people", headers=_h(alpha)).json().get("teams", [])]
    assert "Beta risk" not in names


def test_every_delegated_request_is_in_both_audit_logs(env):
    client, people, factory = env["client"], env["people"], env["db"]
    delegation_id = _active_in_alpha(env)
    assert client.get("/iam/people", headers=_h(people["provider"], people["alpha"]["tenant"])).status_code == 200
    with factory() as db:
        tenant_rows = list(db.scalars(select(AuditLog).where(AuditLog.tenant_id == people["alpha"]["tenant"], AuditLog.action == "provider.delegated.request")))
        system_rows = list(db.scalars(select(AuditLog).where(AuditLog.tenant_id.is_(None), AuditLog.action == "provider.delegated.request")))
    assert tenant_rows and system_rows
    assert tenant_rows[-1].actor_type == "provider_operator"
    assert tenant_rows[-1].actor_user_id == people["provider"]["user"]
    assert tenant_rows[-1].payload["route"] == "/iam/people"
    assert tenant_rows[-1].payload["delegationId"] == delegation_id
    assert system_rows[-1].payload["tenantId"] == people["alpha"]["tenant"]
    log = client.get("/provider/audit", headers=_h(people["provider"])).json()["entries"]
    assert any(entry["action"] == "provider.request.approved" for entry in log)


def test_what_a_delegated_session_never_does(env):
    client, people = env["client"], env["people"]
    provider, alpha = people["provider"], people["alpha"]
    _active_in_alpha(env)
    h = _h(provider, alpha["tenant"])
    refused = client.post(f"/iam/people/{alpha['user']}/reset", headers=h)
    assert refused.status_code == 403
    assert "provider operator" in refused.text
    assert client.put("/settings/provider-access", headers=h, json={"access": "always"}).status_code == 403
    assert client.post("/sso/scim-tokens", headers=h, json={"name": "x"}).status_code == 403
    me_added = client.post("/iam/people", headers=h, json={"email": provider["email"], "role": "admin"})
    assert me_added.status_code == 403
    assert client.get("/iam/people", headers=h).status_code == 200


def test_never_ends_sessions_and_refuses_requests(env):
    client, people = env["client"], env["people"]
    provider, alpha = people["provider"], people["alpha"]
    _active_in_alpha(env)
    assert client.put("/settings/provider-access", headers=_h(alpha), json={"access": "never"}).status_code == 200
    assert client.get("/iam/people", headers=_h(provider, alpha["tenant"])).status_code == 403
    assert _enter(env, alpha["tenant"]).status_code == 403
    assert client.get("/provider/session", headers=_h(provider)).json()["session"] is None


def test_tenant_ends_a_session_and_sessions_expire(env):
    client, people, factory = env["client"], env["people"], env["db"]
    provider, alpha = people["provider"], people["alpha"]
    delegation_id = _active_in_alpha(env)
    with factory() as db:
        db.get(ProviderDelegation, delegation_id).expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
    assert client.get("/iam/people", headers=_h(provider, alpha["tenant"])).status_code == 403
    assert client.get("/provider/session", headers=_h(provider)).json()["session"] is None
    second = _active_in_alpha(env)
    assert client.post(f"/settings/provider-access/sessions/{second}/end", headers=_h(alpha)).status_code == 200
    assert client.get("/iam/people", headers=_h(provider, alpha["tenant"])).status_code == 403


def test_one_tenant_at_a_time_and_leaving(env):
    client, people = env["client"], env["people"]
    provider = people["provider"]
    first = _active_in_alpha(env)
    beta_request = _enter(env, people["beta"]["tenant"])
    assert beta_request.status_code == 201
    assert client.get("/iam/people", headers=_h(provider, people["alpha"]["tenant"])).status_code == 403
    with env["db"]() as db:
        assert db.get(ProviderDelegation, first).ended_reason == "replaced"
    left = client.post("/provider/session/leave", headers=_h(provider))
    assert left.json()["session"]["status"] == "cancelled"


def test_create_suspend_and_enter_a_provider_made_tenant(env, monkeypatch):
    client, people = env["client"], env["people"]
    provider = people["provider"]
    made = client.post("/provider/tenants", headers=_h(provider), json={"name": "Gamma Bank", "slug": "gamma-bank", "adminEmail": "ciso@gamma.example", "protectionMode": "monitor"})
    assert made.status_code == 201, made.text
    tenant_id = made.json()["tenant"]["id"]
    assert made.json()["temporaryPassword"]
    assert client.post("/provider/tenants", headers=_h(provider), json={"name": "Gamma 2", "slug": "gamma-bank", "adminEmail": "x@gamma.example"}).status_code == 409
    assert client.post("/provider/tenants", headers=_h(provider), json={"name": "Mine", "slug": "mine-1", "adminEmail": provider["email"]}).status_code == 400
    # A tenant the provider made allows access at once.
    entered = _enter(env, tenant_id)
    assert entered.json()["session"]["status"] == "active"
    assert client.get("/iam/people", headers=_h(provider, tenant_id)).status_code == 200
    assert client.post(f"/provider/tenants/{tenant_id}/suspend", headers=_h(provider), json={}).status_code == 400
    assert client.post(f"/provider/tenants/{tenant_id}/suspend", headers=_h(provider), json={"confirm": True}).status_code == 200
    assert client.get("/iam/people", headers=_h(provider, tenant_id)).status_code == 403
    assert client.post(f"/provider/tenants/{provider['tenant']}/suspend", headers=_h(provider), json={"confirm": True}).status_code == 400
    assert client.post(f"/provider/tenants/{tenant_id}/reactivate", headers=_h(provider), json={"confirm": True}).json()["active"] is True
    monkeypatch.setattr(provider_service, "CREATE_PER_HOUR", 1)
    assert client.post("/provider/tenants", headers=_h(provider), json={"name": "Delta", "slug": "delta-1", "adminEmail": "a@delta.example"}).status_code == 429


def test_the_servers_own_tenant_and_two_step(env, monkeypatch):
    people = env["people"]
    assert _enter(env, people["provider"]["tenant"]).status_code == 400
    monkeypatch.setattr(settings, "provider_require_two_step", True)
    refused = _enter(env, people["alpha"]["tenant"])
    assert refused.status_code == 403
    assert "two-step" in refused.text


def test_revoking_an_operator_ends_their_session(env):
    client, people, factory = env["client"], env["people"], env["db"]
    _active_in_alpha(env)
    assert provider_cli.main(["revoke", people["provider"]["email"]], session_factory=factory) == 0
    assert client.get("/iam/people", headers=_h(people["provider"], people["alpha"]["tenant"])).status_code == 403
    assert client.get("/provider/overview", headers=_h(people["provider"])).status_code == 404
    with factory() as db:
        assert db.scalar(select(User.is_provider_operator).where(User.id == people["provider"]["user"])) is False


def test_a_delegated_session_leaves_no_way_in_or_out_behind(env):
    client, people = env["client"], env["people"]
    provider, alpha = people["provider"], people["alpha"]
    _active_in_alpha(env)
    h = _h(provider, alpha["tenant"])
    # No role that lets people in, manages roles or settings, or changes sign-in.
    for role in ("owner", "admin"):
        given = client.post("/iam/people", headers=h, json={"email": f"{role}-helper@elsewhere.example", "role": role})
        assert given.status_code == 403, given.text
    viewer = client.post("/iam/people", headers=h, json={"email": "viewer@alpha.example", "role": "viewer"})
    assert viewer.status_code in (200, 201), viewer.text
    viewer_id = viewer.json()["user"]["id"]
    assert client.put(f"/iam/people/{viewer_id}", headers=h, json={"role": "admin"}).status_code == 403
    assert client.put(f"/iam/people/{viewer_id}", headers=h, json={"email": "taken@elsewhere.example"}).status_code == 403
    # The tenant's own admin can.
    assert client.put(f"/iam/people/{viewer_id}", headers=_h(alpha), json={"role": "admin"}).status_code == 200
    for method, route, body in (
        ("put", "/iam/join-settings", {"enabled": True}),
        ("post", "/settings/alerts/destinations", {"kind": "webhook", "url": "https://collector.example/hook"}),
        ("post", "/settings/siem/streams", {"name": "x"}),
        ("post", "/backups/key/show", {}),
        ("post", "/settings/report-schedules", {"name": "x"}),
    ):
        refused = getattr(client, method)(route, headers=h, json=body)
        assert refused.status_code == 403, (route, refused.text)


def test_turning_two_step_off_ends_what_a_session_can_do(env, monkeypatch):
    client, people, factory = env["client"], env["people"], env["db"]
    _active_in_alpha(env)
    monkeypatch.setattr(settings, "provider_require_two_step", True)
    # The operator has no two-step sign-in: with the requirement on, the session counts for nothing.
    assert client.get("/iam/people", headers=_h(people["provider"], people["alpha"]["tenant"])).status_code == 403
    with factory() as db:
        db.get(User, people["provider"]["user"]).mfa_enabled_at = datetime.now(UTC)
        db.commit()
    assert client.get("/iam/people", headers=_h(people["provider"], people["alpha"]["tenant"])).status_code == 200


def test_provider_changes_by_cookie_need_the_csrf_header(env):
    client = TestClient(app)
    signed = client.post("/auth/login", json={"email": "provider@provider.example", "password": PASSWORD}, headers={"X-Hawk-Session": "cookie"})
    assert signed.status_code == 200, signed.text
    body = {"name": "Csrf Co", "slug": "csrf-co", "adminEmail": "a@csrf.example"}
    missing = client.post("/provider/tenants", json=body)
    assert missing.status_code == 403
    token = client.cookies.get("__Host-hawk_csrf") or client.cookies.get("hawk_csrf")
    assert client.post("/provider/tenants", json=body, headers={"X-CSRF-Token": token}).status_code == 201
    client.close()


def test_the_provider_session_is_read_from_a_customer_tenant_too(env):
    client, people = env["client"], env["people"]
    _active_in_alpha(env)
    # The banner asks while the console is switched to the customer tenant.
    answer = client.get("/provider/session", headers=_h(people["provider"], people["alpha"]["tenant"]))
    assert answer.status_code == 200 and answer.json()["session"]["status"] == "active"


def test_a_customer_admin_can_neither_add_nor_manage_a_provider_operator(env):
    client, people, factory = env["client"], env["people"], env["db"]
    alpha, provider = people["alpha"], people["provider"]
    added = client.post("/iam/people", headers=_h(alpha), json={"email": provider["email"], "role": "viewer"})
    assert added.status_code == 403, added.text
    # A membership from before the operator was granted: still not theirs to reset or rename.
    from app.db.models.user import UserTenantRole

    with factory() as db:
        db.add(UserTenantRole(user_id=provider["user"], tenant_id=alpha["tenant"], role="viewer"))
        db.commit()
    assert client.post(f"/iam/people/{provider['user']}/reset", headers=_h(alpha)).status_code == 403
    assert client.put(f"/iam/people/{provider['user']}", headers=_h(alpha), json={"email": "mine@alpha.example"}).status_code == 403
