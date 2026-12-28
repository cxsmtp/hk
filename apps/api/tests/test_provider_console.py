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
    # No account at all: one the provider chose would outlast the session.
    refused_viewer = client.post("/iam/people", headers=h, json={"email": "viewer@alpha.example", "role": "viewer", "password": "Chosen-Pass-99"})
    assert refused_viewer.status_code == 403, refused_viewer.text
    assert "temporary" not in refused_viewer.json()
    viewer = client.post("/iam/people", headers=_h(alpha), json={"email": "viewer@alpha.example", "role": "viewer"})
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


# ---- The security review's fixes (HK-00.03.78) -----------------------------------------------------------------------

import re

from fastapi.routing import APIRoute

from app.core.tenant import DELEGATION_REFUSED


def _routes():
    def walk(routes):
        for route in routes:
            if hasattr(route, "effective_route_contexts"):
                for context in route.effective_route_contexts():
                    yield context.original_route
            else:
                yield route

    return [route for route in walk(app.routes) if isinstance(route, APIRoute)]


#: Write routes whose path names a token, key, credential, grant, enrolment or secret, reviewed and allowed in a
#: delegated session, each with the reason. Anything new of the kind fails the test below until refused or reviewed.
DELEGATION_REVIEWED = {
    ("POST", "/ai-iam/tokens/{token_id}/revoke"): "takes a token away; hands nothing out",
    ("POST", "/ai-system-approvals/grants/{grant_id}/revoke"): "takes a grant away",
    ("POST", "/ai-systems/{ai_system_id}/app-keys/{key_id}/revoke"): "takes an application key away",
    ("POST", "/extension/enrollment-tokens/{token_id}/revoke"): "takes an enrolment token away",
    ("POST", "/native-controls/integrations/{integration_id}/credentials/{credential_id}/revoke"): "takes a workload credential away",
    ("POST", "/integrations/google-drive/agent-access/grants/{grant_id}/revoke/execute"): "removes a third-party sharing grant",
    ("POST", "/integrations/google-drive/agent-access/grants/{grant_id}/revoke/preview"): "previews removing a sharing grant",
    ("POST", "/integrations/m365/grants/{grant_id}/actions/execute"): "a response action on a Microsoft 365 grant; issues nothing",
    ("POST", "/integrations/m365/grants/{grant_id}/actions/preview"): "previews a response action",
    ("POST", "/backups/key/confirm"): "installation admins only, which a delegated session never is",
    ("POST", "/settings/connector-keys/rotate"): "installation admins only, which a delegated session never is",
    ("POST", "/settings/private-access/rotate-key"): "installation admins only, which a delegated session never is",
    ("POST", "/settings/private-access/enrolment"): "installation admins only, which a delegated session never is",
    ("POST", "/endpoint-agent/auth/token"): "a device's own credential exchange; no person's session",
    ("POST", "/endpoint-agent/enroll"): "a device enrolling with a token it already holds; no person's session",
    ("POST", "/extension/enroll"): "a browser enrolling with a token it already holds; no person's session",
    ("POST", "/user-visibility/prompt-reveal/{grant_id}"): "uses a reveal grant the caller holds; a delegated session can get none",
}
_CREDENTIAL_WORDS = re.compile(r"token|key|credential|grant|enrol|secret", re.IGNORECASE)


def test_every_credential_route_is_refused_or_reviewed():
    routes = _routes()
    declared = {(method, route.path) for route in routes for method in route.methods}
    assert not [entry for entry in DELEGATION_REFUSED if entry not in declared], "a refused route that no longer exists"
    assert not [entry for entry in DELEGATION_REVIEWED if entry not in declared], "a reviewed route that no longer exists"
    unreviewed = sorted(
        (method, route.path)
        for route in routes
        for method in route.methods
        if method in {"POST", "PUT", "PATCH", "DELETE"}
        and _CREDENTIAL_WORDS.search(route.path)
        and (method, route.path) not in DELEGATION_REFUSED
        and (method, route.path) not in DELEGATION_REVIEWED
    )
    assert unreviewed == [], f"refuse these in a delegated session (app/core/tenant.py) or review them here: {unreviewed}"


def test_a_delegated_session_cannot_widen_roles_or_mint_credentials(env, monkeypatch):
    client, people = env["client"], env["people"]
    monkeypatch.setattr(settings, "native_control_framework", True)
    alpha = people["alpha"]
    _active_in_alpha(env)
    h = _h(people["provider"], alpha["tenant"])
    # The tenant's own admin makes a harmless role; the provider can neither widen nor delete it.
    made = client.put("/iam/roles/new", headers=_h(alpha), json={"name": "Helper", "permissions": ["discovery.view"]})
    assert made.status_code in (200, 201), made.text
    assert client.put("/iam/roles/new", headers=h, json={"name": "Mine", "permissions": ["discovery.view"]}).status_code == 403
    for method, route in (
        ("put", "/iam/roles/some-role"),
        ("delete", "/iam/roles/some-role"),
        ("post", "/iam/people/some-user/approve"),
        ("post", "/ai-systems/some-system/mcp-connections"),
        ("post", "/ai-systems/some-system/mcp-connections/some-agent/renew"),
        ("post", "/extension/enrollment-tokens"),
        ("post", "/ai-iam/delegate"),
        ("post", "/ai-iam/purpose-sessions"),
        ("post", "/endpoint-agent/enrollment-authorizations"),
        ("post", "/endpoint-agent/identities/some-endpoint/reenroll-authorizations"),
        ("post", "/endpoint-agent/msi-enrollment-tokens"),
        ("post", "/native-controls/integrations/some-integration/credentials"),
        ("post", "/user-visibility/access-grants"),
        ("post", "/user-visibility/prompts/some-action/reveal-grants"),
        ("put", "/user-visibility/privacy-settings"),
        ("delete", "/settings/alerts/destinations/some-destination"),
        ("delete", "/settings/siem/streams/some-stream"),
        ("delete", "/settings/report-schedules/some-schedule"),
        ("delete", "/sso/scim-tokens/some-token"),
        ("delete", "/sso/group-mappings/some-mapping"),
    ):
        kwargs = {} if method == "delete" else {"json": {}}
        refused = getattr(client, method)(route, headers=h, **kwargs)
        assert refused.status_code == 403 and "provider operator" in refused.text, (method, route, refused.status_code, refused.text)


def test_a_delegated_change_is_audited_before_it_runs(env, monkeypatch):
    client, people, factory = env["client"], env["people"], env["db"]
    alpha = people["alpha"]
    _active_in_alpha(env)
    h = _h(people["provider"], alpha["tenant"])
    made = client.post("/iam/teams", headers=h, json={"name": "Provider team"})
    assert made.status_code in (200, 201), made.text
    with factory() as db:
        intents = list(db.scalars(select(AuditLog).where(AuditLog.tenant_id == alpha["tenant"], AuditLog.action == "provider.delegated.intent")))
        system = list(db.scalars(select(AuditLog).where(AuditLog.tenant_id.is_(None), AuditLog.action == "provider.delegated.intent")))
    assert intents and system and intents[-1].payload["route"] == "/iam/teams"

    def broken(*_args, **_kwargs):
        raise RuntimeError("audit store down")

    # The trail cannot be written: the change is refused, not made.
    monkeypatch.setattr(provider_service, "record_delegated_intent", broken)
    refused = client.post("/iam/teams", headers=h, json={"name": "Untraced team"})
    assert refused.status_code == 503, refused.text
    teams = client.get("/iam/people", headers=_h(alpha)).json()
    assert "Untraced team" not in str(teams)
    # Reads are still recorded once answered, and still work.
    assert client.get("/iam/people", headers=h).status_code == 200


def test_an_unexpected_error_in_a_delegated_request_is_recorded(env, monkeypatch):
    people, factory = env["people"], env["db"]
    alpha = people["alpha"]
    _active_in_alpha(env)
    from app.services import iam_service

    def boom(*_args, **_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(iam_service, "create_team", boom)
    quiet = TestClient(app, raise_server_exceptions=False)
    answer = quiet.post("/iam/teams", headers=_h(people["provider"], alpha["tenant"]), json={"name": "Boom"})
    quiet.close()
    assert answer.status_code == 500
    with factory() as db:
        rows = list(db.scalars(select(AuditLog).where(AuditLog.tenant_id == alpha["tenant"], AuditLog.action == "provider.delegated.request")))
    assert any(row.payload.get("status") == 500 and row.payload.get("route") == "/iam/teams" for row in rows)


def test_changing_tenants_needs_two_step(env, monkeypatch):
    client, people, factory = env["client"], env["people"], env["db"]
    provider = people["provider"]
    monkeypatch.setattr(settings, "provider_require_two_step", True)
    body = {"name": "Epsilon", "slug": "epsilon-1", "adminEmail": "ciso@epsilon.example"}
    refused = client.post("/provider/tenants", headers=_h(provider), json=body)
    assert refused.status_code == 403 and "two-step" in refused.text
    assert client.post(f"/provider/tenants/{people['alpha']['tenant']}/suspend", headers=_h(provider), json={"confirm": True}).status_code == 403
    # Reading the console and leaving a session still work.
    assert client.get("/provider/overview", headers=_h(provider)).status_code == 200
    assert client.post("/provider/session/leave", headers=_h(provider)).status_code == 200
    with factory() as db:
        db.get(User, provider["user"]).mfa_enabled_at = datetime.now(UTC)
        db.commit()
    assert client.post("/provider/tenants", headers=_h(provider), json=body).status_code == 201


def test_a_new_tenant_never_takes_an_existing_account_as_owner(env):
    client, people = env["client"], env["people"]
    taken = client.post("/provider/tenants", headers=_h(people["provider"]), json={"name": "Zeta", "slug": "zeta-1", "adminEmail": people["beta"]["email"]})
    assert taken.status_code == 409, taken.text
    made = client.post("/provider/tenants", headers=_h(people["provider"]), json={"name": "Zeta", "slug": "zeta-1", "adminEmail": "ciso@zeta.example"})
    assert made.status_code == 201
    assert "existingAccount" not in made.json()["admin"]
    assert made.json()["temporaryPassword"]


def test_operators_are_members_of_the_servers_own_tenant_only(env):
    people, factory = env["people"], env["db"]
    # A member of a customer tenant only (alpha's owner) cannot be made an operator.
    assert provider_cli.main(["grant", people["alpha"]["email"]], session_factory=factory) == 1
    with factory() as db:
        assert db.scalar(select(User.is_provider_operator).where(User.id == people["alpha"]["user"])) is False


def test_a_customer_identity_provider_never_renames_an_operator(env):
    people, factory = env["people"], env["db"]
    from types import SimpleNamespace

    from app.db.models.user import UserTenantRole
    from app.services import scim_service

    provider = people["provider"]
    with factory() as db:
        db.add(UserTenantRole(user_id=provider["user"], tenant_id=people["alpha"]["tenant"], role="viewer"))
        db.commit()
        # Their only other membership is the server's own tenant: without the guard, alpha's IdP would re-address them.
        db.query(UserTenantRole).filter(UserTenantRole.user_id == provider["user"], UserTenantRole.tenant_id == provider["tenant"]).delete()
        db.commit()
        user = db.get(User, provider["user"])
        identity = SimpleNamespace(given_name="Evil", family_name="Rename", display_name="", user_name="mine@alpha.example", emails=[])
        scim_service._sync_person(db, people["alpha"]["tenant"], user, identity)
        assert user.email == provider["email"]
        assert user.full_name != "Evil Rename"


def test_only_one_open_delegation_per_operator(env):
    people, factory = env["people"], env["db"]
    from sqlalchemy.exc import IntegrityError

    with factory() as db:
        for tenant in (people["alpha"]["tenant"], people["beta"]["tenant"]):
            db.add(ProviderDelegation(operator_user_id=people["provider"]["user"], tenant_id=tenant, reason="race", minutes=60, status="active"))
        with pytest.raises(IntegrityError):
            db.commit()


def test_migration_0138_adds_the_one_open_session_index(tmp_path):
    from importlib import import_module

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import inspect

    migration = import_module("app.db.migrations.versions.0138_provider_console")
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    Base.metadata.create_all(bind=engine, tables=[Tenant.__table__, User.__table__])
    with engine.begin() as connection:
        migration.op = Operations(MigrationContext.configure(connection))  # type: ignore[attr-defined]
        for _ in range(2):
            migration.upgrade()
            indexes = {index["name"]: index for index in inspect(connection).get_indexes("provider_delegations")}
            assert indexes["uq_provider_delegations_operator_open"]["unique"]
            migration.downgrade()
            assert "provider_delegations" not in inspect(connection).get_table_names()
    engine.dispose()


def test_a_delegated_session_never_downloads_the_tenants_logs(env):
    """Logs → Download (HK-00.03.81) takes the tenant's logs off the server: never in a delegated session."""

    client, people = env["client"], env["people"]
    _active_in_alpha(env)
    h = _h(people["provider"], people["alpha"]["tenant"])
    assert client.get("/logs/options", headers=h).status_code == 200
    refused = client.get("/logs/download", headers=h)
    assert refused.status_code == 403, refused.text
    assert "provider operator" in refused.text
    # The tenant's own owner still can.
    assert client.get("/logs/download?days=1", headers=_h(people["alpha"])).status_code == 200
