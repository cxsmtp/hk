"""Single sign-on settings (app/api/routers/sso.py) and identity-provider groups (app/services/idp_groups.py): SSO
enforcement with a break-glass Owner; group mappings putting people in teams and roles, so that team-scoped policy rules
apply to them; taking it back when they leave the group; the limits on what a mapping may give; tenant isolation."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from app.db.models.audit import AuditLog
from app.db.models.iam import IamTeam
from app.db.models.sso import TenantSso
from app.db.models.user import User, UserTenantRole
from app.services import idp_groups
from app.services.policy_scope_service import resolve_scoped_policy_rules
from tests.sso_helpers import PASSWORD, env, make_idp, member  # noqa: F401 - env is the fixture

SCIM = "/scim/v2"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"


def login(env, email: str):
    env["client"].cookies.clear()
    return env["client"].post("/auth/login", json={"email": email, "password": PASSWORD})


def ready_saml(env, tenant_id: str, *, tested: bool = True) -> None:
    idp = make_idp()
    with env["db"]() as db:
        db.add(TenantSso(tenant_id=tenant_id, saml_enabled=True, idp_entity_id=idp.entity_id, idp_sso_url=idp.sso_url, idp_certificates=[idp.cert_pem], domains=["acme.test"], tested_at=datetime.now(timezone.utc) if tested else None))
        db.commit()


def team(env, tenant_id: str, name: str, parent_id: str | None = None) -> str:
    with env["db"]() as db:
        row = IamTeam(tenant_id=tenant_id, name=name, parent_id=parent_id, leader_ids=[])
        db.add(row)
        db.commit()
        return row.id


def test_enforcement_needs_a_tested_basis_and_a_break_glass_owner(env):
    owner = member(env, "owner@acme.test", "owner")
    member(env, "pat@acme.test", "operator")
    c = env["client"]
    put = lambda body: c.put("/sso/settings", headers=owner["h"], json=body)  # noqa: E731
    assert put({"enforce": {"on": True}}).status_code == 400  # no break-glass Owner
    assert put({"enforce": {"breakGlassUserId": "someone-else"}}).status_code == 400
    with env["db"]() as db:
        pat_id = db.scalar(select(User.id).where(User.email == "pat@acme.test"))
    assert put({"enforce": {"breakGlassUserId": pat_id}}).status_code == 400  # not an Owner
    assert put({"enforce": {"breakGlassUserId": owner["id"], "on": True}}).status_code == 400  # nothing to sign in with yet
    ready_saml(env, owner["tenant"], tested=False)
    assert put({"enforce": {"breakGlassUserId": owner["id"], "on": True}}).status_code == 400  # SAML not tested
    with env["db"]() as db:
        db.get(TenantSso, owner["tenant"]).tested_at = datetime.now(timezone.utc)
        db.commit()
    answer = put({"enforce": {"breakGlassUserId": owner["id"], "on": True}})
    assert answer.status_code == 200, answer.text
    assert answer.json()["enforce"]["on"] is True and answer.json()["enforce"]["basis"] == "saml"
    # The break-glass Owner cannot be taken away while it is on.
    assert put({"enforce": {"breakGlassUserId": None}}).status_code == 400
    # Passwords: the break-glass Owner only.
    refused = login(env, "pat@acme.test")
    assert refused.status_code == 403 and "Sign in with SSO" in refused.json()["detail"]
    assert login(env, "owner@acme.test").status_code == 200
    # A wrong password still says only that.
    env["client"].cookies.clear()
    assert env["client"].post("/auth/login", json={"email": "pat@acme.test", "password": "wrong-Password-1"}).status_code == 401
    # Off again: passwords work.
    assert put({"enforce": {"on": False}}).status_code == 200
    assert login(env, "pat@acme.test").status_code == 200
    with env["db"]() as db:
        actions = [r.action for r in db.scalars(select(AuditLog))]
    assert "sso.settings.changed" in actions and "auth.sign_in.refused" in actions


def test_enforcement_in_one_workspace_does_not_reach_another(env):
    owner = member(env, "owner@acme.test", "owner")
    member(env, "owner@beta.test", "owner", tenant="beta")
    member(env, "sam@beta.test", "operator", tenant="beta")
    ready_saml(env, owner["tenant"])
    assert env["client"].put("/sso/settings", headers=owner["h"], json={"enforce": {"breakGlassUserId": owner["id"], "on": True}}).status_code == 200
    assert login(env, "sam@beta.test").status_code == 200
    assert login(env, "owner@beta.test").status_code == 200


def test_settings_need_the_sso_permission(env):
    member(env, "owner@acme.test", "owner")
    admin = member(env, "admin@acme.test", "admin")
    analyst = member(env, "pat@acme.test", "operator")
    c = env["client"]
    assert c.get("/sso/settings", headers=analyst["h"]).status_code == 403
    assert c.put("/sso/settings", headers=analyst["h"], json={"domains": "acme.test"}).status_code == 403
    assert c.post("/sso/group-mappings", headers=analyst["h"], json={"group": "x", "role": "viewer"}).status_code == 403
    assert c.get("/sso/settings", headers=admin["h"]).status_code == 200


def test_group_mapping_puts_people_in_teams_so_team_policies_apply(env):
    owner = member(env, "owner@acme.test", "owner")
    member(env, "owner@beta.test", "owner", tenant="beta")
    c = env["client"]
    europe = team(env, owner["tenant"], "Europe")
    emea = team(env, owner["tenant"], "EMEA", parent_id=europe)
    made = c.post("/sso/scim-tokens", headers=owner["h"], json={"name": "Entra"}).json()
    scim = {"Authorization": f"Bearer {made['token']}"}
    mapped = c.post("/sso/group-mappings", headers=owner["h"], json={"group": "sg-emea-operators", "teamId": emea, "role": "operator", "priority": 10})
    assert mapped.status_code == 200, mapped.text
    assert mapped.json()["mappings"][0]["team"].endswith("EMEA")
    pat = c.post(f"{SCIM}/Users", headers=scim, json={"schemas": [USER], "userName": "pat@acme.test", "emails": [{"value": "pat@acme.test", "primary": True}]}).json()
    with env["db"]() as db:
        assert db.scalar(select(UserTenantRole.role).where(UserTenantRole.user_id == pat["id"])) == "viewer"
    group = c.post(f"{SCIM}/Groups", headers=scim, json={"schemas": [GROUP], "displayName": "sg-emea-operators", "members": [{"value": pat["id"]}]}).json()
    with env["db"]() as db:
        membership = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == pat["id"]))
        assert membership.role == "operator" and membership.team_id == emea
        refs = idp_groups.policy_refs(db, owner["tenant"], pat["id"])
        assert {"team:EMEA", "team:Europe", f"team:{emea}", "idp:sg-emea-operators"} <= set(refs)
        rules = [
            {"rule_id": "emea-block", "condition_tree": {"field": "actor_group", "operator": "contains", "value": "team:Europe"}, "effect": {"decision": "block"}},
        ]
        found = resolve_scoped_policy_rules(db, tenant_id=owner["tenant"], policy_version_id=None, context={"actor_user_id": pat["id"]}, rules=rules)
        assert found.matched and found.rule_id == "emea-block" and found.decision == "block"
        # Nobody else is caught by it.
        other = resolve_scoped_policy_rules(db, tenant_id=owner["tenant"], policy_version_id=None, context={"actor_user_id": owner["id"]}, rules=rules)
        assert not other.matched
    # Out of the group (Entra's Remove): the team and role it gave are taken back.
    c.patch(f"{SCIM}/Groups/{group['id']}", headers=scim, json={"schemas": [PATCH], "Operations": [{"op": "Remove", "path": "members", "value": [{"value": pat["id"]}]}]})
    with env["db"]() as db:
        membership = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == pat["id"]))
        assert membership.role == "viewer" and membership.team_id is None
        assert not resolve_scoped_policy_rules(db, tenant_id=owner["tenant"], policy_version_id=None, context={"actor_user_id": pat["id"]}, rules=rules).matched
        actions = [r.action for r in db.scalars(select(AuditLog))]
    assert "sso.group_mapping.created" in actions and actions.count("sso.group_mapping.applied") >= 2


def test_a_role_set_by_hand_is_left_alone_and_owners_are_never_changed(env):
    owner = member(env, "owner@acme.test", "owner")
    c = env["client"]
    made = c.post("/sso/scim-tokens", headers=owner["h"], json={}).json()
    scim = {"Authorization": f"Bearer {made['token']}"}
    c.post("/sso/group-mappings", headers=owner["h"], json={"group": "Admins", "role": "admin"})
    group = c.post(f"{SCIM}/Groups", headers=scim, json={"schemas": [GROUP], "displayName": "Admins", "members": [{"value": owner["id"]}]}).json()
    pat = c.post(f"{SCIM}/Users", headers=scim, json={"schemas": [USER], "userName": "pat@acme.test"}).json()
    c.patch(f"{SCIM}/Groups/{group['id']}", headers=scim, json={"schemas": [PATCH], "Operations": [{"op": "add", "path": "members", "value": [{"value": pat["id"]}]}]})
    with env["db"]() as db:
        roles = {m.user_id: m.role for m in db.scalars(select(UserTenantRole))}
        assert roles[owner["id"]] == "owner" and roles[pat["id"]] == "admin"
        # Someone changes Pat's role by hand; leaving the group then does not undo that.
        db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == pat["id"])).role = "operator"
        db.commit()
    c.patch(f"{SCIM}/Groups/{group['id']}", headers=scim, json={"schemas": [PATCH], "Operations": [{"op": "remove", "path": f'members[value eq "{pat["id"]}"]'}]})
    with env["db"]() as db:
        assert db.scalar(select(UserTenantRole.role).where(UserTenantRole.user_id == pat["id"])) == "operator"


def test_mapping_limits(env):
    owner = member(env, "owner@acme.test", "owner")
    other = member(env, "owner@beta.test", "owner", tenant="beta")
    beta_team = team(env, other["tenant"], "Beta team")
    c = env["client"]
    assert c.post("/sso/group-mappings", headers=owner["h"], json={"group": "x", "role": "owner"}).status_code == 400
    assert c.post("/sso/group-mappings", headers=owner["h"], json={"group": "x"}).status_code == 400
    assert c.post("/sso/group-mappings", headers=owner["h"], json={"group": "x", "teamId": beta_team}).status_code == 400  # another tenant's team
    first = c.post("/sso/group-mappings", headers=owner["h"], json={"group": "Staff", "role": "viewer"})
    assert first.status_code == 200
    assert c.post("/sso/group-mappings", headers=owner["h"], json={"group": "STAFF", "role": "operator"}).status_code == 409
    mapping_id = first.json()["mappings"][0]["id"]
    # Another tenant cannot see, change or remove it.
    assert c.get("/sso/settings", headers=other["h"]).json()["mappings"] == []
    assert c.put(f"/sso/group-mappings/{mapping_id}", headers=other["h"], json={"role": "admin"}).status_code == 404
    assert c.delete(f"/sso/group-mappings/{mapping_id}", headers=other["h"]).status_code == 404
    assert c.put(f"/sso/group-mappings/{mapping_id}", headers=owner["h"], json={"role": "operator"}).json()["mappings"][0]["role"] == "operator"
    assert c.delete(f"/sso/group-mappings/{mapping_id}", headers=owner["h"]).json()["mappings"] == []
    with env["db"]() as db:
        actions = {r.action for r in db.scalars(select(AuditLog))}
    assert {"sso.group_mapping.created", "sso.group_mapping.changed", "sso.group_mapping.removed"} <= actions
