"""SCIM 2.0 provisioning (app/api/routers/scim.py, app/services/scim_service.py): discovery; the request shapes Okta and
Microsoft Entra ID send; filters and paging; PATCH variants; error bodies; tokens (hashed, shown once, revocable, last
used, per tenant); deactivation taking away sessions and extension credentials; and tenant isolation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.audit import AuditLog
from app.db.models.extension_device import ExtensionDeviceCredential
from app.db.models.sso import ScimToken, TenantSso
from app.db.models.user import RefreshToken, User, UserTenantRole
from tests.sso_helpers import API, env, member  # noqa: F401 - env is the fixture

SCIM = "/scim/v2"
USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"


def token(env, admin) -> dict:
    made = env["client"].post("/sso/scim-tokens", headers=admin["h"], json={"name": "Okta"})
    assert made.status_code == 200, made.text
    body = made.json()
    assert body["token"].startswith("hkscim_") and body["baseUrl"] == f"{API}/scim/v2" and made.headers["cache-control"] == "no-store"
    return {"id": body["row"]["id"], "value": body["token"], "h": {"Authorization": f"Bearer {body['token']}", "Content-Type": "application/scim+json"}}


def okta_user(email: str, external_id: str = "00u1", active: bool = True) -> dict:
    return {
        "schemas": [USER],
        "userName": email,
        "name": {"givenName": "Pat", "familyName": "Example"},
        "emails": [{"primary": True, "value": email, "type": "work"}],
        "displayName": "Pat Example",
        "locale": "en-US",
        "externalId": external_id,
        "groups": [],
        "password": "ignored-Secret-1",
        "active": active,
    }


def entra_user(email: str, external_id: str) -> dict:
    return {
        "schemas": [USER, ENTERPRISE],
        "externalId": external_id,
        "userName": email,
        "active": True,
        "displayName": "Sam Entra",
        "emails": [{"primary": True, "type": "work", "value": email}],
        "meta": {"resourceType": "User"},
        "name": {"formatted": "Sam Entra", "familyName": "Entra", "givenName": "Sam"},
        ENTERPRISE: {"department": "Security", "employeeNumber": "42"},
    }


def scim_error(answer, status: int, scim_type: str | None = None) -> dict:
    assert answer.status_code == status, answer.text
    assert answer.headers["content-type"].startswith("application/scim+json")
    body = answer.json()
    assert body["schemas"] == [ERROR] and body["status"] == str(status) and body["detail"]
    if scim_type:
        assert body["scimType"] == scim_type
    return body


def test_discovery_documents(env):
    admin = member(env, "owner@acme.test", "owner")
    t = token(env, admin)
    c = env["client"]
    config = c.get(f"{SCIM}/ServiceProviderConfig", headers=t["h"]).json()
    assert config["patch"]["supported"] is True and config["filter"]["supported"] is True and config["bulk"]["supported"] is False
    assert config["authenticationSchemes"][0]["type"] == "oauthbearertoken"
    types = c.get(f"{SCIM}/ResourceTypes", headers=t["h"]).json()
    assert {r["id"] for r in types["Resources"]} == {"User", "Group"}
    assert c.get(f"{SCIM}/ResourceTypes/User", headers=t["h"]).json()["endpoint"] == "/Users"
    schemas = c.get(f"{SCIM}/Schemas", headers=t["h"]).json()
    assert {USER, GROUP} <= {s["id"] for s in schemas["Resources"]}
    assert c.get(f"{SCIM}/Schemas/{USER}", headers=t["h"]).json()["name"] == "User"
    scim_error(c.get(f"{SCIM}/Schemas/urn:nope", headers=t["h"]), 404)


def test_token_auth_last_used_revoke_and_hashing(env):
    admin = member(env, "owner@acme.test", "owner")
    viewer = member(env, "viewer@acme.test", "viewer")
    c = env["client"]
    assert c.post("/sso/scim-tokens", headers=viewer["h"], json={"name": "x"}).status_code == 403
    t = token(env, admin)
    for headers in ({}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer hkscim_wrong"}, {"Authorization": "Bearer " + t["value"][:-2]}):
        answer = c.get(f"{SCIM}/Users", headers=headers)
        scim_error(answer, 401)
        assert answer.headers["www-authenticate"].startswith("Bearer")
    assert c.get(f"{SCIM}/Users", headers=t["h"]).status_code == 200
    with env["db"]() as db:
        row = db.get(ScimToken, t["id"])
        assert row.last_used_at is not None and t["value"] not in (row.token_hash, row.prefix) and len(row.token_hash) == 64
    settings = c.get("/sso/settings", headers=admin["h"]).json()
    listed = [x for x in settings["scim"]["tokens"] if x["id"] == t["id"]][0]
    assert listed["lastUsedAt"] and "token" not in listed
    assert c.delete(f"/sso/scim-tokens/{t['id']}", headers=admin["h"]).status_code == 200
    scim_error(c.get(f"{SCIM}/Users", headers=t["h"]), 401)
    with env["db"]() as db:
        actions = [r.action for r in db.scalars(select(AuditLog))]
    assert "scim.token.created" in actions and "scim.token.revoked" in actions


def test_okta_user_lifecycle_filters_and_patch(env):
    admin = member(env, "owner@acme.test", "owner")
    t = token(env, admin)
    c = env["client"]
    # Okta first looks the person up by userName.
    empty = c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "pat@acme.test"', "startIndex": "1", "count": "100"}).json()
    assert empty["totalResults"] == 0 and empty["Resources"] == [] and empty["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:ListResponse"]
    made = c.post(f"{SCIM}/Users", headers=t["h"], json=okta_user("pat@acme.test"))
    assert made.status_code == 201, made.text
    pat = made.json()
    assert made.headers["location"] == pat["meta"]["location"] and pat["active"] is True and pat["externalId"] == "00u1" and "password" not in pat
    # Already here: 409 uniqueness.
    scim_error(c.post(f"{SCIM}/Users", headers=t["h"], json=okta_user("PAT@acme.test")), 409, "uniqueness")
    found = c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "PAT@ACME.TEST"'}).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == pat["id"]
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'externalId eq "00u1"'}).json()["totalResults"] == 1
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'externalId eq "00u1" and active eq true'}).json()["totalResults"] == 1
    scim_error(c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName co "pat"'}), 400, "invalidFilter")
    scim_error(c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'title eq "x"'}), 400, "invalidFilter")
    # Okta's PATCH: path-less replace of active, and of a set of attributes.
    patched = c.patch(f"{SCIM}/Users/{pat['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": False}}]})
    assert patched.status_code == 200 and patched.json()["active"] is False
    with env["db"]() as db:
        assert db.get(User, pat["id"]).is_active is False
    patched = c.patch(f"{SCIM}/Users/{pat['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": True, "name.givenName": "Patricia", "displayName": "Patricia Example"}}]})
    body = patched.json()
    assert body["active"] is True and body["name"]["givenName"] == "Patricia" and body["displayName"] == "Patricia Example"
    # Okta's PUT replaces the whole person.
    replaced = okta_user("pat@acme.test")
    replaced["name"] = {"givenName": "P", "familyName": "Ex"}
    replaced["id"] = pat["id"]
    put = c.put(f"{SCIM}/Users/{pat['id']}", headers=t["h"], json=replaced)
    assert put.status_code == 200 and put.json()["name"]["familyName"] == "Ex"
    with env["db"]() as db:
        assert db.get(User, pat["id"]).full_name == "P Ex"
    # Unknown ids and bodies.
    scim_error(c.get(f"{SCIM}/Users/no-such-id", headers=t["h"]), 404)
    scim_error(c.patch(f"{SCIM}/Users/{pat['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "move", "path": "active", "value": True}]}), 400)
    scim_error(c.post(f"{SCIM}/Users", headers=t["h"], content=b"{not json"), 400, "invalidSyntax")
    scim_error(c.post(f"{SCIM}/Users", headers=t["h"], json={"schemas": [USER], "userName": "not an email"}), 400)
    with env["db"]() as db:
        writes = [r.action for r in db.scalars(select(AuditLog)) if r.action.startswith("scim.user")]
    assert {"scim.user.created", "scim.user.patched", "scim.user.replaced"} <= set(writes)


def test_entra_user_shapes(env):
    admin = member(env, "owner@acme.test", "owner")
    t = token(env, admin)
    c = env["client"]
    # Entra checks for the person by its own attribute mapping first.
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "sam@acme.test"'}).json()["totalResults"] == 0
    made = c.post(f"{SCIM}/Users", headers=t["h"], json=entra_user("sam@acme.test", "e-42"))
    assert made.status_code == 201, made.text
    sam = made.json()
    assert ENTERPRISE in sam["schemas"] and sam[ENTERPRISE]["department"] == "Security"
    # Entra's capitalised ops, paths, the email filter path and string booleans.
    ops = {
        "schemas": [PATCH],
        "Operations": [
            {"op": "Replace", "path": "displayName", "value": "Samantha Entra"},
            {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "sam@acme.test"},
            {"op": "Replace", "path": "name.familyName", "value": "Entra-Smith"},
            {"op": "Add", "path": f"{ENTERPRISE}:department", "value": "Platform"},
            {"op": "Replace", "path": "active", "value": "False"},
        ],
    }
    answer = c.patch(f"{SCIM}/Users/{sam['id']}", headers=t["h"], json=ops)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["displayName"] == "Samantha Entra" and body["name"]["familyName"] == "Entra-Smith" and body["active"] is False
    assert body[ENTERPRISE]["department"] == "Platform"
    answer = c.patch(f"{SCIM}/Users/{sam['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "Replace", "path": "active", "value": "True"}]})
    assert answer.json()["active"] is True
    # Entra's DELETE (after a soft delete it is gone to SCIM, but kept, off, in Hawk).
    assert c.delete(f"{SCIM}/Users/{sam['id']}", headers=t["h"]).status_code == 204
    scim_error(c.get(f"{SCIM}/Users/{sam['id']}", headers=t["h"]), 404)
    with env["db"]() as db:
        user = db.get(User, sam["id"])
        assert user is not None and user.is_active is False


def test_paging(env):
    admin = member(env, "owner@acme.test", "owner")
    t = token(env, admin)
    c = env["client"]
    for n in range(5):
        assert c.post(f"{SCIM}/Users", headers=t["h"], json=okta_user(f"p{n}@acme.test", f"x{n}")).status_code == 201
    first = c.get(f"{SCIM}/Users", headers=t["h"], params={"startIndex": "1", "count": "2"}).json()
    assert first["totalResults"] == 6 and first["itemsPerPage"] == 2 and first["startIndex"] == 1 and len(first["Resources"]) == 2
    last = c.get(f"{SCIM}/Users", headers=t["h"], params={"startIndex": "5", "count": "10"}).json()
    assert len(last["Resources"]) == 2 and last["startIndex"] == 5
    ids = [r["id"] for page in (1, 3, 5) for r in c.get(f"{SCIM}/Users", headers=t["h"], params={"startIndex": str(page), "count": "2"}).json()["Resources"]]
    assert len(set(ids)) == 6
    # Out of range or nonsense: clamped, as RFC 7644 3.4.2.4 says.
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"startIndex": "0", "count": "-1"}).json()["Resources"] == []
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"startIndex": "99"}).json()["Resources"] == []
    assert c.get(f"{SCIM}/Users", headers=t["h"], params={"count": "0"}).json()["totalResults"] == 6


def test_groups_okta_and_entra_member_patches(env):
    admin = member(env, "owner@acme.test", "owner")
    t = token(env, admin)
    c = env["client"]
    a = c.post(f"{SCIM}/Users", headers=t["h"], json=okta_user("a@acme.test", "a")).json()["id"]
    b = c.post(f"{SCIM}/Users", headers=t["h"], json=okta_user("b@acme.test", "b")).json()["id"]
    made = c.post(f"{SCIM}/Groups", headers=t["h"], json={"schemas": [GROUP], "displayName": "Engineers", "externalId": "g1", "members": [{"value": a}]})
    assert made.status_code == 201, made.text
    group = made.json()
    assert [m["value"] for m in group["members"]] == [a]
    scim_error(c.post(f"{SCIM}/Groups", headers=t["h"], json={"schemas": [GROUP], "displayName": "engineers"}), 409, "uniqueness")
    assert c.get(f"{SCIM}/Groups", headers=t["h"], params={"filter": 'displayName eq "Engineers"'}).json()["totalResults"] == 1
    # Entra lists groups without members.
    listed = c.get(f"{SCIM}/Groups", headers=t["h"], params={"excludedAttributes": "members"}).json()["Resources"][0]
    assert "members" not in listed
    gid = group["id"]
    # Okta: add members, then a replace with id and displayName as a path-less value.
    answer = c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "add", "path": "members", "value": [{"value": b, "display": "b@acme.test"}]}]})
    assert answer.status_code in (200, 204), answer.text
    assert {m["value"] for m in c.get(f"{SCIM}/Groups/{gid}", headers=t["h"]).json()["members"]} == {a, b}
    answer = c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"id": gid, "displayName": "Engineering"}}]})
    assert answer.status_code in (200, 204)
    # Okta: remove one member by filter path.
    c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "remove", "path": f'members[value eq "{a}"]'}]})
    got = c.get(f"{SCIM}/Groups/{gid}", headers=t["h"]).json()
    assert got["displayName"] == "Engineering" and [m["value"] for m in got["members"]] == [b]
    # Entra: capitalised Add and Remove with value lists.
    c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "Add", "path": "members", "value": [{"value": a}]}]})
    c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "Remove", "path": "members", "value": [{"value": b}]}]})
    assert [m["value"] for m in c.get(f"{SCIM}/Groups/{gid}", headers=t["h"]).json()["members"]] == [a]
    # Entra: Replace displayName by path.
    c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "Replace", "path": "displayName", "value": "Eng"}]})
    # The user resource lists the group.
    assert [g["display"] for g in c.get(f"{SCIM}/Users/{a}", headers=t["h"]).json()["groups"]] == ["Eng"]
    # An unknown member is a 400; PUT replaces members.
    scim_error(c.patch(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "add", "path": "members", "value": [{"value": "nobody"}]}]}), 400)
    put = c.put(f"{SCIM}/Groups/{gid}", headers=t["h"], json={"schemas": [GROUP], "displayName": "Eng", "members": [{"value": b}]})
    assert [m["value"] for m in put.json()["members"]] == [b]
    assert c.delete(f"{SCIM}/Groups/{gid}", headers=t["h"]).status_code == 204
    scim_error(c.get(f"{SCIM}/Groups/{gid}", headers=t["h"]), 404)
    with env["db"]() as db:
        writes = {r.action for r in db.scalars(select(AuditLog)) if r.action.startswith("scim.group")}
    assert {"scim.group.created", "scim.group.patched", "scim.group.replaced", "scim.group.deleted"} <= writes


def test_deactivation_takes_away_sessions_and_extension_credentials(env):
    admin = member(env, "owner@acme.test", "owner")
    pat = member(env, "pat@acme.test", "operator")
    t = token(env, admin)
    c = env["client"]
    with env["db"]() as db:
        db.add(DeploymentEndpoint(endpoint_id="ep-1", tenant_id=pat["tenant"], user_id=pat["id"]))
        db.flush()
        db.add(ExtensionDeviceCredential(tenant_id=pat["tenant"], endpoint_id="ep-1", credential_prefix="hkx", credential_hash="h" * 64, expires_at=datetime.now(timezone.utc) + timedelta(days=30)))
        db.commit()
    assert c.get("/auth/me", headers=pat["h"]).status_code == 200
    found = c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "pat@acme.test"'}).json()["Resources"][0]
    assert found["active"] is True
    answer = c.patch(f"{SCIM}/Users/{found['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": False}}]})
    assert answer.status_code == 200, answer.text
    with env["db"]() as db:
        assert db.get(User, pat["id"]).is_active is False
        assert all(r.revoked_at is not None for r in db.scalars(select(RefreshToken).where(RefreshToken.user_id == pat["id"])))
        credential = db.scalar(select(ExtensionDeviceCredential))
        assert credential.revoked_at is not None and credential.revocation_reason == "user_deactivated"
    assert c.get("/auth/me", headers=pat["h"]).status_code == 401
    assert c.post("/auth/refresh", json={"refresh_token": pat["refresh"]}).status_code == 401
    # The last owner is never turned off by provisioning.
    owner = c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "owner@acme.test"'}).json()["Resources"][0]
    scim_error(c.patch(f"{SCIM}/Users/{owner['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}), 409)


def test_someone_in_two_workspaces_loses_only_this_one(env):
    admin = member(env, "owner@acme.test", "owner")
    member(env, "owner@beta.test", "owner", tenant="beta")
    pat = member(env, "pat@acme.test", "operator")
    beta = member(env, "pat@acme.test", "admin", tenant="beta")
    t = token(env, admin)
    c = env["client"]
    found = c.get(f"{SCIM}/Users", headers=t["h"], params={"filter": 'userName eq "pat@acme.test"'}).json()["Resources"][0]
    assert c.patch(f"{SCIM}/Users/{found['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}).json()["active"] is False
    with env["db"]() as db:
        assert db.get(User, pat["id"]).is_active is True
        roles = {m.tenant_id: m.role for m in db.scalars(select(UserTenantRole).where(UserTenantRole.user_id == pat["id"]))}
        assert roles == {beta["tenant"]: "admin"}
        # The name the IdP sends does not rename the person elsewhere.
    c.patch(f"{SCIM}/Users/{found['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "displayName", "value": "Renamed"}]})
    with env["db"]() as db:
        assert db.get(User, pat["id"]).full_name != "Renamed"
    # Back on: the role it had returns.
    assert c.patch(f"{SCIM}/Users/{found['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": True}]}).json()["active"] is True
    with env["db"]() as db:
        assert db.scalar(select(UserTenantRole.role).where(UserTenantRole.user_id == pat["id"], UserTenantRole.tenant_id == pat["tenant"])) == "operator"


def test_tenant_isolation(env):
    acme_admin = member(env, "owner@acme.test", "owner")
    beta_admin = member(env, "owner@beta.test", "owner", tenant="beta")
    acme, beta = token(env, acme_admin), token(env, beta_admin)
    c = env["client"]
    pat = c.post(f"{SCIM}/Users", headers=acme["h"], json=okta_user("pat@acme.test")).json()
    group = c.post(f"{SCIM}/Groups", headers=acme["h"], json={"schemas": [GROUP], "displayName": "Acme Only", "members": [{"value": pat["id"]}]}).json()
    # Beta's token sees nothing of Acme's.
    assert c.get(f"{SCIM}/Users", headers=beta["h"], params={"filter": 'userName eq "pat@acme.test"'}).json()["totalResults"] == 0
    assert all(r["userName"] != "pat@acme.test" for r in c.get(f"{SCIM}/Users", headers=beta["h"]).json()["Resources"])
    scim_error(c.get(f"{SCIM}/Users/{pat['id']}", headers=beta["h"]), 404)
    scim_error(c.patch(f"{SCIM}/Users/{pat['id']}", headers=beta["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}), 404)
    scim_error(c.delete(f"{SCIM}/Users/{pat['id']}", headers=beta["h"]), 404)
    scim_error(c.get(f"{SCIM}/Groups/{group['id']}", headers=beta["h"]), 404)
    assert c.get(f"{SCIM}/Groups", headers=beta["h"]).json()["totalResults"] == 0
    # Nor can Beta put Acme's person in its group.
    scim_error(c.post(f"{SCIM}/Groups", headers=beta["h"], json={"schemas": [GROUP], "displayName": "Grab", "members": [{"value": pat["id"]}]}), 400)
    # Nor revoke Acme's token from Beta's console.
    assert c.delete(f"/sso/scim-tokens/{acme['id']}", headers=beta_admin["h"]).status_code == 404
    assert c.get(f"{SCIM}/Users/{pat['id']}", headers=acme["h"]).json()["active"] is True
    # A turned-off workspace's token stops working.
    with env["db"]() as db:
        from app.db.models.tenant import Tenant

        db.get(Tenant, beta_admin["tenant"]).is_active = False
        db.commit()
    scim_error(c.get(f"{SCIM}/Users", headers=beta["h"]), 401)


def test_break_glass_is_never_turned_off(env):
    admin = member(env, "owner@acme.test", "owner")
    member(env, "second@acme.test", "owner")
    t = token(env, admin)
    with env["db"]() as db:
        db.add(TenantSso(tenant_id=admin["tenant"], idp_certificates=[], domains=[], break_glass_user_id=admin["id"]))
        db.commit()
    c = env["client"]
    scim_error(c.patch(f"{SCIM}/Users/{admin['id']}", headers=t["h"], json={"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}), 409, "mutability")
    scim_error(c.delete(f"{SCIM}/Users/{admin['id']}", headers=t["h"]), 409)
