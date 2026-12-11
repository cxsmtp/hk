"""SAML 2.0 sign-in (app/services/saml_service.py, app/api/routers/sso.py) against a test identity provider whose key and
certificate are made here: a signed assertion signs in; unsigned, wrong audience, wrong recipient, expired, replayed,
wrapped-signature, wrong-certificate and wrong-issuer answers are refused; SP-initiated requests are used once and bound
to the browser; IdP-initiated answers only when allowed; DTDs are refused; metadata in and out; just-in-time accounts,
group claims and "Test sign-in"."""

from __future__ import annotations

import base64
import copy
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

from lxml import etree
from sqlalchemy import select

from app.db.models.audit import AuditLog
from app.db.models.iam import IamTeam
from app.db.models.sso import IdpGroupMapping, TenantSso
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.services import saml_service
from tests.sso_helpers import API, DS, SAML, SAMLP, WEB, assertion, cookie_of, decode, encode, env, make_idp, member, response  # noqa: F401 - env is the fixture

ACS = f"{API}/auth/saml/acme/acs"


def configure(env, idp, **extra) -> None:
    with env["db"]() as db:
        tenant_id = db.scalar(select(Tenant.id).where(Tenant.slug == "acme"))
        row = db.get(TenantSso, tenant_id) or TenantSso(tenant_id=tenant_id, idp_certificates=[], domains=[])
        row.saml_enabled = True
        row.idp_entity_id = idp.entity_id
        row.idp_sso_url = idp.sso_url
        row.idp_certificates = [idp.cert_pem]
        row.domains = ["acme.test"]
        for key, value in extra.items():
            setattr(row, key, value)
        db.add(row)
        db.commit()


def start(env) -> tuple[str, str]:
    """SP-initiated: the request id the identity provider would answer, and the browser cookie."""

    answer = env["client"].get("/auth/saml/acme/start")
    assert answer.status_code == 200, answer.text
    url = answer.json()["authorization_url"]
    assert url.startswith("https://idp.example.test/sso?")
    request = parse_qs(urlsplit(url).query)["SAMLRequest"][0]
    xml = etree.fromstring(zlib.decompress(base64.b64decode(request), -15))
    assert xml.tag == f"{{{SAMLP}}}AuthnRequest" and xml.get("AssertionConsumerServiceURL") == ACS
    assert xml.find(f"{{{SAML}}}Issuer").text == f"{API}/auth/saml/acme/metadata"
    browser = cookie_of(answer, saml_service.STATE_COOKIE)
    assert browser and "samesite=none" in " ".join(answer.headers.get_list("set-cookie")).lower()
    return xml.get("ID"), browser


def post(env, saml_response: str, browser: str | None = None):
    env["client"].cookies.clear()  # only the cookie given here
    headers = {"Cookie": f"{saml_service.STATE_COOKIE}={browser}"} if browser else {}
    return env["client"].post("/auth/saml/acme/acs", data={"SAMLResponse": saml_response, "RelayState": "console"}, headers=headers, follow_redirects=False)


def refused_code(answer) -> str:
    assert answer.status_code == 303, answer.text
    location = answer.headers["location"]
    assert location.startswith(f"{WEB}/login#sso="), location
    return location.split("#sso=", 1)[1]


def refusal_reasons(env) -> list[str]:
    with env["db"]() as db:
        return [row.payload["reason"] for row in db.scalars(select(AuditLog).where(AuditLog.action == "auth.sso.refused"))]


def complete(env, answer) -> dict:
    assert answer.status_code == 303, answer.text
    location = answer.headers["location"]
    assert location.startswith(f"{WEB}/login/oidc/callback#ticket=") and location.endswith("&via=saml")
    ticket = location.split("#ticket=", 1)[1].split("&", 1)[0]
    browser = cookie_of(answer, saml_service.TICKET_COOKIE)
    env["client"].cookies.clear()
    done = env["client"].post("/auth/saml/complete", json={"ticket": ticket}, headers={"Cookie": f"{saml_service.TICKET_COOKIE}={browser}", "X-Hawk-Session": "cookie"})
    assert done.status_code == 200, done.text
    # The ticket works once.
    again = env["client"].post("/auth/saml/complete", json={"ticket": ticket}, headers={"Cookie": f"{saml_service.TICKET_COOKIE}={browser}"})
    assert again.status_code == 401
    return done.json()


def test_sp_initiated_signed_assertion_signs_in_and_links(env):
    pat = member(env, "pat@acme.test", "viewer")
    idp = make_idp()
    configure(env, idp)
    request_id, browser = start(env)
    body = complete(env, post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id), browser))
    assert body["user"]["email"] == "pat@acme.test" and body["selected_tenant_id"] == pat["tenant"]
    assert body["access_token"] == ""  # the console's tokens are cookies
    with env["db"]() as db:
        user = db.get(User, pat["id"])
        assert user.sso_issuer == f"saml:{idp.entity_id}" and user.sso_subject == "pat@acme.test"
        actions = [r.action for r in db.scalars(select(AuditLog))]
    assert "auth.sso.linked" in actions and "auth.sign_in" in actions


def test_signed_response_mode_and_both(env):
    member(env, "pat@acme.test")
    idp = make_idp()
    configure(env, idp, signature_mode="response")
    request_id, browser = start(env)
    # Response signed, assertion not: accepted in "response" mode.
    complete(env, post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id, sign_assertion=False, sign_response=True), browser))
    # "both": an answer with only the assertion signed is refused; with both, accepted.
    configure(env, idp, signature_mode="both")
    request_id, browser = start(env)
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id), browser)) == "token"
    request_id, browser = start(env)
    complete(env, post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id, sign_response=True), browser))


def test_unsigned_wrong_audience_recipient_issuer_expired_and_wrong_cert_are_refused(env):
    member(env, "pat@acme.test")
    idp = make_idp()
    other = make_idp()
    configure(env, idp)
    cases = [
        ("unsigned", lambda rid: response(idp, assertion(idp, in_response_to=rid), in_response_to=rid, sign_assertion=False), "not signed"),
        ("response only, assertion mode", lambda rid: response(idp, assertion(idp, in_response_to=rid), in_response_to=rid, sign_assertion=False, sign_response=True), "assertion is not signed"),
        ("audience", lambda rid: response(idp, assertion(idp, in_response_to=rid, audience="https://other.example.test/sp"), in_response_to=rid), "Audience"),
        ("recipient", lambda rid: response(idp, assertion(idp, in_response_to=rid, recipient="https://evil.example.test/acs"), in_response_to=rid), "Recipient"),
        ("issuer", lambda rid: response(idp, assertion(idp, in_response_to=rid, issuer="https://evil.example.test/idp"), in_response_to=rid), "Issuer"),
        ("expired", lambda rid: response(idp, assertion(idp, in_response_to=rid, now=datetime.now(timezone.utc) - timedelta(hours=1)), in_response_to=rid), "expired"),
        ("not yet", lambda rid: response(idp, assertion(idp, in_response_to=rid, now=datetime.now(timezone.utc) + timedelta(hours=1)), in_response_to=rid), "not valid yet"),
        ("wrong certificate", lambda rid: response(idp, assertion(idp, in_response_to=rid), in_response_to=rid, signer=other), "does not match"),
        ("destination", lambda rid: response(idp, assertion(idp, in_response_to=rid), in_response_to=rid, destination="https://evil.example.test/acs"), "Destination"),
        ("status", lambda rid: response(idp, assertion(idp, in_response_to=rid), in_response_to=rid, status="urn:oasis:names:tc:SAML:2.0:status:Requester"), "answered"),
    ]
    for label, make, words in cases:
        request_id, browser = start(env)
        answer = post(env, make(request_id), browser)
        assert "#sso=" in answer.headers.get("location", ""), label
        code = refused_code(answer)
        assert code in {"token", "cancelled"}, (label, code)
        assert any(words in reason for reason in refusal_reasons(env)), (label, refusal_reasons(env)[-1:])
    with env["db"]() as db:
        assert db.scalar(select(User).where(User.email == "pat@acme.test")).sso_subject is None


def test_request_ids_are_used_once_and_bound_to_the_browser(env):
    member(env, "pat@acme.test")
    idp = make_idp()
    configure(env, idp)
    request_id, browser = start(env)
    # Another browser (no cookie, or another one) cannot use this request.
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id))) == "expired"
    request_id, browser = start(env)
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id), "another-browser")) == "expired"
    # A request id never issued.
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to="_made_up"), in_response_to="_made_up"), browser)) == "expired"
    # The assertion's InResponseTo must be the response's.
    request_id, browser = start(env)
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to="_other"), in_response_to=request_id), browser)) == "expired"
    # Used once: the same request id again is refused.
    request_id, browser = start(env)
    complete(env, post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id), browser))
    assert refused_code(post(env, response(idp, assertion(idp, in_response_to=request_id), in_response_to=request_id), browser)) == "expired"


def test_idp_initiated_only_when_allowed_and_replay_is_refused(env):
    member(env, "pat@acme.test")
    idp = make_idp()
    configure(env, idp)
    unsolicited = response(idp, assertion(idp))
    assert refused_code(post(env, unsolicited)) == "unsolicited"
    configure(env, idp, allow_idp_initiated=True)
    first = response(idp, assertion(idp, assertion_id="_replayed"))
    complete(env, post(env, first))
    # The very same answer again: refused as a replay.
    assert refused_code(post(env, first)) == "replay"
    # A new answer re-using the assertion id: refused too.
    assert refused_code(post(env, response(idp, assertion(idp, assertion_id="_replayed")))) == "replay"
    assert any("replay" in reason for reason in refusal_reasons(env))


def test_signature_wrapping_is_refused(env):
    member(env, "pat@acme.test")
    member(env, "boss@acme.test", "admin")
    idp = make_idp()
    configure(env, idp, allow_idp_initiated=True)
    good = decode(response(idp, assertion(idp, email="pat@acme.test")))
    signed = good.find(f"{{{SAML}}}Assertion")

    # 1. The signed assertion tucked away in Extensions, an evil one in its place.
    wrapped = copy.deepcopy(good)
    original = wrapped.find(f"{{{SAML}}}Assertion")
    wrapped.remove(original)
    extensions = etree.SubElement(wrapped, f"{{{SAMLP}}}Extensions")
    extensions.append(original)
    evil = assertion(idp, email="boss@acme.test", name_id="boss@acme.test")
    evil.remove(evil.find(f"{{{DS}}}Signature"))
    wrapped.append(evil)
    assert refused_code(post(env, encode(wrapped))) == "token"

    # 2. An evil assertion carrying the good signature, the good assertion inside it (same ID twice).
    wrapped = copy.deepcopy(good)
    original = wrapped.find(f"{{{SAML}}}Assertion")
    evil = copy.deepcopy(original)
    evil.find(f"{{{SAML}}}Subject/{{{SAML}}}NameID").text = "boss@acme.test"
    for value in evil.iter(f"{{{SAML}}}AttributeValue"):
        if value.text == "pat@acme.test":
            value.text = "boss@acme.test"
    evil.find(f"{{{SAML}}}Subject").append(original)
    wrapped.remove(original) if original.getparent() is wrapped else None
    wrapped.append(evil)
    assert refused_code(post(env, encode(wrapped))) == "token"

    # 3. One assertion, holding a valid signature made for another element of the document.
    wrapped = copy.deepcopy(good)
    original = wrapped.find(f"{{{SAML}}}Assertion")
    original.find(f"{{{SAML}}}Subject/{{{SAML}}}NameID").text = "boss@acme.test"
    original.remove(original.find(f"{{{DS}}}Signature"))
    decoy = etree.Element(f"{{{SAMLP}}}Extensions", ID="_decoy")
    etree.SubElement(decoy, f"{{{DS}}}Signature", nsmap={"ds": DS}, Id="placeholder")
    from tests.sso_helpers import _sign

    signed_decoy = _sign(decoy, idp, "_decoy")
    wrapped.insert(1, signed_decoy)
    original.insert(1, copy.deepcopy(signed_decoy.find(f"{{{DS}}}Signature")))
    assert refused_code(post(env, encode(wrapped))) == "token"

    # 4. The signed assertion's text changed after signing.
    tampered = copy.deepcopy(good)
    tampered.find(f"{{{SAML}}}Assertion/{{{SAML}}}Subject/{{{SAML}}}NameID").text = "boss@acme.test"
    assert refused_code(post(env, encode(tampered))) == "token"

    with env["db"]() as db:
        assert db.scalar(select(User).where(User.email == "boss@acme.test")).sso_subject is None
    assert signed is not None


def test_dtd_and_entities_are_refused(env):
    member(env, "pat@acme.test")
    idp = make_idp()
    configure(env, idp, allow_idp_initiated=True)
    xml = base64.b64decode(response(idp, assertion(idp))).decode()
    bomb = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>' + xml.split("?>", 1)[-1]
    assert refused_code(post(env, base64.b64encode(bomb.encode()).decode())) == "token"
    assert any("DTD" in reason for reason in refusal_reasons(env))


def test_just_in_time_accounts_and_group_claims(env):
    owner = member(env, "owner@acme.test", "owner")
    idp = make_idp()
    configure(env, idp, allow_idp_initiated=True)
    # Not here yet, just-in-time off: refused.
    assert refused_code(post(env, response(idp, assertion(idp, email="new@acme.test")))) == "unknown"
    with env["db"]() as db:
        team = IamTeam(tenant_id=owner["tenant"], name="Engineering", leader_ids=[])
        db.add(team)
        db.flush()
        db.add(IdpGroupMapping(tenant_id=owner["tenant"], idp_group="Hawk Engineers", group_key="hawk engineers", team_id=team.id, role="operator", priority=10, created_by="t"))
        db.commit()
        team_id = team.id
    configure(env, idp, allow_idp_initiated=True, jit_enabled=True, jit_role="viewer")
    # Another domain: refused.
    assert refused_code(post(env, response(idp, assertion(idp, email="new@elsewhere.test")))) == "domain"
    body = complete(env, post(env, response(idp, assertion(idp, email="new@acme.test", groups=["Hawk Engineers", "Everyone"]))))
    with env["db"]() as db:
        user = db.scalar(select(User).where(User.email == "new@acme.test"))
        membership = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == user.id))
        assert body["user"]["email"] == "new@acme.test" and user.hashed_password.startswith("!")
        assert membership.role == "operator" and membership.team_id == team_id
    # Out of the group at the next sign-in: the role and team it gave are taken back.
    complete(env, post(env, response(idp, assertion(idp, email="new@acme.test", groups=["Everyone"]))))
    with env["db"]() as db:
        membership = db.scalar(select(UserTenantRole).join(User, User.id == UserTenantRole.user_id).where(User.email == "new@acme.test"))
        assert membership.role == "viewer" and membership.team_id is None


def test_someone_of_another_workspace_is_not_signed_in_by_this_ones_idp(env):
    member(env, "pat@acme.test", "viewer")
    member(env, "pat@acme.test", "admin", tenant="beta")
    idp = make_idp()
    configure(env, idp, allow_idp_initiated=True)
    assert refused_code(post(env, response(idp, assertion(idp)))) == "elsewhere"


def test_metadata_out_and_in_and_settings(env):
    owner = member(env, "owner@acme.test", "owner")
    viewer = member(env, "viewer@acme.test", "viewer")
    c = env["client"]
    xml = c.get("/auth/saml/acme/metadata")
    assert xml.status_code == 200 and "samlmetadata" in xml.headers["content-type"]
    root = etree.fromstring(xml.content)
    assert root.get("entityID") == f"{API}/auth/saml/acme/metadata"
    assert root.find(".//{urn:oasis:names:tc:SAML:2.0:metadata}AssertionConsumerService").get("Location") == ACS
    assert c.get("/sso/settings", headers=viewer["h"]).status_code == 403
    idp = make_idp()
    body = "".join(idp.cert_pem.strip().splitlines()[1:-1])
    metadata = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{idp.entity_id}">
      <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{idp.sso_url}"/>
      </md:IDPSSODescriptor></md:EntityDescriptor>"""
    imported = c.post("/sso/saml/metadata", headers=owner["h"], json={"xml": metadata})
    assert imported.status_code == 200, imported.text
    view = imported.json()
    assert view["saml"]["idpEntityId"] == idp.entity_id and view["saml"]["idpSsoUrl"] == idp.sso_url and len(view["saml"]["certificates"]) == 1
    assert view["sp"]["acsUrl"] == ACS
    # Plain-http addresses and DTDs are refused.
    assert c.post("/sso/saml/metadata", headers=owner["h"], json={"xml": metadata.replace("https://idp", "http://idp")}).status_code == 400
    assert c.post("/sso/saml/metadata", headers=owner["h"], json={"xml": '<!DOCTYPE x [<!ENTITY e "x">]>' + metadata}).status_code == 400
    assert c.post("/sso/saml/metadata", headers=owner["h"], json={"url": "http://idp.example.test/metadata"}).status_code == 400
    turned = c.put("/sso/settings", headers=owner["h"], json={"saml": {"enabled": True, "signatureMode": "both"}, "domains": "acme.test"})
    assert turned.status_code == 200 and turned.json()["saml"]["enabled"] is True and turned.json()["domains"] == ["acme.test"]
    assert c.put("/sso/settings", headers=owner["h"], json={"saml": {"signatureMode": "none"}}).status_code == 400
    assert c.put("/sso/settings", headers=owner["h"], json={"jit": {"role": "admin"}}).status_code == 400
    # Found from the sign-in page by email domain.
    assert c.get("/auth/oidc/providers").json()["byEmail"] is True
    found = c.post("/auth/oidc/discover", json={"email": "anyone@acme.test"}).json()["providers"]
    assert found == [{"key": "saml:acme", "display_name": "Acme", "kind": "saml"}]
    assert c.post("/auth/oidc/discover", json={"email": "anyone@other.test"}).json()["providers"] == []
    with env["db"]() as db:
        actions = {r.action for r in db.scalars(select(AuditLog))}
    assert {"sso.saml.metadata_imported", "sso.settings.changed"} <= actions


def test_test_sign_in_reports_and_signs_nobody_in(env):
    owner = member(env, "owner@acme.test", "owner")
    member(env, "pat@acme.test")
    idp = make_idp()
    configure(env, idp, saml_enabled=False)
    c = env["client"]
    started = c.post("/sso/saml/test", headers=owner["h"])
    assert started.status_code == 200, started.text
    request = parse_qs(urlsplit(started.json()["authorization_url"]).query)
    request_id = etree.fromstring(zlib.decompress(base64.b64decode(request["SAMLRequest"][0]), -15)).get("ID")
    browser = cookie_of(started, saml_service.STATE_COOKIE)
    answer = post(env, response(idp, assertion(idp, in_response_to=request_id, groups=["Staff"]), in_response_to=request_id), browser)
    assert answer.status_code == 303 and answer.headers["location"].startswith(f"{WEB}/settings/sso#samltest=")
    key = answer.headers["location"].split("#samltest=", 1)[1]
    result = c.get(f"/sso/saml/test-result/{key}", headers=owner["h"]).json()
    assert result["ok"] is True and result["email"] == "pat@acme.test" and result["groups"] == ["Staff"]
    assert c.get(f"/sso/saml/test-result/{key}", headers=owner["h"]).status_code == 404  # shown once
    with env["db"]() as db:
        assert db.scalar(select(User).where(User.email == "pat@acme.test")).sso_subject is None  # nobody linked
        assert db.get(TenantSso, owner["tenant"]).tested_at is not None
    # A failing test reports why.
    started = c.post("/sso/saml/test", headers=owner["h"])
    request_id = etree.fromstring(zlib.decompress(base64.b64decode(parse_qs(urlsplit(started.json()["authorization_url"]).query)["SAMLRequest"][0]), -15)).get("ID")
    answer = post(env, response(idp, assertion(idp, in_response_to=request_id, audience="https://wrong.example.test"), in_response_to=request_id), cookie_of(started, saml_service.STATE_COOKIE))
    key = answer.headers["location"].split("#samltest=", 1)[1]
    result = c.get(f"/sso/saml/test-result/{key}", headers=owner["h"]).json()
    assert result["ok"] is False and "Audience" in result["error"]
