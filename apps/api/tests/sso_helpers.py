"""Shared by the SAML, SCIM and single sign-on tests: a database and client, people in tenants, and a test identity
provider whose key and certificate are made at test time (none is kept in the repository)."""

from __future__ import annotations

import base64
import copy
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from lxml import etree
from signxml import XMLSigner, methods
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.security import get_password_hash
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import sign_in_store
from app.services.auth_service import issue_tokens

PASSWORD = "correct-Horse-2026"
API = "https://hawk.example.test/api"
WEB = "https://hawk.example.test"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
DS = "http://www.w3.org/2000/09/xmldsig#"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'sso.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    monkeypatch.setattr(settings, "api_base_url", API)
    monkeypatch.setattr(settings, "web_origin", WEB)
    monkeypatch.setattr(settings, "oidc_frontend_url", "")
    monkeypatch.setattr(settings, "sign_in_store", "memory")
    sign_in_store.use(sign_in_store.MemoryStore())
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app, raise_server_exceptions=False, base_url="https://localhost")
    try:
        yield {"client": client, "db": factory}
    finally:
        client.close()
        app.dependency_overrides.clear()
        sign_in_store.use(None)
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def member(env, email: str, role: str = "viewer", *, tenant: str = "acme", team_id: str | None = None) -> dict:
    with env["db"]() as db:
        t = db.scalar(select(Tenant).where(Tenant.slug == tenant))
        if t is None:
            t = Tenant(name=tenant.title(), slug=tenant, is_active=True)
            db.add(t)
            db.flush()
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, full_name=email.split("@")[0].title(), hashed_password=get_password_hash(PASSWORD), is_active=True)
            db.add(user)
            db.flush()
        db.add(UserTenantRole(user_id=user.id, tenant_id=t.id, role=role, team_id=team_id))
        db.flush()
        tokens = issue_tokens(db, user=user, tenant_id=t.id, role=role)
        db.commit()
        return {"id": user.id, "tenant": t.id, "slug": tenant, "email": email, "refresh": tokens["refresh_token"], "h": {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": t.id}}


# ---------------------------------------------------------------------------------------------------------------------
# A test identity provider
# ---------------------------------------------------------------------------------------------------------------------


@dataclass
class Idp:
    key_pem: bytes
    cert_pem: str
    entity_id: str = "https://idp.example.test/saml"
    sso_url: str = "https://idp.example.test/sso"


def make_idp(*, entity_id: str = "https://idp.example.test/saml", days: int = 365) -> Idp:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test IdP")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return Idp(key_pem=key_pem, cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), entity_id=entity_id)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign(element, idp: Idp, reference: str):
    signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256", c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
    return signer.sign(element, key=idp.key_pem, cert=idp.cert_pem, reference_uri=reference, id_attribute="ID")


def assertion(
    idp: Idp,
    *,
    slug: str = "acme",
    email: str = "pat@acme.test",
    name_id: str | None = None,
    in_response_to: str | None = None,
    audience: str | None = None,
    recipient: str | None = None,
    issuer: str | None = None,
    groups: list[str] | None = None,
    now: datetime | None = None,
    lifetime: timedelta = timedelta(minutes=5),
    assertion_id: str | None = None,
):
    now = now or datetime.now(timezone.utc)
    nsmap = {"saml": SAML}
    a = etree.Element(f"{{{SAML}}}Assertion", nsmap=nsmap, ID=assertion_id or ("_a" + secrets.token_hex(12)), Version="2.0", IssueInstant=_iso(now))
    etree.SubElement(a, f"{{{SAML}}}Issuer").text = issuer or idp.entity_id
    etree.SubElement(a, f"{{{DS}}}Signature", nsmap={"ds": DS}, Id="placeholder")
    subject = etree.SubElement(a, f"{{{SAML}}}Subject")
    etree.SubElement(subject, f"{{{SAML}}}NameID", Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress").text = name_id or email
    confirmation = etree.SubElement(subject, f"{{{SAML}}}SubjectConfirmation", Method="urn:oasis:names:tc:SAML:2.0:cm:bearer")
    data = {"Recipient": recipient or f"{API}/auth/saml/{slug}/acs", "NotOnOrAfter": _iso(now + lifetime)}
    if in_response_to:
        data["InResponseTo"] = in_response_to
    etree.SubElement(confirmation, f"{{{SAML}}}SubjectConfirmationData", **data)
    conditions = etree.SubElement(a, f"{{{SAML}}}Conditions", NotBefore=_iso(now - timedelta(seconds=30)), NotOnOrAfter=_iso(now + lifetime))
    restriction = etree.SubElement(conditions, f"{{{SAML}}}AudienceRestriction")
    etree.SubElement(restriction, f"{{{SAML}}}Audience").text = audience or f"{API}/auth/saml/{slug}/metadata"
    statement = etree.SubElement(a, f"{{{SAML}}}AuthnStatement", AuthnInstant=_iso(now), SessionIndex="_s1")
    context = etree.SubElement(statement, f"{{{SAML}}}AuthnContext")
    etree.SubElement(context, f"{{{SAML}}}AuthnContextClassRef").text = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    attributes = etree.SubElement(a, f"{{{SAML}}}AttributeStatement")
    for attr_name, values in (("email", [email]), ("name", ["Pat Example"]), ("groups", groups or [])):
        attribute = etree.SubElement(attributes, f"{{{SAML}}}Attribute", Name=attr_name)
        for value in values:
            etree.SubElement(attribute, f"{{{SAML}}}AttributeValue").text = value
    return a


def response(idp: Idp, the_assertion, *, slug: str = "acme", in_response_to: str | None = None, sign_assertion: bool = True, sign_response: bool = False, signer: Idp | None = None, destination: str | None = None, status: str = "urn:oasis:names:tc:SAML:2.0:status:Success") -> str:
    signer = signer or idp
    nsmap = {"samlp": SAMLP, "saml": SAML}
    attrs = {"ID": "_r" + secrets.token_hex(12), "Version": "2.0", "IssueInstant": _iso(datetime.now(timezone.utc)), "Destination": destination or f"{API}/auth/saml/{slug}/acs"}
    if in_response_to:
        attrs["InResponseTo"] = in_response_to
    r = etree.Element(f"{{{SAMLP}}}Response", nsmap=nsmap, **attrs)
    etree.SubElement(r, f"{{{SAML}}}Issuer").text = idp.entity_id
    if sign_response:
        etree.SubElement(r, f"{{{DS}}}Signature", nsmap={"ds": DS}, Id="placeholder")
    status_el = etree.SubElement(r, f"{{{SAMLP}}}Status")
    etree.SubElement(status_el, f"{{{SAMLP}}}StatusCode", Value=status)
    a = copy.deepcopy(the_assertion)
    if sign_assertion:
        a = _sign(a, signer, a.get("ID"))
    else:
        for placeholder in a.findall(f"{{{DS}}}Signature"):
            a.remove(placeholder)
    r.append(a)
    if sign_response:
        r = _sign(r, signer, r.get("ID"))
    return encode(r)


def encode(element) -> str:
    return base64.b64encode(etree.tostring(element)).decode("ascii")


def decode(value: str):
    return etree.fromstring(base64.b64decode(value))


def cookie_of(answer, name: str) -> str:
    for header in answer.headers.get_list("set-cookie"):
        if header.startswith(f"{name}="):
            return header.split(";", 1)[0].split("=", 1)[1]
    return ""
