"""Signing in to the console with SAML 2.0, per tenant (Hawk AI is the service provider).

- Service provider: entity id ``<API>/auth/saml/<workspace>/metadata`` (its metadata is served there), assertion
  consumer service ``<API>/auth/saml/<workspace>/acs`` (HTTP-POST binding). AuthnRequests go out with the
  HTTP-Redirect binding, unsigned (AuthnRequestsSigned="false"), and ask for an email NameID.
- Identity provider: its entity id, single sign-on address and signing certificates, typed in or imported from its
  metadata (by https address, fetched through the outbound destination policy with no redirect, or pasted XML).
- Signatures (signxml, on lxml; no xmlsec system library): the assertion must be signed by one of the identity
  provider's certificates ("assertion", the default), or the whole response ("response"), or both ("both"). RSA or
  ECDSA with SHA-256 or better; SHA-1 is refused. Only what was signed is read: the assertion is taken from the
  verifier's own output, never from the document around it.
- Against signature wrapping: the document must have no DTD and no entities (defusedxml), its root must be a
  samlp:Response with exactly one saml:Assertion, as its direct child, every ID in the document must be unique, the
  signature must sit directly in the element it signs and reference that element's own ID, and one reference only.
  Encrypted assertions are not supported (turn encryption off at the identity provider).
- Checks: Status Success; Issuer is the identity provider's entity id; Destination and SubjectConfirmationData
  Recipient are this tenant's ACS address; the bearer confirmation's NotOnOrAfter, and the Conditions' NotBefore and
  NotOnOrAfter, with two minutes of clock difference; the AudienceRestriction names this service provider; InResponseTo
  is a request this server sent, used once, from the same browser (an unsolicited, identity-provider-initiated answer
  only when the tenant allows it); each assertion id is accepted once (replay protection, kept until it expires).
- Attributes: email (else an email NameID), name, groups; each by the name the tenant chose or a known default name
  (Okta, Entra ID, Google Workspace, JumpCloud).
- Who signs in: the person linked to this (identity provider, NameID), or found by email and linked; with
  just-in-time accounts on, someone new in one of the tenant's email domains is added with the chosen role. Group
  mappings then apply (app/services/idp_groups.py). Someone who also belongs to another workspace signs in here only
  when that workspace trusts the same identity provider: a workspace's identity provider vouches for that workspace.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
from defusedxml import ElementTree as DefusedET
from lxml import etree  # nosec B410 - parsed only after defusedxml refused DTDs and entities, with a hardened parser
from signxml import SignatureConfiguration, XMLVerifier
from signxml.exceptions import InvalidCertificate, InvalidDigest, InvalidInput, InvalidSignature
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.sso import SamlPending, SamlSeenAssertion, TenantSso
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.services import account_security, idp_groups
from app.services.audit_service import write_audit_log

NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
}
SAMLP = "{%s}" % NS["samlp"]
SAML = "{%s}" % NS["saml"]
DS = "{%s}" % NS["ds"]
MD = "{%s}" % NS["md"]
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

#: How far the identity provider's clock and this server's may differ.
CLOCK_SKEW_SECONDS = 120
REQUEST_TTL_SECONDS = 10 * 60
TICKET_TTL_SECONDS = 60
TEST_TTL_SECONDS = 10 * 60
MAX_RESPONSE_BYTES = 512 * 1024
MAX_METADATA_BYTES = 1024 * 1024
STATE_COOKIE = "hawk_saml_state"
TICKET_COOKIE = "hawk_saml_ticket"
SIGNATURE_MODES = ("assertion", "response", "both")

DEFAULT_EMAIL_ATTRIBUTES = (
    "email",
    "mail",
    "emailaddress",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
)
DEFAULT_NAME_ATTRIBUTES = (
    "name",
    "displayname",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "urn:oid:2.16.840.1.113730.3.1.241",
)
DEFAULT_GIVEN_ATTRIBUTES = ("firstname", "givenname", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "urn:oid:2.5.4.42")
DEFAULT_FAMILY_ATTRIBUTES = ("lastname", "surname", "sn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "urn:oid:2.5.4.4")
DEFAULT_GROUP_ATTRIBUTES = ("groups", "memberof", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "group")
_EMAIL = re.compile(r"^(?=.{3,254}$)[^\s@<>\"]+@[^\s@<>\"]+\.[^\s@<>\"]+$")


class SamlError(ValueError):
    """A refused SAML sign-in. ``code`` picks the sentence the sign-in page shows (as single sign-on's); the message is
    for the audit log and the test result, never an assertion or a secret."""

    def __init__(self, message: str, code: str = "token") -> None:
        super().__init__(message)
        self.code = code


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------------------------------------------------


def api_base() -> str:
    base = str(settings.api_base_url or "").strip().rstrip("/")
    if not base:
        base = str(settings.web_origin or "").strip().rstrip("/") + "/api"
    return base


def console_base() -> str:
    return str(settings.web_origin or "").strip().rstrip("/")


def sp_entity_id(tenant: Tenant) -> str:
    return f"{api_base()}/auth/saml/{tenant.slug}/metadata"


def acs_url(tenant: Tenant) -> str:
    return f"{api_base()}/auth/saml/{tenant.slug}/acs"


def sp_metadata(tenant: Tenant) -> bytes:
    """This service provider's metadata, for the identity provider."""

    root = etree.Element(MD + "EntityDescriptor", nsmap={"md": NS["md"]}, entityID=sp_entity_id(tenant))
    sp = etree.SubElement(root, MD + "SPSSODescriptor", AuthnRequestsSigned="false", WantAssertionsSigned="true", protocolSupportEnumeration=NS["samlp"])
    etree.SubElement(sp, MD + "NameIDFormat").text = EMAIL_FORMAT
    etree.SubElement(sp, MD + "AssertionConsumerService", Binding=POST_BINDING, Location=acs_url(tenant), index="0", isDefault="true")
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)


# ---------------------------------------------------------------------------------------------------------------------
# Reading XML safely
# ---------------------------------------------------------------------------------------------------------------------


_PARSER_OPTIONS = dict(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False, remove_comments=False)


def parse_xml(data: bytes, *, limit: int = MAX_RESPONSE_BYTES) -> Any:
    """An lxml element from untrusted XML: no DTD, no entities, no external references, no network."""

    if not data or len(data) > limit:
        raise SamlError("the SAML document is empty or too large")
    try:
        DefusedET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden) as exc:
        raise SamlError("the SAML document declares a DTD or entities, which are refused") from exc
    except Exception as exc:  # noqa: BLE001 - ParseError and friends: not XML
        raise SamlError("the SAML document is not well-formed XML") from exc
    parser = etree.XMLParser(**_PARSER_OPTIONS)
    try:
        root = etree.fromstring(data, parser)  # nosec B320 - DTDs and entities refused above; hardened parser
    except etree.XMLSyntaxError as exc:
        raise SamlError("the SAML document is not well-formed XML") from exc
    if root.getroottree().docinfo.doctype:
        raise SamlError("the SAML document declares a DTD, which is refused")
    return root


# ---------------------------------------------------------------------------------------------------------------------
# The identity provider's metadata
# ---------------------------------------------------------------------------------------------------------------------


def _pem(der_b64: str) -> str:
    text = re.sub(r"\s+", "", der_b64 or "")
    try:
        cert = x509.load_der_x509_certificate(base64.b64decode(text, validate=True))
    except (ValueError, TypeError) as exc:
        raise SamlError("a certificate in the metadata cannot be read", "setup") from exc
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def clean_certificate(value: str) -> str:
    """A PEM certificate from what an administrator pasted (PEM, or the base64 body alone); SamlError otherwise."""

    text = str(value or "").strip()
    if not text:
        raise SamlError("no certificate", "setup")
    if "BEGIN CERTIFICATE" in text:
        try:
            cert = x509.load_pem_x509_certificate(text.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise SamlError("the certificate cannot be read", "setup") from exc
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return _pem(text)


def certificate_view(pem: str) -> dict[str, Any]:
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return {
        "subject": cert.subject.rfc4514_string()[:200],
        "notAfter": cert.not_valid_after_utc.isoformat(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        "expired": cert.not_valid_after_utc <= utcnow(),
    }


def parse_idp_metadata(data: bytes) -> dict[str, Any]:
    """{entityId, ssoUrl, certificates} from an identity provider's metadata."""

    root = parse_xml(data, limit=MAX_METADATA_BYTES)
    if root.tag == MD + "EntitiesDescriptor":
        entities = [e for e in root.iter(MD + "EntityDescriptor") if e.find(MD + "IDPSSODescriptor") is not None]
        if len(entities) != 1:
            raise SamlError("the metadata must describe exactly one identity provider", "setup")
        root = entities[0]
    if root.tag != MD + "EntityDescriptor":
        raise SamlError("this is not SAML metadata (no EntityDescriptor)", "setup")
    idp = root.find(MD + "IDPSSODescriptor")
    if idp is None:
        raise SamlError("the metadata has no identity provider (IDPSSODescriptor)", "setup")
    entity_id = str(root.get("entityID") or "").strip()
    services = idp.findall(MD + "SingleSignOnService")
    by_binding = {str(s.get("Binding")): str(s.get("Location") or "").strip() for s in services}
    sso_url = by_binding.get(REDIRECT_BINDING) or by_binding.get(POST_BINDING) or ""
    certs: list[str] = []
    for key in idp.findall(MD + "KeyDescriptor"):
        if key.get("use") not in (None, "signing"):
            continue
        for node in key.iter(DS + "X509Certificate"):
            pem = _pem(node.text or "")
            if pem not in certs:
                certs.append(pem)
    if not entity_id or not sso_url or not certs:
        raise SamlError("the metadata lacks the entity id, the single sign-on address or a signing certificate", "setup")
    check_sso_url(sso_url)
    return {"entityId": entity_id[:512], "ssoUrl": sso_url[:1024], "certificates": certs[:4]}


def check_sso_url(url: str) -> str:
    parts = urlsplit(str(url or "").strip())
    if parts.scheme != "https" or not parts.hostname:
        raise SamlError("the identity provider's sign-in address must be an https address", "setup")
    return str(url).strip()


def fetch_metadata(url: str) -> bytes:
    """The identity provider's metadata from its https address, through the outbound destination policy, with no
    redirect followed."""

    import httpx

    from app.services.outbound_destination_policy import (
        OutboundDestinationPolicyError,
        build_outbound_destination_policy,
        request_with_redirect_validation,
    )

    parts = urlsplit(str(url or "").strip())
    if parts.scheme != "https" or not parts.hostname:
        raise SamlError("the metadata address must be an https address", "setup")
    origin = f"https://{parts.netloc}"
    try:
        response = request_with_redirect_validation(
            "GET",
            url,
            source="saml",
            policy=build_outbound_destination_policy({"saml": (origin,)}),
            max_redirects=0,
            timeout=10.0,
            headers={"Accept": "application/samlmetadata+xml, application/xml, text/xml"},
        )
    except (OutboundDestinationPolicyError, httpx.HTTPError) as exc:
        raise SamlError("the metadata address could not be reached", "setup") from exc
    if response.status_code >= 400:
        raise SamlError(f"the metadata address answered {response.status_code}", "setup")
    if len(response.content) > MAX_METADATA_BYTES:
        raise SamlError("the metadata is too large", "setup")
    return bytes(response.content)


# ---------------------------------------------------------------------------------------------------------------------
# Pending values (request ids, tickets, test results)
# ---------------------------------------------------------------------------------------------------------------------


def _put(db: Session, *, kind: str, key: str, tenant_id: str, payload: dict[str, Any], seconds: int) -> None:
    db.execute(delete(SamlPending).where(SamlPending.expires_at < utcnow()))
    db.add(SamlPending(key_hash=_sha(f"{kind}:{key}"), kind=kind, tenant_id=tenant_id, payload=payload, expires_at=utcnow() + timedelta(seconds=seconds)))
    db.flush()


def _take(db: Session, *, kind: str, key: str, tenant_id: str | None = None) -> dict[str, Any] | None:
    """A pending value, used once: deleted as it is read (a second reader finds nothing)."""

    if not key or len(key) > 200:
        return None
    key_hash = _sha(f"{kind}:{key}")
    row = db.get(SamlPending, key_hash)
    if row is None or row.kind != kind or (tenant_id is not None and row.tenant_id != tenant_id):
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    payload = dict(row.payload or {})
    payload["_tenant_id"] = row.tenant_id
    gone = db.execute(delete(SamlPending).where(SamlPending.key_hash == key_hash)).rowcount
    if gone != 1 or expires <= utcnow():
        return None
    return payload


def browser_hash(value: str) -> str:
    return _sha(f"browser:{value}")


# ---------------------------------------------------------------------------------------------------------------------
# Signing in: the request
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Started:
    url: str
    browser: str
    request_id: str


def ready(row: TenantSso | None) -> bool:
    return bool(row is not None and row.saml_enabled and row.idp_entity_id and row.idp_sso_url and row.idp_certificates)


def authn_request(tenant: Tenant, row: TenantSso, request_id: str, now: datetime) -> bytes:
    root = etree.Element(
        SAMLP + "AuthnRequest",
        nsmap={"samlp": NS["samlp"], "saml": NS["saml"]},
        ID=request_id,
        Version="2.0",
        IssueInstant=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        Destination=row.idp_sso_url,
        AssertionConsumerServiceURL=acs_url(tenant),
        ProtocolBinding=POST_BINDING,
    )
    etree.SubElement(root, SAML + "Issuer").text = sp_entity_id(tenant)
    etree.SubElement(root, SAMLP + "NameIDPolicy", Format=EMAIL_FORMAT, AllowCreate="true")
    return etree.tostring(root)


def start(db: Session, tenant: Tenant, *, test: bool = False, actor_user_id: str | None = None) -> Started:
    row = db.get(TenantSso, tenant.id)
    if not tenant.is_active or row is None or not (row.idp_entity_id and row.idp_sso_url and row.idp_certificates):
        raise SamlError("SAML is not set up for this workspace", "setup")
    if not test and not row.saml_enabled:
        raise SamlError("SAML sign-in is off for this workspace", "off")
    now = utcnow()
    request_id = "_" + secrets.token_hex(20)
    browser = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    _put(db, kind="request", key=request_id, tenant_id=tenant.id, payload={"browser": browser_hash(browser), "test": bool(test), "actor": actor_user_id or ""}, seconds=REQUEST_TTL_SECONDS)
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = compressor.compress(authn_request(tenant, row, request_id, now)) + compressor.flush()
    query = urlencode({"SAMLRequest": base64.b64encode(deflated).decode("ascii"), "RelayState": "test" if test else "console"})
    separator = "&" if "?" in row.idp_sso_url else "?"
    return Started(url=f"{row.idp_sso_url}{separator}{query}", browser=browser, request_id=request_id)


# ---------------------------------------------------------------------------------------------------------------------
# Signing in: the answer
# ---------------------------------------------------------------------------------------------------------------------


def _instant(value: str | None, what: str) -> datetime:
    text = str(value or "").strip()
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?", text)
    if not match:
        raise SamlError(f"the assertion's {what} is not a valid time")
    stamp = datetime.fromisoformat(match.group(1) + (match.group(3) or "Z").replace("Z", "+00:00"))
    return stamp.astimezone(timezone.utc)


def _only(element: Any, path: str, what: str, *, required: bool = True) -> Any:
    found = element.findall(path, NS)
    if len(found) > 1:
        raise SamlError(f"the SAML answer holds more than one {what}")
    if not found:
        if required:
            raise SamlError(f"the SAML answer holds no {what}")
        return None
    return found[0]


def _verify(root: Any, certificates: list[str], *, location: str, expected_id: str) -> Any:
    """The element a signature at ``location`` signed, verified against one of the certificates; it must be the
    element holding the signature (its own ID)."""

    if not expected_id:
        raise SamlError("the signed element has no ID")
    config = SignatureConfiguration(location=location, expect_references=1)
    last: Exception | None = None
    for pem in certificates:
        try:
            result = XMLVerifier().verify(root, x509_cert=pem, expect_config=config, id_attribute="ID")
        except (InvalidSignature, InvalidDigest, InvalidCertificate, InvalidInput) as exc:
            last = exc
            continue
        signed = result.signed_xml
        if signed is None or signed.get("ID") != expected_id:
            raise SamlError("the signature does not cover the element that holds it")
        return signed
    if isinstance(last, InvalidCertificate):
        raise SamlError("the identity provider's certificate has expired or is not valid yet", "setup") from last
    raise SamlError("the signature does not match the identity provider's certificate") from last


def _attributes(assertion: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for attribute in assertion.iterfind("saml:AttributeStatement/saml:Attribute", NS):
        values = ["".join(v.itertext()).strip() for v in attribute.iterfind("saml:AttributeValue", NS)]
        values = [v[:1024] for v in values if v][:500]
        for name in {str(attribute.get("Name") or "").strip().lower(), str(attribute.get("FriendlyName") or "").strip().lower()}:
            if name:
                out.setdefault(name, []).extend(values)
    return out


def _pick(attributes: dict[str, list[str]], chosen: str, defaults: tuple[str, ...]) -> list[str]:
    names = [chosen.strip().lower()] if chosen and chosen.strip() else list(defaults)
    for name in names:
        if attributes.get(name):
            return attributes[name]
    return []


@dataclass
class Assertion:
    tenant_id: str
    name_id: str
    email: str
    name: str
    groups: list[str]
    attribute_names: list[str]
    test: bool
    actor: str
    unsolicited: bool


def read_response(db: Session, tenant: Tenant, saml_response: str, *, browser: str | None, now: datetime | None = None) -> Assertion:
    """Check a SAMLResponse posted to this tenant's ACS address (see the module's notes) and return who it vouches for.
    Raises SamlError. The caller commits (the request id and the assertion id are used up)."""

    now = now or utcnow()
    skew = timedelta(seconds=CLOCK_SKEW_SECONDS)
    row = db.get(TenantSso, tenant.id)
    if row is None or not (row.idp_entity_id and row.idp_certificates):
        raise SamlError("SAML is not set up for this workspace", "setup")
    text = str(saml_response or "").strip()
    if not text or len(text) > MAX_RESPONSE_BYTES * 4 // 3 + 4:
        raise SamlError("no SAMLResponse, or one too large")
    try:
        data = base64.b64decode(re.sub(r"\s+", "", text), validate=True)
    except (ValueError, TypeError) as exc:
        raise SamlError("the SAMLResponse is not base64") from exc
    root = parse_xml(data)
    if root.tag != SAMLP + "Response" or root.get("Version") != "2.0":
        raise SamlError("the answer is not a SAML 2.0 Response")

    # The request this answers, before anything else: a test sign-in reports its own failures.
    in_response_to = str(root.get("InResponseTo") or "")
    pending = _take(db, kind="request", key=in_response_to, tenant_id=tenant.id) if in_response_to else None
    if in_response_to and pending is None:
        raise SamlError("the answer is for a sign-in this server did not start, or one already used or expired", "expired")
    if pending is not None and not (browser and secrets.compare_digest(str(pending.get("browser")), browser_hash(browser))):
        raise SamlError("the answer belongs to a sign-in started in another browser", "expired")
    test = bool(pending and pending.get("test"))
    actor = str(pending.get("actor") or "") if pending else ""
    try:
        return _check(db, tenant, row, root, now=now, skew=skew, in_response_to=in_response_to, test=test, actor=actor)
    except SamlError as exc:
        exc.test = test  # type: ignore[attr-defined]
        exc.actor = actor  # type: ignore[attr-defined]
        raise


def _check(db: Session, tenant: Tenant, row: TenantSso, root: Any, *, now: datetime, skew: timedelta, in_response_to: str, test: bool, actor: str) -> Assertion:
    status_code = root.find("samlp:Status/samlp:StatusCode", NS)
    if status_code is None or status_code.get("Value") != SUCCESS:
        said = str(status_code.get("Value") if status_code is not None else "none").rsplit(":", 1)[-1]
        raise SamlError(f"the identity provider answered {re.sub(r'[^A-Za-z]', '', said)[:40] or 'an error'}", "cancelled")
    destination = root.get("Destination")
    if destination is not None and destination != acs_url(tenant):
        raise SamlError("the answer was sent to another address (Destination)")

    # Against signature wrapping: one assertion, where it belongs; unique IDs; nothing encrypted.
    if root.findall(".//saml:EncryptedAssertion", NS):
        raise SamlError("encrypted assertions are not supported: turn assertion encryption off at the identity provider", "setup")
    assertions = root.findall(".//saml:Assertion", NS)
    if len(assertions) != 1 or assertions[0].getparent() is not root:
        raise SamlError("the answer must hold exactly one assertion, directly in the Response")
    ids = [element.get("ID") for element in root.iter() if isinstance(element.tag, str) and element.get("ID") is not None]
    if len(ids) != len(set(ids)):
        raise SamlError("the answer repeats an ID")
    assertion = assertions[0]
    response_signed = any(child.tag == DS + "Signature" for child in root)
    assertion_signed = any(child.tag == DS + "Signature" for child in assertion)
    mode = row.signature_mode if row.signature_mode in SIGNATURE_MODES else "assertion"
    if mode in ("assertion", "both") and not assertion_signed:
        raise SamlError("the assertion is not signed")
    if mode in ("response", "both") and not response_signed:
        raise SamlError("the response is not signed")
    if not (response_signed or assertion_signed):
        raise SamlError("the answer is not signed")
    certificates = [str(c) for c in (row.idp_certificates or []) if isinstance(c, str)]
    trusted = None
    if response_signed:
        signed_response = _verify(root, certificates, location="./", expected_id=str(root.get("ID") or ""))
        inner = signed_response.findall("saml:Assertion", NS)
        if len(inner) != 1 or signed_response.findall(".//saml:Assertion", NS) != inner:
            raise SamlError("the signed response must hold exactly one assertion")
        trusted = inner[0]
    if assertion_signed:
        trusted = _verify(root, certificates, location=f"./{SAML}Assertion/", expected_id=str(assertion.get("ID") or ""))
    assert trusted is not None  # nosec B101 - one of the two signatures was verified above
    if trusted.get("ID") != assertion.get("ID") or trusted.get("Version") != "2.0":
        raise SamlError("the signed assertion is not the one in the answer")

    # From here on, only the signed assertion is read.
    issuer = _only(trusted, "saml:Issuer", "assertion issuer")
    if (issuer.text or "").strip() != row.idp_entity_id:
        raise SamlError("the assertion comes from another identity provider (Issuer)")
    response_issuer = root.find("saml:Issuer", NS)
    if response_issuer is not None and (response_issuer.text or "").strip() != row.idp_entity_id:
        raise SamlError("the answer comes from another identity provider (Issuer)")
    conditions = _only(trusted, "saml:Conditions", "Conditions")
    if conditions.get("NotBefore") and _instant(conditions.get("NotBefore"), "NotBefore") - skew > now:
        raise SamlError("the assertion is not valid yet (NotBefore)")
    if not conditions.get("NotOnOrAfter"):
        raise SamlError("the assertion has no NotOnOrAfter")
    expires = _instant(conditions.get("NotOnOrAfter"), "NotOnOrAfter")
    if expires + skew <= now:
        raise SamlError("the assertion has expired (NotOnOrAfter)")
    restrictions = conditions.findall("saml:AudienceRestriction", NS)
    if not restrictions:
        raise SamlError("the assertion names no audience")
    entity = sp_entity_id(tenant)
    for restriction in restrictions:
        if entity not in [(a.text or "").strip() for a in restriction.findall("saml:Audience", NS)]:
            raise SamlError("the assertion was made for another service provider (Audience)")
    subject = _only(trusted, "saml:Subject", "Subject")
    name_id = (_only(subject, "saml:NameID", "NameID").text or "").strip()
    if not name_id or len(name_id) > 255:
        raise SamlError("the assertion names no subject (NameID)")
    confirmed = False
    for confirmation in subject.findall("saml:SubjectConfirmation", NS):
        if confirmation.get("Method") != BEARER:
            continue
        data = confirmation.find("saml:SubjectConfirmationData", NS)
        if data is None:
            continue
        if data.get("Recipient") != acs_url(tenant):
            raise SamlError("the assertion was made for another address (Recipient)")
        if not data.get("NotOnOrAfter") or _instant(data.get("NotOnOrAfter"), "NotOnOrAfter") + skew <= now:
            raise SamlError("the assertion's confirmation has expired")
        if data.get("NotBefore") and _instant(data.get("NotBefore"), "NotBefore") - skew > now:
            raise SamlError("the assertion's confirmation is not valid yet")
        answered = str(data.get("InResponseTo") or "")
        if answered != in_response_to:
            raise SamlError("the assertion answers another sign-in (InResponseTo)", "expired")
        expires = max(expires, _instant(data.get("NotOnOrAfter"), "NotOnOrAfter"))
        confirmed = True
        break
    if not confirmed:
        raise SamlError("the assertion has no bearer subject confirmation")
    if _only(trusted, "saml:AuthnStatement", "AuthnStatement", required=False) is None:
        raise SamlError("the assertion has no authentication statement")
    if not in_response_to and not row.allow_idp_initiated:
        raise SamlError("sign-ins started at the identity provider are turned off for this workspace", "unsolicited")

    # Each assertion once.
    assertion_id = str(trusted.get("ID"))
    key = _sha(f"{tenant.id}:{row.idp_entity_id}:{assertion_id}")
    db.execute(delete(SamlSeenAssertion).where(SamlSeenAssertion.expires_at < now - skew))
    if db.get(SamlSeenAssertion, key) is not None:
        raise SamlError("the assertion was already used (replay)", "replay")
    try:
        with db.begin_nested():
            db.add(SamlSeenAssertion(id_hash=key, tenant_id=tenant.id, expires_at=expires + skew))
    except IntegrityError as exc:
        raise SamlError("the assertion was already used (replay)", "replay") from exc

    attributes = _attributes(trusted)
    email = next((v.lower() for v in _pick(attributes, row.attr_email, DEFAULT_EMAIL_ATTRIBUTES) if _EMAIL.match(v)), "")
    if not email and _EMAIL.match(name_id):
        email = name_id.lower()
    name = (_pick(attributes, row.attr_name, DEFAULT_NAME_ATTRIBUTES) or [""])[0]
    if not name:
        name = " ".join(p for p in ((_pick(attributes, "", DEFAULT_GIVEN_ATTRIBUTES) or [""])[0], (_pick(attributes, "", DEFAULT_FAMILY_ATTRIBUTES) or [""])[0]) if p)
    groups = idp_groups.clean_groups(_pick(attributes, row.attr_groups, DEFAULT_GROUP_ATTRIBUTES))
    return Assertion(
        tenant_id=tenant.id,
        name_id=name_id,
        email=email,
        name="".join(ch for ch in name if ch.isprintable())[:200],
        groups=groups,
        attribute_names=sorted(attributes)[:50],
        test=test,
        actor=actor,
        unsolicited=not in_response_to,
    )


# ---------------------------------------------------------------------------------------------------------------------
# Who signs in
# ---------------------------------------------------------------------------------------------------------------------


def issuer_key(row: TenantSso) -> str:
    return f"saml:{row.idp_entity_id}"[:300]


def _trusted_elsewhere(db: Session, tenant_id: str, user: User, row: TenantSso) -> bool:
    """Every other workspace of this person trusts the same identity provider (or there is none)."""

    for membership in db.scalars(select(UserTenantRole).where(UserTenantRole.user_id == user.id, UserTenantRole.tenant_id != tenant_id)):
        other = db.get(TenantSso, membership.tenant_id)
        if other is None or not other.saml_enabled or other.idp_entity_id != row.idp_entity_id:
            return False
    return True


def resolve_user(db: Session, tenant: Tenant, found: Assertion, *, dry_run: bool = False) -> tuple[User | None, str]:
    """The person an assertion signs in as, and a sentence for the test result. Raises SamlError. ``dry_run``: a test
    sign-in, which links, adds and changes nobody."""

    row = db.get(TenantSso, tenant.id)
    if row is None:
        raise SamlError("SAML is not set up for this workspace", "setup")
    if not found.email:
        raise SamlError("the identity provider sent no email address (attribute or email NameID)", "email")
    domains = [str(d).lower() for d in (row.domains or [])]
    issuer = issuer_key(row)
    user = db.scalar(select(User).where(User.sso_issuer == issuer, User.sso_subject == found.name_id))
    linked = user is not None
    if user is None:
        user = account_security.find_by_email(db, found.email)
    if user is not None and user.is_service_account:
        raise SamlError(f"{found.email} has no access here", "unknown")
    if user is not None and not linked and user.sso_subject:
        raise SamlError(f"{user.email} is linked to another account at an identity provider (an administrator can reset the link under Settings → Sign-in)", "link")
    if user is None:
        if not row.jit_enabled:
            raise SamlError(f"{found.email} has no access here", "unknown")
        if domains and found.email.rpartition("@")[2] not in domains:
            raise SamlError(f"{found.email} is not in one of this workspace's email domains", "domain")
        if dry_run:
            return None, f"{found.email} would be added as {row.jit_role} at their first sign-in."
        from app.services import activation_service

        user = User(email=found.email, full_name=found.name[:255], hashed_password="!sso-" + secrets.token_hex(16), is_active=True)
        db.add(user)
        db.flush()
        try:
            activation_service.assert_may_add_member(db, tenant.id)
        except Exception as exc:  # noqa: BLE001 - the licence's limit: refused as no access
            raise SamlError("the licence allows no more people in this workspace", "unknown") from exc
        db.add(UserTenantRole(user_id=user.id, tenant_id=tenant.id, role=idp_groups.default_role(db, tenant.id)))
        db.flush()
        idp_groups.identity_for(db, tenant.id, user, source="saml")
        write_audit_log(db, tenant_id=tenant.id, actor_user_id=user.id, actor_type="human", action="auth.saml.provisioned", resource_type="user", resource_id=user.id, payload={"reason": f"Added {user.email} at their first SAML sign-in."})
    if not user.is_active:
        raise SamlError("the account is disabled", "disabled")
    if db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == user.id, UserTenantRole.tenant_id == tenant.id)) is None:
        raise SamlError(f"{user.email} has no access to this workspace", "unknown")
    if not _trusted_elsewhere(db, tenant.id, user, row):
        raise SamlError(f"{user.email} also works in another workspace, which does not trust this identity provider: sign in there with that workspace's own sign-in", "elsewhere")
    if dry_run:
        return user, f"{user.email} would sign in{' (linked)' if linked else ' and be linked at their first sign-in'}."
    if not linked:
        user.sso_issuer = issuer
        user.sso_subject = found.name_id
        write_audit_log(db, tenant_id=tenant.id, actor_user_id=user.id, actor_type="human", action="auth.sso.linked", resource_type="user", resource_id=user.id, payload={"reason": f"{user.email} was linked to their account at the SAML identity provider at their first sign-in."})
    if found.name and not user.full_name:
        user.full_name = found.name[:255]
    idp_groups.apply(db, tenant.id, user, sso_groups=found.groups, source="saml", actor="SAML sign-in")
    account_security.record_sign_in(user)
    db.flush()
    return user, f"{user.email} signed in."


def issue_ticket(db: Session, tenant: Tenant, user: User) -> tuple[str, str]:
    """A one-minute ticket the console trades for its sign-in, bound to this browser by a cookie."""

    ticket = secrets.token_urlsafe(32)
    browser = secrets.token_urlsafe(32)
    _put(db, kind="ticket", key=ticket, tenant_id=tenant.id, payload={"user_id": user.id, "browser": browser_hash(browser)}, seconds=TICKET_TTL_SECONDS)
    return ticket, browser


def take_ticket(db: Session, ticket: str, browser: str | None) -> tuple[User, UserTenantRole, Tenant]:
    payload = _take(db, kind="ticket", key=ticket)
    if payload is None or not browser or not secrets.compare_digest(str(payload.get("browser")), browser_hash(browser)):
        raise SamlError("the sign-in ticket is not valid")
    user = db.scalar(select(User).where(User.id == payload.get("user_id"), User.is_active.is_(True)))
    tenant = db.scalar(select(Tenant).where(Tenant.id == payload.get("_tenant_id"), Tenant.is_active.is_(True)))
    membership = db.scalar(select(UserTenantRole).where(UserTenantRole.user_id == payload.get("user_id"), UserTenantRole.tenant_id == payload.get("_tenant_id")))
    if user is None or tenant is None or membership is None:
        raise SamlError("the sign-in ticket is not valid")
    return user, membership, tenant


def keep_test_result(db: Session, tenant_id: str, result: dict[str, Any]) -> str:
    key = secrets.token_urlsafe(24)
    _put(db, kind="test", key=key, tenant_id=tenant_id, payload=result, seconds=TEST_TTL_SECONDS)
    return key


def take_test_result(db: Session, tenant_id: str, key: str) -> dict[str, Any] | None:
    payload = _take(db, kind="test", key=key, tenant_id=tenant_id)
    if payload is not None:
        payload.pop("_tenant_id", None)
    return payload


# ---------------------------------------------------------------------------------------------------------------------
# Finding a tenant's SAML from the sign-in page
# ---------------------------------------------------------------------------------------------------------------------


def any_enabled(db: Session) -> bool:
    if not idp_groups.tables_ready(db):
        return False
    return db.scalar(select(TenantSso.tenant_id).where(TenantSso.saml_enabled.is_(True)).limit(1)) is not None


def rows_for_workspace(db: Session, slug: str) -> list[dict[str, str]]:
    if not idp_groups.tables_ready(db):
        return []
    tenant = db.scalar(select(Tenant).where(Tenant.slug == slug, Tenant.is_active.is_(True)))
    row = db.get(TenantSso, tenant.id) if tenant is not None else None
    return [{"key": f"saml:{tenant.slug}", "display_name": "SSO", "kind": "saml"}] if tenant is not None and ready(row) else []


def rows_for_email(db: Session, email: str) -> list[dict[str, str]]:
    """The SAML workspaces whose email domains hold this address's domain (the same answer for every address at a
    domain: it never tells whether an account exists)."""

    if not idp_groups.tables_ready(db):
        return []
    domain = str(email or "").strip().lower().rpartition("@")[2]
    if not domain or "." not in domain:
        return []
    out = []
    for row in db.scalars(select(TenantSso).where(TenantSso.saml_enabled.is_(True))):
        if domain in [str(d).lower() for d in (row.domains or [])] and ready(row):
            tenant = db.get(Tenant, row.tenant_id)
            if tenant is not None and tenant.is_active:
                out.append({"key": f"saml:{tenant.slug}", "display_name": tenant.name[:100] or "SSO", "kind": "saml"})
    return out


# ---------------------------------------------------------------------------------------------------------------------
# Enforced single sign-on (POST /auth/login)
# ---------------------------------------------------------------------------------------------------------------------


def password_refused(db: Session, user: User) -> bool:
    """A workspace of this person signs in with single sign-on only, and they are not its break-glass account."""

    if not idp_groups.tables_ready(db):
        return False
    tenant_ids = list(db.scalars(select(UserTenantRole.tenant_id).where(UserTenantRole.user_id == user.id)))
    if not tenant_ids:
        return False
    for row in db.scalars(select(TenantSso).where(TenantSso.tenant_id.in_(tenant_ids), TenantSso.enforce_sso.is_(True))):
        if row.break_glass_user_id != user.id:
            return True
    return False
