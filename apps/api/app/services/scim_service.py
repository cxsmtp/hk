"""SCIM 2.0 provisioning (RFC 7643 and RFC 7644), per tenant, at /scim/v2 (app/api/routers/scim.py).

An identity provider (Okta, Microsoft Entra ID, JumpCloud, …) creates, updates and turns off the tenant's people and
groups with a bearer token made in Settings → Provisioning (SCIM). The token is kept as a SHA-256 hash, shown once,
revocable, and records when it was last used.

Users. A SCIM User is a person with a membership in the tenant (or one the identity provider turned off here). Its id
is the person's id. ``userName`` is their sign-in email (or, when it is not an email, their primary email is). A new
userName creates the person (with no password: they sign in through single sign-on) or, when that email already signs
in elsewhere on this server, adds them to this tenant. Name, email and other attributes change the person themself only
when this tenant is their only one; otherwise they are kept with the tenant's SCIM record. ``active: false`` and DELETE
turn the person off rather than delete them (DELETE also removes the SCIM resource from SCIM's view):

- the only tenant: the account is disabled, every sign-in ends (refresh tokens revoked, access tokens refused) and
  password-reset links stop working;
- one of several: the membership here is removed (kept for reactivation) and this tenant's sign-ins end;
- either way, the browser-extension device credentials of the person's devices in this tenant are revoked.

The last active Owner and the tenant's break-glass account are never turned off by SCIM.

Groups. A SCIM Group is a named set of the tenant's SCIM users. Membership changes apply the group mappings at once
(app/services/idp_groups.py: team and role), and policies scoped to ``idp:<group>`` or to the mapped team follow.

Filtering supports ``eq`` on userName, externalId, displayName, id and emails (and ``and`` of them), startIndex/count
paging (at most 200 a page). PATCH takes Okta's and Entra ID's shapes: op in any case ("Replace", "add"), a path or a
value object without one (including dotted names such as "name.givenName"), "True"/"False" as strings, emails by
``emails[type eq "work"].value``, the enterprise extension by its URN, and members added or removed by value list or
by ``members[value eq "…"]``.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Iterable

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.log_config import mask_email
from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.extension_device import ExtensionDeviceCredential
from app.db.models.sso import ScimGroup, ScimGroupMember, ScimIdentity, ScimToken, TenantSso
from app.db.models.tenant import Tenant
from app.db.models.user import RefreshToken, User, UserTenantRole
from app.services import account_security, activation_service, iam_service, idp_groups
from app.services.audit_service import write_audit_log
from app.services.iam_service import Refused

TOKEN_PREFIX = "hkscim_"
SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCHEMA_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCHEMA_ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
SCHEMA_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
SCHEMA_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
MAX_PAGE = 200
DEFAULT_PAGE = 100
MAX_OPERATIONS = 1000
MAX_MEMBERS = 10_000
_EMAIL = re.compile(r"^(?=.{3,254}$)[^\s@<>\"]+@[^\s@<>\"]+\.[^\s@<>\"]+$")
#: Attributes of the core User schema Hawk keeps in its own columns.
_CORE = {"username", "externalid", "displayname", "name", "emails", "active", "id", "schemas", "meta", "groups", "password"}


class ScimError(Exception):
    """A SCIM error: the HTTP status, the sentence, and the scimType where RFC 7644 3.12 names one."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {"schemas": [SCHEMA_ERROR], "status": str(self.status), "detail": self.detail}
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _text(value: Any, limit: int) -> str:
    return "".join(ch for ch in str(value if value is not None else "") if ch.isprintable()).strip()[:limit]


# ---------------------------------------------------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------------------------------------------------


def create_token(db: Session, tenant_id: str, *, name: str, actor_email: str, actor_user_id: str | None) -> tuple[ScimToken, str]:
    value = TOKEN_PREFIX + secrets.token_urlsafe(32)
    row = ScimToken(tenant_id=tenant_id, name=_text(name, 120) or "SCIM", prefix=value[:14], token_hash=_hash(value), created_by=actor_email, created_at=utcnow())
    db.add(row)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="scim.token.created",
        resource_type="scim_token",
        resource_id=row.id,
        payload={"reason": f"Made the SCIM provisioning token \"{row.name}\" ({row.prefix}…).", "name": row.name, "prefix": row.prefix},
    )
    return row, value


def revoke_token(db: Session, tenant_id: str, token_id: str, *, actor_user_id: str | None) -> ScimToken | None:
    row = db.scalar(select(ScimToken).where(ScimToken.tenant_id == tenant_id, ScimToken.id == token_id))
    if row is None:
        return None
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human",
            action="scim.token.revoked",
            resource_type="scim_token",
            resource_id=row.id,
            payload={"reason": f"Revoked the SCIM provisioning token \"{row.name}\" ({row.prefix}…).", "name": row.name, "prefix": row.prefix},
        )
    return row


def token_view(row: ScimToken) -> dict[str, Any]:
    return {"id": row.id, "name": row.name, "prefix": row.prefix, "createdBy": row.created_by, "createdAt": _iso(row.created_at), "lastUsedAt": _iso(row.last_used_at), "revokedAt": _iso(row.revoked_at), "active": row.revoked_at is None}


def authenticate(db: Session, authorization: str | None) -> tuple[ScimToken, Tenant]:
    """The token and tenant of a SCIM request's ``Authorization: Bearer hkscim_…``; ScimError 401 otherwise."""

    scheme, _, value = str(authorization or "").strip().partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value.startswith(TOKEN_PREFIX) or len(value) > 200:
        raise ScimError(401, "A SCIM bearer token is required.")
    row = db.scalar(select(ScimToken).where(ScimToken.token_hash == _hash(value)))
    if row is None or row.revoked_at is not None or not secrets.compare_digest(row.token_hash, _hash(value)):
        raise ScimError(401, "The SCIM token is not valid, or was revoked.")
    tenant = db.get(Tenant, row.tenant_id)
    if tenant is None or not tenant.is_active:
        raise ScimError(401, "The SCIM token is not valid, or was revoked.")
    now = utcnow()
    last = row.last_used_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or (now - last).total_seconds() > 60:
        row.last_used_at = now
    return row, tenant


def audit_write(db: Session, token: ScimToken, *, action: str, resource_type: str, resource_id: str, reason: str, **details: Any) -> None:
    write_audit_log(
        db,
        tenant_id=token.tenant_id,
        actor_user_id=None,
        actor_type="system",
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload={"reason": reason, "via": "scim", "token": token.prefix, **{k: v for k, v in details.items() if v is not None}},
    )


# ---------------------------------------------------------------------------------------------------------------------
# Discovery: ServiceProviderConfig, ResourceTypes, Schemas
# ---------------------------------------------------------------------------------------------------------------------


def service_provider_config(base: str) -> dict[str, Any]:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "",
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_PAGE},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [
            {"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "A token made in Hawk AI under Settings → Provisioning (SCIM).", "primary": True}
        ],
        "meta": {"resourceType": "ServiceProviderConfig", "location": f"{base}/ServiceProviderConfig"},
    }


def resource_types(base: str) -> list[dict[str, Any]]:
    return [
        {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "User",
            "name": "User",
            "endpoint": "/Users",
            "description": "A person of the tenant",
            "schema": SCHEMA_USER,
            "schemaExtensions": [{"schema": SCHEMA_ENTERPRISE, "required": False}],
            "meta": {"resourceType": "ResourceType", "location": f"{base}/ResourceTypes/User"},
        },
        {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "Group",
            "name": "Group",
            "endpoint": "/Groups",
            "description": "A group of the tenant's people",
            "schema": SCHEMA_GROUP,
            "meta": {"resourceType": "ResourceType", "location": f"{base}/ResourceTypes/Group"},
        },
    ]


def _attr(name: str, type_: str = "string", *, multi: bool = False, required: bool = False, unique: str = "none", mutability: str = "readWrite", case_exact: bool = False, sub: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "type": type_, "multiValued": multi, "required": required, "caseExact": case_exact, "mutability": mutability, "returned": "default", "uniqueness": unique}
    if sub is not None:
        out["subAttributes"] = sub
    return out


def schemas(base: str) -> list[dict[str, Any]]:
    multi_value = [_attr("value"), _attr("type"), _attr("primary", "boolean"), _attr("display")]
    rows = [
        (SCHEMA_USER, "User", "A person", [
            _attr("userName", required=True, unique="server"),
            _attr("name", "complex", sub=[_attr("formatted"), _attr("givenName"), _attr("familyName")]),
            _attr("displayName"),
            _attr("title"),
            _attr("active", "boolean"),
            _attr("emails", "complex", multi=True, sub=multi_value),
            _attr("groups", "complex", multi=True, mutability="readOnly", sub=[_attr("value"), _attr("display"), _attr("$ref", "reference")]),
        ]),
        (SCHEMA_GROUP, "Group", "A group of people", [
            _attr("displayName", required=True, unique="server"),
            _attr("members", "complex", multi=True, sub=[_attr("value", unique="none"), _attr("display"), _attr("$ref", "reference")]),
        ]),
        (SCHEMA_ENTERPRISE, "EnterpriseUser", "Enterprise user", [
            _attr("employeeNumber"),
            _attr("department"),
            _attr("organization"),
            _attr("manager", "complex", sub=[_attr("value"), _attr("displayName")]),
        ]),
    ]
    return [
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": sid, "name": name, "description": desc, "attributes": attrs, "meta": {"resourceType": "Schema", "location": f"{base}/Schemas/{sid}"}}
        for sid, name, desc, attrs in rows
    ]


def list_response(resources: list[dict[str, Any]], *, total: int, start: int) -> dict[str, Any]:
    return {"schemas": [SCHEMA_LIST], "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources}


def paging(start_index: Any, count: Any) -> tuple[int, int]:
    """RFC 7644 3.4.2.4: startIndex below 1 is 1; count below 0 is 0; at most MAX_PAGE."""

    try:
        start = int(start_index) if start_index not in (None, "") else 1
        size = int(count) if count not in (None, "") else DEFAULT_PAGE
    except (TypeError, ValueError) as exc:
        raise ScimError(400, "startIndex and count must be numbers.", "invalidValue") from exc
    return max(1, start), max(0, min(MAX_PAGE, size))


# ---------------------------------------------------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------------------------------------------------


_FILTER_TERM = re.compile(r'^\s*([A-Za-z0-9_.:$\[\]\-]+)\s+(eq)\s+(?:"((?:[^"\\]|\\.)*)"|(true|false|null))\s*$', re.IGNORECASE)


def parse_filter(text: str | None, allowed: set[str]) -> list[tuple[str, Any]]:
    """``attr eq "value"`` terms joined by ``and``: [(attr lower case, value)]. Anything else: 400 invalidFilter."""

    if text is None or not str(text).strip():
        return []
    raw = str(text)
    if len(raw) > 1000:
        raise ScimError(400, "The filter is too long.", "invalidFilter")
    parts = re.split(r"\s+and\s+", raw.strip(), flags=re.IGNORECASE)
    terms: list[tuple[str, Any]] = []
    for part in parts:
        match = _FILTER_TERM.match(part)
        if not match:
            raise ScimError(400, f"Only filters of the form attribute eq \"value\" (joined by and) are supported: {raw[:120]}", "invalidFilter")
        attr = match.group(1).lower()
        if attr.startswith(SCHEMA_USER.lower() + ":"):
            attr = attr[len(SCHEMA_USER) + 1:]
        if attr == "emails[type eq \"work\"].value" or attr == "emails.value":
            attr = "emails"
        if attr not in allowed:
            raise ScimError(400, f"Filtering on {match.group(1)[:60]} is not supported.", "invalidFilter")
        if match.group(3) is not None:
            value: Any = re.sub(r"\\(.)", r"\1", match.group(3))
        else:
            value = {"true": True, "false": False, "null": None}[match.group(4).lower()]
        terms.append((attr, value))
    return terms


# ---------------------------------------------------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------------------------------------------------


def _boolean(value: Any) -> bool:
    """Entra ID sends "True" and "False" as strings."""

    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    raise ScimError(400, "active must be true or false.", "invalidValue")


def _membership(db: Session, tenant_id: str, user_id: str) -> UserTenantRole | None:
    return db.scalar(select(UserTenantRole).where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.user_id == user_id))


def _other_tenants(db: Session, tenant_id: str, user_id: str) -> int:
    return int(db.scalar(select(func.count()).select_from(UserTenantRole).where(UserTenantRole.user_id == user_id, UserTenantRole.tenant_id != tenant_id)) or 0)


def _identity(db: Session, tenant_id: str, user_id: str) -> ScimIdentity | None:
    return db.scalar(select(ScimIdentity).where(ScimIdentity.tenant_id == tenant_id, ScimIdentity.user_id == user_id))


def _deleted(identity: ScimIdentity | None) -> bool:
    return bool(identity is not None and (identity.attributes or {}).get("_deleted"))


def _visible(db: Session, tenant_id: str, user: User | None) -> bool:
    """Whether a person is one of this tenant's SCIM users: a member, or turned off here by SCIM (and not deleted)."""

    if user is None or user.is_service_account:
        return False
    identity = _identity(db, tenant_id, user.id)
    if _deleted(identity):
        return False
    return _membership(db, tenant_id, user.id) is not None or identity is not None


def user_active(db: Session, tenant_id: str, user: User) -> bool:
    return bool(user.is_active) and _membership(db, tenant_id, user.id) is not None


def user_resource(db: Session, tenant_id: str, user: User, base: str) -> dict[str, Any]:
    identity = _identity(db, tenant_id, user.id)
    full = (user.full_name or "").strip()
    given, _, family = full.partition(" ")
    if identity is not None:
        user_name = identity.user_name or user.email
        display = identity.display_name or full
        given = identity.given_name or given
        family = identity.family_name or family
        emails = identity.emails or [{"value": user.email, "type": "work", "primary": True}]
        extra = {k: v for k, v in (identity.attributes or {}).items() if not k.startswith("_")}
        created, modified, version = identity.created_at, identity.updated_at, identity.version
    else:
        user_name, display, emails, extra = user.email, full, [{"value": user.email, "type": "work", "primary": True}], {}
        created, modified, version = user.created_at, user.updated_at, 1
    out: dict[str, Any] = {
        "schemas": [SCHEMA_USER] + ([SCHEMA_ENTERPRISE] if SCHEMA_ENTERPRISE in extra else []),
        "id": user.id,
        "userName": user_name,
        "name": {"givenName": given, "familyName": family, "formatted": " ".join(p for p in (given, family) if p)},
        "displayName": display,
        "emails": emails,
        "active": user_active(db, tenant_id, user),
        "groups": [{"value": g.id, "display": g.display_name, "$ref": f"{base}/Groups/{g.id}"} for g in idp_groups.scim_groups_of(db, tenant_id, user.id)],
        "meta": {"resourceType": "User", "created": _iso(created), "lastModified": _iso(modified), "location": f"{base}/Users/{user.id}", "version": f'W/"{version}"'},
    }
    if identity is not None and identity.external_id:
        out["externalId"] = identity.external_id
    for key, value in extra.items():
        if key not in out:
            out[key] = value
    return out


def _tenant_users(db: Session, tenant_id: str) -> list[User]:
    member_ids = set(db.scalars(select(UserTenantRole.user_id).where(UserTenantRole.tenant_id == tenant_id)))
    identity_ids = set(db.scalars(select(ScimIdentity.user_id).where(ScimIdentity.tenant_id == tenant_id)))
    ids = sorted(member_ids | identity_ids)
    if not ids:
        return []
    users = [u for u in db.scalars(select(User).where(User.id.in_(ids)).order_by(User.created_at, User.id)) if not u.is_service_account]
    deleted = {row.user_id for row in db.scalars(select(ScimIdentity).where(ScimIdentity.tenant_id == tenant_id)) if _deleted(row)}
    return [u for u in users if u.id not in deleted]


def _user_matches(db: Session, tenant_id: str, user: User, terms: list[tuple[str, Any]]) -> bool:
    identity = _identity(db, tenant_id, user.id)
    for attr, value in terms:
        wanted = str(value if value is not None else "")
        if attr == "username":
            names = {user.email.lower()} | ({identity.user_name.lower()} if identity is not None and identity.user_name else set())
            if wanted.lower() not in names:
                return False
        elif attr == "externalid":
            if identity is None or (identity.external_id or "") != wanted:
                return False
        elif attr == "id":
            if user.id != wanted:
                return False
        elif attr == "displayname":
            display = (identity.display_name if identity is not None and identity.display_name else user.full_name) or ""
            if display.lower() != wanted.lower():
                return False
        elif attr == "emails":
            emails = {user.email.lower()} | {str(e.get("value", "")).lower() for e in ((identity.emails if identity is not None else None) or []) if isinstance(e, dict)}
            if wanted.lower() not in emails:
                return False
        elif attr == "active":
            if user_active(db, tenant_id, user) is not value:
                return False
    return True


def list_users(db: Session, tenant_id: str, *, filter_text: str | None, start_index: Any, count: Any, base: str) -> dict[str, Any]:
    start, size = paging(start_index, count)
    terms = parse_filter(filter_text, {"username", "externalid", "id", "displayname", "emails", "active"})
    candidates: Iterable[User]
    by_name = next((v for a, v in terms if a == "username" and isinstance(v, str)), None)
    by_external = next((v for a, v in terms if a == "externalid" and isinstance(v, str)), None)
    if by_name is not None:
        # Okta and Entra ID ask this once per person: answered from the index, not by reading everyone.
        found = account_security.find_by_email(db, by_name)
        ids = {found.id} if found is not None else set()
        ids |= set(db.scalars(select(ScimIdentity.user_id).where(ScimIdentity.tenant_id == tenant_id, func.lower(ScimIdentity.user_name) == by_name.lower())))
        candidates = [u for u in (db.get(User, i) for i in sorted(ids)) if _visible(db, tenant_id, u)]
    elif by_external is not None:
        ids = set(db.scalars(select(ScimIdentity.user_id).where(ScimIdentity.tenant_id == tenant_id, ScimIdentity.external_id == by_external)))
        candidates = [u for u in (db.get(User, i) for i in sorted(ids)) if _visible(db, tenant_id, u)]
    else:
        candidates = _tenant_users(db, tenant_id)
    matched = [u for u in candidates if _user_matches(db, tenant_id, u, terms)]
    page = matched[start - 1 : start - 1 + size]
    return list_response([user_resource(db, tenant_id, u, base) for u in page], total=len(matched), start=start)


def get_user(db: Session, tenant_id: str, user_id: str) -> User:
    user = db.get(User, str(user_id)[:36])
    if not _visible(db, tenant_id, user):
        raise ScimError(404, f"User {str(user_id)[:40]} not found.")
    assert user is not None  # nosec B101 - narrowed by _visible
    return user


def _email_of(body: dict[str, Any]) -> str:
    user_name = _text(body.get("userName"), 320)
    if _EMAIL.match(user_name):
        return user_name.lower()
    emails = body.get("emails") if isinstance(body.get("emails"), list) else []
    primary = [e for e in emails if isinstance(e, dict) and e.get("primary") in (True, "true", "True")]
    for item in primary + [e for e in emails if isinstance(e, dict)]:
        value = _text(item.get("value"), 320)
        if _EMAIL.match(value):
            return value.lower()
    return ""


def _check_schemas(body: Any, wanted: str) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ScimError(400, "The request body must be a JSON object.", "invalidSyntax")
    found = body.get("schemas")
    if found is not None and (not isinstance(found, list) or wanted not in found):
        raise ScimError(400, f"schemas must include {wanted}.", "invalidValue")
    return body


def _apply_user_fields(identity: ScimIdentity, body: dict[str, Any], *, replace: bool) -> None:
    """Copy the SCIM User's attributes onto the tenant's record of the person (a PUT replaces; others merge)."""

    if replace or "userName" in body:
        identity.user_name = _text(body.get("userName"), 320) or identity.user_name
    if replace or "externalId" in body:
        identity.external_id = _text(body.get("externalId"), 255) or None
    if replace or "displayName" in body:
        identity.display_name = _text(body.get("displayName"), 255)
    if replace or "name" in body:
        name = body.get("name") if isinstance(body.get("name"), dict) else {}
        identity.given_name = _text(name.get("givenName"), 120)
        identity.family_name = _text(name.get("familyName"), 120)
    if replace or "emails" in body:
        emails = body.get("emails") if isinstance(body.get("emails"), list) else []
        identity.emails = [
            {"value": _text(e.get("value"), 320), "type": _text(e.get("type") or "work", 20), "primary": e.get("primary") in (True, "true", "True")}
            for e in emails[:10]
            if isinstance(e, dict) and _text(e.get("value"), 320)
        ]
    extra = dict(identity.attributes or {}) if not replace else {k: v for k, v in (identity.attributes or {}).items() if k.startswith("_")}
    for key, value in body.items():
        if key.lower() in _CORE:
            continue
        if isinstance(key, str) and len(key) <= 120 and _small(value):
            extra[key] = value
    identity.attributes = extra


def _small(value: Any, depth: int = 0) -> bool:
    """A value worth keeping: JSON scalars, short lists and objects, a few levels deep."""

    if depth > 4:
        return False
    if value is None or isinstance(value, (bool, int, float)):
        return True
    if isinstance(value, str):
        return len(value) <= 1000
    if isinstance(value, list):
        return len(value) <= 50 and all(_small(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return len(value) <= 50 and all(isinstance(k, str) and _small(v, depth + 1) for k, v in value.items())
    return False


def _operator_elsewhere(db: Session, tenant_id: str, user: User) -> bool:
    """A provider operator (HK-00.03.78) seen from a customer tenant's identity provider: that provider never renames,
    re-addresses or turns off the account, only the membership it gave."""

    if not getattr(user, "is_provider_operator", False):
        return False
    from app.services import provider_service

    return tenant_id != provider_service.installation_tenant_id(db)


def _sync_person(db: Session, tenant_id: str, user: User, identity: ScimIdentity) -> None:
    """The person's own name and email follow the identity provider when this tenant is their only one."""

    if _other_tenants(db, tenant_id, user.id) or _operator_elsewhere(db, tenant_id, user):
        return
    name = " ".join(p for p in (identity.given_name, identity.family_name) if p) or identity.display_name
    if name and name != user.full_name:
        user.full_name = name[:255]
    email = identity.user_name.lower() if _EMAIL.match(identity.user_name or "") else ""
    if not email:
        email = next((str(e.get("value")).lower() for e in identity.emails if isinstance(e, dict) and e.get("primary") and _EMAIL.match(str(e.get("value", "")))), "")
    if email and email != user.email.lower():
        taken = account_security.find_by_email(db, email)
        if taken is not None and taken.id != user.id:
            raise ScimError(409, f"{mask_email(email)} already signs in here as someone else.", "uniqueness")
        user.email = email


def _bump(identity: ScimIdentity) -> None:
    identity.version = int(identity.version or 1) + 1
    identity.updated_at = utcnow()


def _settings(db: Session, tenant_id: str) -> TenantSso | None:
    return db.get(TenantSso, tenant_id)


def deactivate(db: Session, tenant_id: str, user: User, identity: ScimIdentity) -> None:
    """Turn the person off in this tenant (see the module's notes)."""

    row = _settings(db, tenant_id)
    if row is not None and row.break_glass_user_id == user.id:
        raise ScimError(409, "This is the tenant's break-glass account: it is never turned off by provisioning.", "mutability")
    membership = _membership(db, tenant_id, user.id)
    now = utcnow()
    if membership is not None:
        try:
            if _other_tenants(db, tenant_id, user.id) or _operator_elsewhere(db, tenant_id, user):
                iam_service.keep_an_owner(db, membership, user, remove=True)
                identity.saved_role = membership.role
                identity.saved_team_id = membership.team_id
                db.delete(membership)
                iam_service.forget_leader(db, tenant_id, user.id)
                for record in db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.tenant_id == tenant_id, RefreshToken.revoked_at.is_(None))):
                    record.revoked_at = now
            else:
                iam_service.keep_an_owner(db, membership, user, deactivate=True)
                user.is_active = False
                account_security.sign_out_everywhere(db, user)
                try:
                    from app.services import password_reset_service

                    password_reset_service.revoke_user(user.id)
                except Exception:  # noqa: BLE001 - the sign-in store down: the account is disabled all the same
                    pass
        except Refused as refusal:
            raise ScimError(409, refusal.message, "mutability") from refusal
    endpoints = select(DeploymentEndpoint.endpoint_id).where(DeploymentEndpoint.tenant_id == tenant_id, DeploymentEndpoint.user_id == user.id)
    for credential in db.scalars(select(ExtensionDeviceCredential).where(ExtensionDeviceCredential.tenant_id == tenant_id, ExtensionDeviceCredential.revoked_at.is_(None), ExtensionDeviceCredential.endpoint_id.in_(endpoints))):
        credential.revoked_at = now
        credential.revocation_reason = "user_deactivated"
    identity.active = False
    db.flush()


def reactivate(db: Session, tenant_id: str, user: User, identity: ScimIdentity) -> None:
    membership = _membership(db, tenant_id, user.id)
    try:
        if membership is None:
            activation_service.assert_may_add_member(db, tenant_id)
            role = identity.saved_role if identity.saved_role and identity.saved_role != "owner" else idp_groups.default_role(db, tenant_id)
            db.add(UserTenantRole(user_id=user.id, tenant_id=tenant_id, role=role, team_id=identity.saved_team_id))
            identity.saved_role = None
            identity.saved_team_id = None
        if not user.is_active:
            activation_service.assert_may_add_member(db, tenant_id)
            user.is_active = True
            user.failed_logins = 0
            user.locked_until = None
    except HTTPException as exc:
        raise ScimError(403, str(exc.detail)) from exc
    identity.active = True
    db.flush()


def _set_active(db: Session, tenant_id: str, user: User, identity: ScimIdentity, active: bool) -> str | None:
    if active == user_active(db, tenant_id, user):
        identity.active = active
        return None
    if active:
        reactivate(db, tenant_id, user, identity)
        return "activated"
    deactivate(db, tenant_id, user, identity)
    return "deactivated"


def create_user(db: Session, token: ScimToken, body: Any, base: str) -> dict[str, Any]:
    body = _check_schemas(body, SCHEMA_USER)
    tenant_id = token.tenant_id
    if not _text(body.get("userName"), 320):
        raise ScimError(400, "userName is required.", "invalidValue")
    email = _email_of(body)
    if not email:
        raise ScimError(400, "userName, or a primary email, must be an email address: people sign in to Hawk AI by email.", "invalidValue")
    active = _boolean(body["active"]) if "active" in body else True
    user = account_security.find_by_email(db, email)
    if user is not None and user.is_service_account:
        raise ScimError(409, "That address belongs to an application key's service principal.", "uniqueness")
    # A provider operator (HK-00.03.78) works in a customer tenant only through a delegated session, never as a member
    # an identity provider adds (and then manages: turns off, renames).
    if user is not None and getattr(user, "is_provider_operator", False):
        from app.services import provider_service

        if tenant_id != provider_service.installation_tenant_id(db):
            raise ScimError(409, "That address cannot be provisioned in this tenant.", "uniqueness")
    identity = _identity(db, tenant_id, user.id) if user is not None else None
    if user is not None and _membership(db, tenant_id, user.id) is not None and not _deleted(identity):
        raise ScimError(409, f"{mask_email(email)} is already a user of this tenant.", "uniqueness")
    if user is not None and identity is not None and not _deleted(identity) and identity.active is False:
        raise ScimError(409, f"{mask_email(email)} is already a user of this tenant (turned off).", "uniqueness")
    created = user is None
    try:
        if user is None:
            user = User(email=email, full_name="", hashed_password="!scim-" + secrets.token_hex(16), is_active=True)
            db.add(user)
            db.flush()
        if _membership(db, tenant_id, user.id) is None:
            activation_service.assert_may_add_member(db, tenant_id)
            db.add(UserTenantRole(user_id=user.id, tenant_id=tenant_id, role=idp_groups.default_role(db, tenant_id)))
            db.flush()
        elif not user.is_active:
            activation_service.assert_may_add_member(db, tenant_id)
            user.is_active = True
    except HTTPException as exc:
        raise ScimError(403, str(exc.detail)) from exc
    if identity is None:
        identity = idp_groups.identity_for(db, tenant_id, user, source="scim")
    identity.attributes = {}
    identity.source = "scim"
    _apply_user_fields(identity, body, replace=True)
    identity.active = True
    _bump(identity)
    if created or not _other_tenants(db, tenant_id, user.id):
        _sync_person(db, tenant_id, user, identity)
    if not active:
        deactivate(db, tenant_id, user, identity)
    idp_groups.apply(db, tenant_id, user, actor="SCIM")
    db.flush()
    audit_write(db, token, action="scim.user.created", resource_type="user", resource_id=user.id, reason=f"SCIM {'created' if created else 'added'} {mask_email(user.email)}{'' if active else ' (turned off)'}.", email=user.email)
    return user_resource(db, tenant_id, user, base)


def replace_user(db: Session, token: ScimToken, user_id: str, body: Any, base: str) -> dict[str, Any]:
    body = _check_schemas(body, SCHEMA_USER)
    tenant_id = token.tenant_id
    user = get_user(db, tenant_id, user_id)
    if not _text(body.get("userName"), 320):
        raise ScimError(400, "userName is required.", "invalidValue")
    identity = idp_groups.identity_for(db, tenant_id, user)
    _apply_user_fields(identity, body, replace=True)
    _sync_person(db, tenant_id, user, identity)
    changed = _set_active(db, tenant_id, user, identity, _boolean(body["active"])) if "active" in body else None
    _bump(identity)
    db.flush()
    audit_write(db, token, action="scim.user.replaced", resource_type="user", resource_id=user.id, reason=f"SCIM replaced {mask_email(user.email)}{f' ({changed})' if changed else ''}.", active=changed)
    return user_resource(db, tenant_id, user, base)


_EMAIL_PATH = re.compile(r'^emails\[type eq "([a-z]+)"\]\.value$', re.IGNORECASE)
_MEMBER_PATH = re.compile(r'^members\[value eq "([^"]{1,64})"\]$', re.IGNORECASE)


def _operations(body: Any) -> list[dict[str, Any]]:
    body = _check_schemas(body, SCHEMA_PATCH)
    ops = body.get("Operations") or body.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "Operations must be a non-empty list.", "invalidSyntax")
    if len(ops) > MAX_OPERATIONS:
        raise ScimError(400, "Too many operations in one request.", "tooMany")
    out = []
    for op in ops:
        if not isinstance(op, dict):
            raise ScimError(400, "Each operation must be an object.", "invalidSyntax")
        kind = str(op.get("op") or "").strip().lower()
        if kind not in {"add", "replace", "remove"}:
            raise ScimError(400, f"Unknown op {str(op.get('op'))[:20]}: use add, replace or remove.", "invalidSyntax")
        path = op.get("path")
        if path is not None and not isinstance(path, str):
            raise ScimError(400, "path must be a string.", "invalidPath")
        out.append({"op": kind, "path": (path or "").strip(), "value": op.get("value")})
    return out


def _user_patch_one(identity: ScimIdentity, path: str, value: Any, kind: str, state: dict[str, Any]) -> None:
    """One attribute of a User PATCH. ``state`` collects ``active``."""

    lower = path.lower()
    if lower.startswith(SCHEMA_USER.lower() + ":"):
        path = path[len(SCHEMA_USER) + 1:]
        lower = path.lower()
    removing = kind == "remove"
    if lower == "active":
        if removing:
            raise ScimError(400, "active cannot be removed.", "mutability")
        state["active"] = _boolean(value)
    elif lower == "username":
        if removing or not _text(value, 320):
            raise ScimError(400, "userName cannot be removed.", "mutability")
        identity.user_name = _text(value, 320)
    elif lower == "externalid":
        identity.external_id = None if removing else (_text(value, 255) or None)
    elif lower == "displayname":
        identity.display_name = "" if removing else _text(value, 255)
    elif lower in {"name.givenname", "name.familyname", "name.formatted"}:
        if lower == "name.givenname":
            identity.given_name = "" if removing else _text(value, 120)
        elif lower == "name.familyname":
            identity.family_name = "" if removing else _text(value, 120)
    elif lower == "name":
        name = value if isinstance(value, dict) else {}
        if removing:
            identity.given_name = identity.family_name = ""
        else:
            if "givenName" in name:
                identity.given_name = _text(name.get("givenName"), 120)
            if "familyName" in name:
                identity.family_name = _text(name.get("familyName"), 120)
    elif lower == "emails":
        if removing:
            identity.emails = []
        else:
            items = value if isinstance(value, list) else [value]
            kept = [] if kind == "replace" else list(identity.emails or [])
            for item in items:
                if isinstance(item, dict) and _text(item.get("value"), 320):
                    kept = [e for e in kept if str(e.get("type")) != str(item.get("type") or "work")]
                    kept.append({"value": _text(item.get("value"), 320), "type": _text(item.get("type") or "work", 20), "primary": item.get("primary") in (True, "true", "True")})
            identity.emails = kept[:10]
    elif _EMAIL_PATH.match(path):
        kind_of = _EMAIL_PATH.match(path).group(1).lower()  # type: ignore[union-attr]
        kept = [e for e in (identity.emails or []) if str(e.get("type", "")).lower() != kind_of]
        if not removing and _text(value, 320):
            kept.append({"value": _text(value, 320), "type": kind_of, "primary": not kept})
        identity.emails = kept[:10]
    else:
        # Anything else (title, phoneNumbers, the enterprise extension, by URN or with its attribute after a colon):
        # kept as the identity provider sent it.
        extra = dict(identity.attributes or {})
        if lower.startswith(SCHEMA_ENTERPRISE.lower()):
            rest = path[len(SCHEMA_ENTERPRISE):].lstrip(":.")
            block = dict(extra.get(SCHEMA_ENTERPRISE) or {})
            if not rest:
                block = {} if removing else (dict(value) if isinstance(value, dict) else block)
            elif removing:
                block.pop(rest, None)
            elif _small(value):
                block[rest] = value
            extra[SCHEMA_ENTERPRISE] = block
        elif re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,119}", path):
            if removing:
                extra.pop(path, None)
            elif _small(value):
                extra[path] = value
        else:
            raise ScimError(400, f"The path {path[:80]} is not supported.", "invalidPath")
        identity.attributes = extra


def patch_user(db: Session, token: ScimToken, user_id: str, body: Any, base: str) -> dict[str, Any]:
    tenant_id = token.tenant_id
    ops = _operations(body)
    user = get_user(db, tenant_id, user_id)
    identity = idp_groups.identity_for(db, tenant_id, user)
    state: dict[str, Any] = {}
    for op in ops:
        if op["path"]:
            _user_patch_one(identity, op["path"], op["value"], op["op"], state)
        else:
            if not isinstance(op["value"], dict):
                raise ScimError(400, "An operation without a path needs an object value.", "invalidValue")
            for key, value in op["value"].items():
                _user_patch_one(identity, str(key), value, op["op"], state)
    _sync_person(db, tenant_id, user, identity)
    changed = _set_active(db, tenant_id, user, identity, state["active"]) if "active" in state else None
    _bump(identity)
    db.flush()
    fields = sorted({(op["path"] or ",".join(map(str, (op["value"] or {}).keys()) if isinstance(op["value"], dict) else ""))[:80] for op in ops})
    audit_write(db, token, action="scim.user.patched", resource_type="user", resource_id=user.id, reason=f"SCIM changed {mask_email(user.email)}{f' ({changed})' if changed else ''}.", fields=fields[:20], active=changed)
    return user_resource(db, tenant_id, user, base)


def delete_user(db: Session, token: ScimToken, user_id: str) -> None:
    tenant_id = token.tenant_id
    user = get_user(db, tenant_id, user_id)
    identity = idp_groups.identity_for(db, tenant_id, user)
    if user_active(db, tenant_id, user):
        deactivate(db, tenant_id, user, identity)
    identity.active = False
    identity.attributes = {**(identity.attributes or {}), "_deleted": True}
    for member in db.scalars(select(ScimGroupMember).where(ScimGroupMember.tenant_id == tenant_id, ScimGroupMember.user_id == user.id)):
        db.delete(member)
    _bump(identity)
    db.flush()
    audit_write(db, token, action="scim.user.deleted", resource_type="user", resource_id=user.id, reason=f"SCIM deleted {mask_email(user.email)}: turned off, never removed.")


# ---------------------------------------------------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------------------------------------------------


def group_resource(db: Session, group: ScimGroup, base: str, *, members: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "schemas": [SCHEMA_GROUP],
        "id": group.id,
        "displayName": group.display_name,
        "meta": {"resourceType": "Group", "created": _iso(group.created_at), "lastModified": _iso(group.updated_at), "location": f"{base}/Groups/{group.id}", "version": f'W/"{group.version}"'},
    }
    if group.external_id:
        out["externalId"] = group.external_id
    if members:
        rows = db.execute(
            select(User.id, User.email, User.full_name).join(ScimGroupMember, ScimGroupMember.user_id == User.id).where(ScimGroupMember.group_id == group.id).order_by(User.email)
        ).all()
        out["members"] = [{"value": uid, "display": name or email, "$ref": f"{base}/Users/{uid}"} for uid, email, name in rows]
    return out


def _wants_members(attributes: str | None, excluded: str | None) -> bool:
    if excluded and "members" in {p.strip().lower() for p in excluded.split(",")}:
        return False
    if attributes:
        return "members" in {p.strip().lower() for p in attributes.split(",")}
    return True


def list_groups(db: Session, tenant_id: str, *, filter_text: str | None, start_index: Any, count: Any, base: str, attributes: str | None = None, excluded: str | None = None) -> dict[str, Any]:
    start, size = paging(start_index, count)
    terms = parse_filter(filter_text, {"displayname", "externalid", "id"})
    query = select(ScimGroup).where(ScimGroup.tenant_id == tenant_id).order_by(ScimGroup.created_at, ScimGroup.id)
    for attr, value in terms:
        wanted = str(value if value is not None else "")
        if attr == "displayname":
            query = query.where(func.lower(ScimGroup.display_name) == wanted.lower())
        elif attr == "externalid":
            query = query.where(ScimGroup.external_id == wanted)
        else:
            query = query.where(ScimGroup.id == wanted)
    rows = list(db.scalars(query))
    page = rows[start - 1 : start - 1 + size]
    members = _wants_members(attributes, excluded)
    return list_response([group_resource(db, g, base, members=members) for g in page], total=len(rows), start=start)


def get_group(db: Session, tenant_id: str, group_id: str) -> ScimGroup:
    group = db.scalar(select(ScimGroup).where(ScimGroup.tenant_id == tenant_id, ScimGroup.id == str(group_id)[:36]))
    if group is None:
        raise ScimError(404, f"Group {str(group_id)[:40]} not found.")
    return group


def _member_ids(db: Session, tenant_id: str, value: Any) -> list[str]:
    items = value if isinstance(value, list) else ([value] if value is not None else [])
    if len(items) > MAX_MEMBERS:
        raise ScimError(400, "Too many members in one request.", "tooMany")
    ids: list[str] = []
    for item in items:
        member = str(item.get("value") if isinstance(item, dict) else item or "").strip()[:64]
        if not member:
            raise ScimError(400, "Each member needs a value (the user's id).", "invalidValue")
        if member not in ids:
            ids.append(member)
    for member in ids:
        if not _visible(db, tenant_id, db.get(User, member[:36])):
            raise ScimError(400, f"Member {member[:40]} is not a user of this tenant.", "invalidValue")
    return ids


def _unique_name(db: Session, tenant_id: str, name: str, *, except_id: str | None = None) -> None:
    query = select(ScimGroup.id).where(ScimGroup.tenant_id == tenant_id, func.lower(ScimGroup.display_name) == name.lower())
    if except_id:
        query = query.where(ScimGroup.id != except_id)
    if db.scalar(query.limit(1)) is not None:
        raise ScimError(409, f"A group named {name[:80]} already exists.", "uniqueness")


def _set_members(db: Session, group: ScimGroup, *, add: Iterable[str] = (), remove: Iterable[str] = (), replace: list[str] | None = None) -> set[str]:
    current = set(db.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    wanted = set(replace) if replace is not None else (current | set(add)) - set(remove)
    for user_id in current - wanted:
        member = db.get(ScimGroupMember, (group.id, user_id))
        if member is not None:
            db.delete(member)
    for user_id in wanted - current:
        db.add(ScimGroupMember(group_id=group.id, user_id=user_id, tenant_id=group.tenant_id))
    db.flush()
    return current ^ wanted


def _reapply(db: Session, tenant_id: str, user_ids: Iterable[str]) -> None:
    for user_id in sorted(set(user_ids)):
        user = db.get(User, user_id)
        if user is not None:
            idp_groups.apply(db, tenant_id, user, actor="SCIM group")


def create_group(db: Session, token: ScimToken, body: Any, base: str) -> dict[str, Any]:
    body = _check_schemas(body, SCHEMA_GROUP)
    tenant_id = token.tenant_id
    name = _text(body.get("displayName"), 255)
    if not name:
        raise ScimError(400, "displayName is required.", "invalidValue")
    _unique_name(db, tenant_id, name)
    members = _member_ids(db, tenant_id, body.get("members"))
    group = ScimGroup(tenant_id=tenant_id, display_name=name, external_id=_text(body.get("externalId"), 255) or None, version=1)
    db.add(group)
    db.flush()
    changed = _set_members(db, group, replace=members)
    _reapply(db, tenant_id, changed)
    audit_write(db, token, action="scim.group.created", resource_type="scim_group", resource_id=group.id, reason=f"SCIM created the group {name[:80]} with {len(members)} member(s).", group=name)
    return group_resource(db, group, base)


def replace_group(db: Session, token: ScimToken, group_id: str, body: Any, base: str) -> dict[str, Any]:
    body = _check_schemas(body, SCHEMA_GROUP)
    tenant_id = token.tenant_id
    group = get_group(db, tenant_id, group_id)
    name = _text(body.get("displayName"), 255)
    if not name:
        raise ScimError(400, "displayName is required.", "invalidValue")
    _unique_name(db, tenant_id, name, except_id=group.id)
    members = _member_ids(db, tenant_id, body.get("members"))
    renamed = name != group.display_name
    group.display_name = name
    group.external_id = _text(body.get("externalId"), 255) or None
    changed = _set_members(db, group, replace=members)
    group.version += 1
    group.updated_at = utcnow()
    db.flush()
    everyone = set(db.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id))) if renamed else set()
    _reapply(db, tenant_id, changed | everyone)
    audit_write(db, token, action="scim.group.replaced", resource_type="scim_group", resource_id=group.id, reason=f"SCIM replaced the group {name[:80]}.", group=name, changed_members=len(changed))
    return group_resource(db, group, base)


def patch_group(db: Session, token: ScimToken, group_id: str, body: Any, base: str, *, members_in_answer: bool = True) -> dict[str, Any]:
    tenant_id = token.tenant_id
    ops = _operations(body)
    group = get_group(db, tenant_id, group_id)
    changed: set[str] = set()
    renamed = False
    for op in ops:
        path, value, kind = op["path"], op["value"], op["op"]
        lower = path.lower()
        member_match = _MEMBER_PATH.match(path)
        if member_match:
            if kind != "remove":
                raise ScimError(400, "A filtered members path is only for remove.", "invalidPath")
            changed |= _set_members(db, group, remove=[member_match.group(1)])
        elif lower == "members":
            if kind == "remove":
                if value is None:
                    changed |= _set_members(db, group, replace=[])
                else:
                    items = value if isinstance(value, list) else [value]
                    changed |= _set_members(db, group, remove=[str(i.get("value") if isinstance(i, dict) else i)[:64] for i in items])
            elif kind == "add":
                changed |= _set_members(db, group, add=_member_ids(db, tenant_id, value))
            else:
                changed |= _set_members(db, group, replace=_member_ids(db, tenant_id, value))
        elif lower in {"displayname", "externalid"} or not path:
            values = {path: value} if path else (value if isinstance(value, dict) else None)
            if values is None:
                raise ScimError(400, "An operation without a path needs an object value.", "invalidValue")
            for key, item in values.items():
                key_lower = str(key).lower()
                if key_lower == "displayname":
                    name = _text(item, 255)
                    if kind == "remove" or not name:
                        raise ScimError(400, "displayName cannot be removed.", "mutability")
                    _unique_name(db, tenant_id, name, except_id=group.id)
                    renamed = renamed or name != group.display_name
                    group.display_name = name
                elif key_lower == "externalid":
                    group.external_id = None if kind == "remove" else (_text(item, 255) or None)
                elif key_lower == "members":
                    ids = _member_ids(db, tenant_id, item)
                    changed |= _set_members(db, group, add=ids) if kind == "add" else _set_members(db, group, replace=ids)
                elif key_lower == "id":
                    continue  # Okta repeats the id in its value object
                else:
                    raise ScimError(400, f"The attribute {str(key)[:60]} of a group cannot be changed.", "invalidPath")
        else:
            raise ScimError(400, f"The path {path[:80]} is not supported for groups.", "invalidPath")
    group.version += 1
    group.updated_at = utcnow()
    db.flush()
    everyone = set(db.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id))) if renamed else set()
    _reapply(db, tenant_id, changed | everyone)
    audit_write(db, token, action="scim.group.patched", resource_type="scim_group", resource_id=group.id, reason=f"SCIM changed the group {group.display_name[:80]} ({len(changed)} member change(s)).", group=group.display_name)
    return group_resource(db, group, base, members=members_in_answer)


def delete_group(db: Session, token: ScimToken, group_id: str) -> None:
    tenant_id = token.tenant_id
    group = get_group(db, tenant_id, group_id)
    members = set(db.scalars(select(ScimGroupMember.user_id).where(ScimGroupMember.group_id == group.id)))
    name = group.display_name
    for member in db.scalars(select(ScimGroupMember).where(ScimGroupMember.group_id == group.id)):
        db.delete(member)
    db.delete(group)
    db.flush()
    _reapply(db, tenant_id, members)
    audit_write(db, token, action="scim.group.deleted", resource_type="scim_group", resource_id=group_id, reason=f"SCIM deleted the group {name[:80]}.", group=name)
