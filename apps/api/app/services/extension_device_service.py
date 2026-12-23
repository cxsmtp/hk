"""Silent rollout of the browser extension: enrolment tokens, device credentials, heartbeats and the Devices list.

IT pushes the extension by browser policy (app/services/extension_rollout_scripts.py writes the per-OS scripts) with the
server address, the tenant and an enrolment token in the extension's managed storage. Nobody signs in:

1. On first start the extension calls POST /extension/enroll with the enrolment token and the facts of its machine
   (host name, serial number, OS, browser, profile email). The token is checked against its SHA-256 hash, the device is
   recorded (the existing deployment_endpoints row, app/db/models/activity_audit.py), and the extension gets a device
   credential of its own: ``hkd_<12 hex>_<secret>``, shown once, stored hashed.
2. The device credential reaches the extension's own routes only (DEVICE_ROUTES: policy sync, telemetry, status,
   heartbeat, refresh). Every other route refuses it before any route code runs (app/core/extension_device_fence.py,
   then require_tenant in app/core/tenant.py). Its context holds deployments.view and nothing else. It is never a
   person's session: it cannot sign in, and the console's own routes refuse it.
3. The credential expires (DEVICE_CREDENTIAL_DAYS) and is rotated by POST /extension/device/refresh. An administrator can
   revoke a device (its credentials stop at once and it cannot enrol again until restored) or an enrolment token (no new
   enrolments with it).

Who is using the device: the browser profile's email (chrome.identity), else the OS user the install script or the
endpoint agent put in managed policy. An email that belongs to someone in the tenant is mapped to them (nobody gets a
console sign-in from this); the calls of a mapped device are recorded as that person, the others as the tenant's
"managed browser extension" service principal (no password, no membership, no sign-in).

Neither the enrolment token nor a device credential is ever logged or written to the audit log: only their prefixes.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.account_identity import AIAccountObservation
from app.db.models.activity_audit import AISession, DeploymentEndpoint, UserRegistry
from app.db.models.extension_device import ExtensionDeviceCredential, ExtensionEnrollmentToken
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.services.audit_service import write_audit_log
from app.services.rate_limit_service import TenantRateLimiter


ENROLLMENT_TOKEN_PREFIX = "hket_"
DEVICE_CREDENTIAL_PREFIX = "hkd_"
DEVICE_CREDENTIAL_DAYS = 30
#: The extension asks for a new credential once this little of its life is left.
DEVICE_REFRESH_BEFORE_DAYS = 7
#: Enrolment attempts per client address and per token, a minute (a whole office may come online behind one address).
ENROLL_LIMIT_PER_ADDRESS = 60
ENROLL_LIMIT_PER_TOKEN = 600
#: Online: seen within this many minutes. Stale: seen within NOT_SEEN_AFTER_DAYS. Not seen: older.
ONLINE_WITHIN_MINUTES = 30
NOT_SEEN_AFTER_DAYS = 7
#: What a device credential's context holds.
DEVICE_PERMISSIONS = frozenset({"deployments.view"})
#: The only routes a device credential reaches (method, path).
DEVICE_ROUTES: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/extension/policy-sync"),
    ("POST", "/telemetry/browser"),
    ("POST", "/telemetry/browser/interaction-eval"),
    ("POST", "/extension/status"),
    ("POST", "/extension/heartbeat"),
    ("POST", "/extension/device/refresh"),
})
DEVICE_ROUTE_REFUSED = "A device credential can only call the browser extension's own routes (policy sync, telemetry, status, heartbeat)."
DEVICE_HEADER = "X-Hawk-Device-Token"
SERVICE_EMAIL_DOMAIN = "extension-devices.service.invalid"
IDENTITY_SOURCES = ("endpoint_agent", "browser_profile", "managed_os_user", "signed_in", "none")
HARDWARE_SOURCES = ("endpoint_agent", "managed_policy", "browser")

enroll_rate_limiter = TenantRateLimiter()

_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")
_ENDPOINT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _new_secret(prefix: str) -> tuple[str, str]:
    public = secrets.token_hex(6)
    return f"{prefix}{public}_{secrets.token_urlsafe(32)}", f"{prefix}{public}"


def _text(value: Any, limit: int) -> str | None:
    text = str(value or "").strip()
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:limit] or None


# Values firmware ships when nobody filled the field in. Kept as a serial they would merge unrelated machines into one
# device (enrolment finds a device by its serial), and as an asset tag they mean nothing in the inventory.
_HARDWARE_PLACEHOLDERS = frozenset({
    "0", "none", "unknown", "default string", "to be filled by o.e.m.", "system serial number", "chassis serial number",
    "no asset tag", "asset-1234567890", "not specified", "not applicable", "n/a", "0123456789", "123456789",
})


def _hardware_fact(value: Any) -> str | None:
    text = _text(value, 128)
    return None if text is None or text.lower() in _HARDWARE_PLACEHOLDERS else text


def _iso(value: datetime | None) -> str | None:
    value = _aware(value)
    return value.isoformat() if value else None


def _refuse(code: str, message: str, status_code: int = status.HTTP_401_UNAUTHORIZED, headers: dict[str, str] | None = None) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message}, headers=headers)


# ---- The credential on a request ----------------------------------------------------------------------------------------


def credential_from_request(request: Request) -> str | None:
    header = str(request.headers.get(DEVICE_HEADER) or "").strip()
    if header:
        return header
    scheme, _, value = str(request.headers.get("Authorization") or "").strip().partition(" ")
    value = value.strip()
    if scheme.lower() == "bearer" and value.startswith(DEVICE_CREDENTIAL_PREFIX):
        return value
    return None


def route_allowed(method: str, path: str) -> bool:
    return (str(method or "").upper(), path.rstrip("/") or "/") in DEVICE_ROUTES


@dataclass(frozen=True)
class DevicePrincipal:
    credential_id: str
    credential_prefix: str
    tenant_id: str
    endpoint_id: str
    expires_at: datetime

    @property
    def actor(self) -> str:
        return f"service:extension-device:{self.endpoint_id}"


def service_principal(db: Session, tenant_id: str) -> User:
    """The tenant's managed-extension service principal: no password, no membership, no sign-in (made once)."""

    email = f"tenant-{tenant_id}@{SERVICE_EMAIL_DOMAIN}"
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        # Many devices of a new tenant call at the same moment (a rollout): the first makes it, the others use it.
        try:
            with db.begin_nested():
                user = User(
                    email=email,
                    full_name="Managed browser extension",
                    hashed_password="!service-" + secrets.token_hex(16),
                    is_active=True,
                    is_service_account=True,
                )
                db.add(user)
                db.flush()
        except IntegrityError:
            user = db.scalar(select(User).where(User.email == email))
            if user is None:
                raise
    return user


def _mapped_person(db: Session, tenant_id: str, user_id: str | None) -> User | None:
    if not user_id:
        return None
    user = db.scalar(select(User).where(User.id == user_id, User.is_active.is_(True), User.is_service_account.is_(False)))
    if user is None:
        return None
    member = db.scalar(select(UserTenantRole.id).where(UserTenantRole.user_id == user.id, UserTenantRole.tenant_id == tenant_id))
    return user if member else None


def authenticate(db: Session, *, raw: str, method: str, path: str, x_tenant_id: str | None) -> tuple[DevicePrincipal, ExtensionDeviceCredential, DeploymentEndpoint]:
    if not route_allowed(method, path):
        raise _refuse("device_route_not_allowed", DEVICE_ROUTE_REFUSED, status.HTTP_403_FORBIDDEN)
    if not raw.startswith(DEVICE_CREDENTIAL_PREFIX) or len(raw) > 256:
        raise _refuse("invalid_device_credential", "Invalid device credential.")
    row = db.scalar(select(ExtensionDeviceCredential).where(ExtensionDeviceCredential.credential_hash == _hash(raw)))
    if row is None:
        raise _refuse("invalid_device_credential", "Invalid device credential.")
    now = _now()
    if row.revoked_at is not None:
        raise _refuse("device_credential_revoked", "This device credential has been revoked.")
    if (_aware(row.expires_at) or now) <= now:
        raise _refuse("device_credential_expired", "This device credential has expired. Enrol again.")
    if x_tenant_id and x_tenant_id != row.tenant_id:
        raise _refuse("tenant_mismatch", "X-Tenant-ID does not match the device's tenant.", status.HTTP_403_FORBIDDEN)
    endpoint = db.get(DeploymentEndpoint, row.endpoint_id)
    if endpoint is None or endpoint.tenant_id != row.tenant_id or endpoint.status == "revoked":
        raise _refuse("device_revoked", "This device has been removed from Hawk AI.")
    last = _aware(row.last_used_at)
    if last is None or now - last >= timedelta(seconds=60):
        row.last_used_at = now
        db.commit()
    principal = DevicePrincipal(
        credential_id=row.id,
        credential_prefix=row.credential_prefix,
        tenant_id=row.tenant_id,
        endpoint_id=row.endpoint_id,
        expires_at=_aware(row.expires_at) or now,
    )
    return principal, row, endpoint


def tenant_context(db: Session, *, request: Request, raw: str, x_tenant_id: str | None):
    """The context of a call made with a device credential (require_tenant): the device's tenant, deployments.view only,
    and as the user the person the device is mapped to, else the tenant's managed-extension service principal."""

    from app.core.tenant import TenantContext

    principal, _row, endpoint = authenticate(db, raw=raw, method=request.method, path=request.url.path, x_tenant_id=x_tenant_id)
    tenant = db.scalar(select(Tenant).where(Tenant.id == principal.tenant_id))
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")
    user = _mapped_person(db, tenant.id, endpoint.user_id) or service_principal(db, tenant.id)
    db.commit()
    context = TenantContext(
        tenant=tenant,
        role="viewer",
        user=user,
        permissions=DEVICE_PERMISSIONS,
        role_key="extension_device",
        membership=None,
    )
    context.extension_device = principal  # type: ignore[attr-defined]
    return context


# ---- Enrolment tokens ---------------------------------------------------------------------------------------------------


def _token_state(row: ExtensionEnrollmentToken, now: datetime | None = None) -> str:
    now = now or _now()
    if row.revoked_at is not None:
        return "revoked"
    expires = _aware(row.expires_at)
    if expires is not None and expires <= now:
        return "expired"
    return "active"


def token_to_dict(db: Session, row: ExtensionEnrollmentToken) -> dict[str, Any]:
    devices = db.scalar(
        select(func.count(func.distinct(ExtensionDeviceCredential.endpoint_id))).where(
            ExtensionDeviceCredential.enrollment_token_id == row.id
        )
    ) or 0
    return {
        "id": row.id,
        "label": row.label,
        "prefix": row.token_prefix,
        "state": _token_state(row),
        "created_at": _iso(row.created_at),
        "created_by_user_id": row.created_by_user_id,
        "expires_at": _iso(row.expires_at),
        "revoked_at": _iso(row.revoked_at),
        "last_used_at": _iso(row.last_used_at),
        "use_count": int(row.use_count or 0),
        "devices_enrolled": int(devices),
    }


def list_tokens(db: Session, *, tenant_id: str) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ExtensionEnrollmentToken)
        .where(ExtensionEnrollmentToken.tenant_id == tenant_id)
        .order_by(ExtensionEnrollmentToken.created_at.desc())
    ).all()
    return [token_to_dict(db, row) for row in rows]


def create_token(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str | None,
    label: str = "",
    expires_in_days: int | None = None,
    rotate: bool = False,
) -> tuple[ExtensionEnrollmentToken, str, list[str]]:
    """A new enrolment token (the raw token is returned once). rotate: the tenant's active tokens are revoked."""

    now = _now()
    revoked: list[str] = []
    if rotate:
        for old in db.scalars(
            select(ExtensionEnrollmentToken).where(
                ExtensionEnrollmentToken.tenant_id == tenant_id, ExtensionEnrollmentToken.revoked_at.is_(None)
            )
        ).all():
            old.revoked_at = now
            old.revoked_by_user_id = actor_user_id
            revoked.append(old.token_prefix)
    raw, prefix = _new_secret(ENROLLMENT_TOKEN_PREFIX)
    days = int(expires_in_days) if expires_in_days else 0
    row = ExtensionEnrollmentToken(
        tenant_id=tenant_id,
        label=(_text(label, 128) or "Browser extension rollout"),
        token_prefix=prefix,
        token_hash=_hash(raw),
        created_by_user_id=actor_user_id,
        expires_at=now + timedelta(days=min(days, 3650)) if days > 0 else None,
        use_count=0,
    )
    db.add(row)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="extension.enrollment_token.rotated" if rotate else "extension.enrollment_token.created",
        resource_type="extension_enrollment_token",
        resource_id=row.id,
        payload={"prefix": prefix, "label": row.label, "expires_at": _iso(row.expires_at), "revoked_prefixes": revoked},
    )
    return row, raw, revoked


def revoke_token(db: Session, *, tenant_id: str, token_id: str, actor_user_id: str | None) -> ExtensionEnrollmentToken:
    row = db.get(ExtensionEnrollmentToken, token_id)
    if row is None or row.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Enrolment token not found")
    if row.revoked_at is None:
        row.revoked_at = _now()
        row.revoked_by_user_id = actor_user_id
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human",
            action="extension.enrollment_token.revoked",
            resource_type="extension_enrollment_token",
            resource_id=row.id,
            payload={"prefix": row.token_prefix},
        )
    db.flush()
    return row


# ---- Device facts -------------------------------------------------------------------------------------------------------


def normalize_facts(payload: dict[str, Any]) -> dict[str, Any]:
    """The device facts the extension reports, bounded and cleaned. Unknown keys are ignored."""

    email = str(payload.get("profile_email") or "").strip().lower()
    if not _EMAIL_RE.match(email):
        email = ""
    identity_source = str(payload.get("identity_source") or "").strip().lower()
    if identity_source not in IDENTITY_SOURCES:
        identity_source = "browser_profile" if email else ("managed_os_user" if payload.get("os_user") else "none")
    hardware_source = str(payload.get("hardware_source") or "").strip().lower()
    if hardware_source not in HARDWARE_SOURCES:
        hardware_source = "managed_policy" if payload.get("serial_number") else "browser"
    os_type = str(payload.get("os_type") or payload.get("os") or "").strip().lower()
    os_type = {"mac": "macos", "darwin": "macos", "osx": "macos", "win": "windows", "cros": "chromeos"}.get(os_type, os_type)
    browser = str(payload.get("browser_type") or payload.get("browser") or "").strip().lower()
    serial = _hardware_fact(payload.get("serial_number"))
    asset_tag = _hardware_fact(payload.get("asset_tag"))
    return {
        "endpoint_id": _text(payload.get("endpoint_id") or payload.get("device_id"), 64),
        "hostname": _text(payload.get("hostname"), 255),
        "serial_number": serial,
        "asset_tag": asset_tag,
        "os_type": os_type[:32] or None,
        "os_version": _text(payload.get("os_version"), 64),
        "os_user": _text(payload.get("os_user"), 128),
        "browser_type": browser[:32] or None,
        "browser_version": _text(payload.get("browser_version"), 64),
        "browser_profile": _text(payload.get("browser_profile"), 128) or "default",
        "extension_version": _text(payload.get("extension_version"), 64),
        "profile_email": email or None,
        "identity_source": identity_source,
        "hardware_source": hardware_source,
        "policy_version": _text(payload.get("policy_version"), 128),
        "device_type": (_text(payload.get("device_type"), 32) or "").lower() or None,
        # HK-00.03.72: the Microsoft Entra device id (the managed policy's EntraDeviceId, or the endpoint agent's
        # dsregcmd DeviceId), so the Defender coverage view can match this device to Defender's aadDeviceId exactly.
        "entra_device_id": _entra_device_id(payload.get("entra_device_id") or payload.get("aad_device_id")),
    }


_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _entra_device_id(value: Any) -> str | None:
    text = str(value or "").strip().strip("{}").lower()
    return text if _GUID_RE.match(text) and text != "00000000-0000-0000-0000-000000000000" else None


def map_person(db: Session, *, tenant_id: str, email: str | None) -> str | None:
    """The Hawk user (a member of the tenant) or person record with this email. Nobody is created."""

    if not email:
        return None
    user_id = db.scalar(
        select(User.id)
        .join(UserTenantRole, UserTenantRole.user_id == User.id)
        .where(
            UserTenantRole.tenant_id == tenant_id,
            func.lower(User.email) == email.lower(),
            User.is_active.is_(True),
            User.is_service_account.is_(False),
        )
    )
    if user_id:
        return str(user_id)
    registry = db.scalar(
        select(UserRegistry.user_id).where(UserRegistry.tenant_id == tenant_id, func.lower(UserRegistry.email) == email.lower())
    )
    return str(registry) if registry else None


def _apply_facts(db: Session, endpoint: DeploymentEndpoint, facts: dict[str, Any], *, now: datetime, heartbeat: bool) -> None:
    for column in ("hostname", "serial_number", "asset_tag", "os_type", "os_version", "os_user", "browser_type", "browser_version", "extension_version", "device_type"):
        value = facts.get(column)
        if value:
            setattr(endpoint, column, value)
    if facts.get("profile_email"):
        endpoint.profile_email = facts["profile_email"]
    if facts.get("identity_source") and (facts["identity_source"] != "none" or not endpoint.identity_source):
        endpoint.identity_source = facts["identity_source"]
    if facts.get("hardware_source"):
        endpoint.hardware_source = facts["hardware_source"]
    if facts.get("policy_version"):
        endpoint.last_policy_version = facts["policy_version"]
    person = map_person(db, tenant_id=endpoint.tenant_id, email=endpoint.profile_email)
    if person:
        endpoint.user_id = person
    endpoint.last_seen_at = now
    if heartbeat:
        endpoint.last_heartbeat_at = now
    metadata = dict(endpoint.metadata_json or {})
    metadata["browser_profile"] = facts.get("browser_profile") or metadata.get("browser_profile") or "default"
    metadata.setdefault("source_surface", "browser_extension")
    if facts.get("entra_device_id"):
        metadata["entra_device_id"] = facts["entra_device_id"]
    endpoint.metadata_json = metadata


def _find_device(db: Session, *, tenant_id: str, facts: dict[str, Any]) -> DeploymentEndpoint | None:
    requested = facts.get("endpoint_id")
    if requested and _ENDPOINT_ID_RE.match(requested):
        row = db.get(DeploymentEndpoint, requested)
        if row is not None and row.tenant_id == tenant_id:
            return row
    # The same browser on the same machine enrolling again (reinstalled, profile reset): its serial, else its host name.
    for column, value in (("serial_number", facts.get("serial_number")), ("hostname", facts.get("hostname"))):
        if not value:
            continue
        candidates = db.scalars(
            select(DeploymentEndpoint).where(
                DeploymentEndpoint.tenant_id == tenant_id,
                getattr(DeploymentEndpoint, column) == value,
                DeploymentEndpoint.browser_type == facts.get("browser_type"),
                DeploymentEndpoint.enrolled_at.is_not(None),
            )
        ).all()
        profile = facts.get("browser_profile") or "default"
        for row in candidates:
            if str((row.metadata_json or {}).get("browser_profile") or "default") == profile:
                return row
    return None


def _issue_credential(db: Session, *, tenant_id: str, endpoint_id: str, token_id: str | None, now: datetime) -> tuple[ExtensionDeviceCredential, str]:
    raw, prefix = _new_secret(DEVICE_CREDENTIAL_PREFIX)
    row = ExtensionDeviceCredential(
        tenant_id=tenant_id,
        endpoint_id=endpoint_id,
        enrollment_token_id=token_id,
        credential_prefix=prefix,
        credential_hash=_hash(raw),
        expires_at=now + timedelta(days=DEVICE_CREDENTIAL_DAYS),
    )
    db.add(row)
    db.flush()
    return row, raw


def _credential_answer(endpoint: DeploymentEndpoint, credential: ExtensionDeviceCredential, raw: str) -> dict[str, Any]:
    expires = _aware(credential.expires_at)
    return {
        "device_id": endpoint.endpoint_id,
        "tenant_id": endpoint.tenant_id,
        "device_token": raw,
        "token_type": "device",
        "expires_at": _iso(expires),
        "refresh_after": _iso(expires - timedelta(days=DEVICE_REFRESH_BEFORE_DAYS)) if expires else None,
        "person": _person(endpoint),
    }


def _person(endpoint: DeploymentEndpoint) -> dict[str, Any]:
    return {
        "email": endpoint.profile_email or None,
        "os_user": endpoint.os_user or None,
        "source": endpoint.identity_source or "none",
        "user_id": endpoint.user_id,
    }


def enroll(db: Session, *, payload: dict[str, Any], client_address: str) -> dict[str, Any]:
    """POST /extension/enroll: trade an enrolment token and the device's facts for a device credential."""

    raw_token = str(payload.get("enrollment_token") or "").strip()
    allowed, retry = enroll_rate_limiter.check_and_consume(
        route_key="extension.enroll.address", tenant_id=client_address or "unknown", qps_limit=ENROLL_LIMIT_PER_ADDRESS, window_seconds=60.0
    )
    if not allowed:
        raise _refuse("enroll_rate_limited", "Too many enrolments from this address. Try again in a minute.", status.HTTP_429_TOO_MANY_REQUESTS, {"Retry-After": str(max(1, int(retry + 0.999)))})
    if not raw_token.startswith(ENROLLMENT_TOKEN_PREFIX) or len(raw_token) > 256:
        raise _refuse("invalid_enrollment_token", "Invalid enrolment token.")
    token_hash = _hash(raw_token)
    allowed, retry = enroll_rate_limiter.check_and_consume(
        route_key="extension.enroll.token", tenant_id=token_hash, qps_limit=ENROLL_LIMIT_PER_TOKEN, window_seconds=60.0
    )
    if not allowed:
        raise _refuse("enroll_rate_limited", "Too many enrolments with this token. Try again in a minute.", status.HTTP_429_TOO_MANY_REQUESTS, {"Retry-After": str(max(1, int(retry + 0.999)))})
    token = db.scalar(select(ExtensionEnrollmentToken).where(ExtensionEnrollmentToken.token_hash == token_hash))
    if token is None:
        raise _refuse("invalid_enrollment_token", "Invalid enrolment token.")
    requested_tenant = str(payload.get("tenant_id") or "").strip()
    state = _token_state(token)
    if state != "active" or (requested_tenant and requested_tenant != token.tenant_id):
        write_audit_log(
            db,
            tenant_id=token.tenant_id,
            actor_user_id=None,
            actor_type="system",
            action="extension.device.enrollment_refused",
            resource_type="extension_enrollment_token",
            resource_id=token.id,
            payload={"prefix": token.token_prefix, "reason": state if state != "active" else "tenant_mismatch", "client": client_address},
        )
        db.commit()
        if state == "revoked":
            raise _refuse("enrollment_token_revoked", "This enrolment token has been revoked.")
        if state == "expired":
            raise _refuse("enrollment_token_expired", "This enrolment token has expired.")
        raise _refuse("tenant_mismatch", "The tenant does not match the enrolment token.", status.HTTP_403_FORBIDDEN)

    tenant = db.get(Tenant, token.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")
    now = _now()
    facts = normalize_facts(payload)
    endpoint = _find_device(db, tenant_id=token.tenant_id, facts=facts)
    if endpoint is not None and endpoint.status == "revoked":
        write_audit_log(
            db,
            tenant_id=token.tenant_id,
            actor_user_id=None,
            actor_type="system",
            action="extension.device.enrollment_refused",
            resource_type="deployment_endpoint",
            resource_id=endpoint.endpoint_id,
            payload={"prefix": token.token_prefix, "reason": "device_revoked", "client": client_address},
        )
        db.commit()
        raise _refuse("device_revoked", "This device has been removed from Hawk AI. An administrator can restore it.", status.HTTP_403_FORBIDDEN)
    created = endpoint is None
    if endpoint is None:
        endpoint_id = facts.get("endpoint_id") if facts.get("endpoint_id") and _ENDPOINT_ID_RE.match(facts["endpoint_id"]) else None
        if not endpoint_id or db.get(DeploymentEndpoint, endpoint_id) is not None:
            endpoint_id = f"dev_{secrets.token_hex(14)}"
        endpoint = DeploymentEndpoint(
            endpoint_id=endpoint_id,
            tenant_id=token.tenant_id,
            first_seen_at=now,
            last_seen_at=now,
            status="active",
            metadata_json={"source_surface": "browser_extension", "enrollment": "managed"},
        )
        db.add(endpoint)
        db.flush()
    _apply_facts(db, endpoint, facts, now=now, heartbeat=True)
    endpoint.enrolled_at = endpoint.enrolled_at or now
    endpoint.status = "active"
    # An earlier credential of this device stops: one live credential per install.
    for old in db.scalars(
        select(ExtensionDeviceCredential).where(
            ExtensionDeviceCredential.endpoint_id == endpoint.endpoint_id, ExtensionDeviceCredential.revoked_at.is_(None)
        )
    ).all():
        old.revoked_at = now
        old.revocation_reason = "re_enrolled"
    credential, raw = _issue_credential(db, tenant_id=token.tenant_id, endpoint_id=endpoint.endpoint_id, token_id=token.id, now=now)
    token.last_used_at = now
    token.use_count = int(token.use_count or 0) + 1
    write_audit_log(
        db,
        tenant_id=token.tenant_id,
        actor_user_id=None,
        actor_type="agent",
        action="extension.device.enrolled",
        resource_type="deployment_endpoint",
        resource_id=endpoint.endpoint_id,
        payload={
            "token_prefix": token.token_prefix,
            "credential_prefix": credential.credential_prefix,
            "new_device": created,
            "hostname": endpoint.hostname,
            "serial_number": endpoint.serial_number,
            "os_type": endpoint.os_type,
            "browser_type": endpoint.browser_type,
            "identity_source": endpoint.identity_source,
            "client": client_address,
        },
    )
    db.commit()
    return _credential_answer(endpoint, credential, raw)


def refresh(db: Session, *, principal: DevicePrincipal) -> dict[str, Any]:
    """POST /extension/device/refresh: a new credential for the device; the one used for the call stops."""

    now = _now()
    current = db.get(ExtensionDeviceCredential, principal.credential_id)
    endpoint = db.get(DeploymentEndpoint, principal.endpoint_id)
    if current is None or endpoint is None:
        raise _refuse("invalid_device_credential", "Invalid device credential.")
    credential, raw = _issue_credential(db, tenant_id=principal.tenant_id, endpoint_id=principal.endpoint_id, token_id=current.enrollment_token_id, now=now)
    current.revoked_at = now
    current.revocation_reason = "rotated"
    write_audit_log(
        db,
        tenant_id=principal.tenant_id,
        actor_user_id=None,
        actor_type="agent",
        action="extension.device.credential_rotated",
        resource_type="deployment_endpoint",
        resource_id=principal.endpoint_id,
        payload={"old_prefix": current.credential_prefix, "new_prefix": credential.credential_prefix},
    )
    db.commit()
    return _credential_answer(endpoint, credential, raw)


def heartbeat(db: Session, *, tenant_id: str, payload: dict[str, Any], principal: DevicePrincipal | None, actor_user_id: str | None) -> dict[str, Any]:
    """POST /extension/heartbeat: the device checks in (startup, back online, every 15 minutes)."""

    now = _now()
    facts = normalize_facts(payload)
    if principal is not None:
        endpoint = db.get(DeploymentEndpoint, principal.endpoint_id)
        if endpoint is None:
            raise _refuse("device_revoked", "This device has been removed from Hawk AI.")
    else:
        # A signed-in (unmanaged) install: its own endpoint row in the tenant, made when first seen.
        requested = facts.get("endpoint_id")
        if not requested or not _ENDPOINT_ID_RE.match(requested):
            raise HTTPException(status_code=422, detail="endpoint_id is required")
        endpoint = db.get(DeploymentEndpoint, requested)
        if endpoint is not None and endpoint.tenant_id != tenant_id:
            raise HTTPException(status_code=403, detail="endpoint belongs to another tenant")
        if endpoint is None:
            endpoint = DeploymentEndpoint(
                endpoint_id=requested,
                tenant_id=tenant_id,
                user_id=actor_user_id,
                first_seen_at=now,
                last_seen_at=now,
                status="active",
                metadata_json={"source_surface": "browser_extension", "enrollment": "signed_in"},
            )
            db.add(endpoint)
            db.flush()
        if actor_user_id and not facts.get("profile_email") and facts["identity_source"] != "endpoint_agent":
            facts["identity_source"] = "signed_in"
        if not endpoint.user_id and actor_user_id:
            endpoint.user_id = actor_user_id
    _apply_facts(db, endpoint, facts, now=now, heartbeat=True)
    db.commit()
    refresh_due = False
    if principal is not None:
        refresh_due = principal.expires_at - now <= timedelta(days=DEVICE_REFRESH_BEFORE_DAYS)
    return {
        "device_id": endpoint.endpoint_id,
        "status": device_status(endpoint, now=now),
        "server_time": now.isoformat(),
        "refresh_credential": refresh_due,
        "person": _person(endpoint),
        "next_heartbeat_seconds": 15 * 60,
    }


# ---- Admin: revoke / restore a device -----------------------------------------------------------------------------------


def set_device_revoked(db: Session, *, tenant_id: str, endpoint_id: str, revoked: bool, actor_user_id: str | None) -> DeploymentEndpoint:
    endpoint = db.get(DeploymentEndpoint, endpoint_id)
    if endpoint is None or endpoint.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Device not found")
    now = _now()
    if revoked:
        endpoint.status = "revoked"
        for row in db.scalars(
            select(ExtensionDeviceCredential).where(
                ExtensionDeviceCredential.endpoint_id == endpoint_id, ExtensionDeviceCredential.revoked_at.is_(None)
            )
        ).all():
            row.revoked_at = now
            row.revocation_reason = "device_revoked"
    else:
        endpoint.status = "active"
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="extension.device.revoked" if revoked else "extension.device.restored",
        resource_type="deployment_endpoint",
        resource_id=endpoint_id,
        payload={"hostname": endpoint.hostname, "serial_number": endpoint.serial_number},
    )
    db.commit()
    return endpoint


# ---- The Devices list ---------------------------------------------------------------------------------------------------


def device_status(endpoint: DeploymentEndpoint, *, now: datetime | None = None) -> str:
    if endpoint.status == "revoked":
        return "revoked"
    now = now or _now()
    seen = _aware(endpoint.last_seen_at)
    if seen is None:
        return "not_seen"
    age = now - seen
    if age <= timedelta(minutes=ONLINE_WITHIN_MINUTES):
        return "online"
    if age <= timedelta(days=NOT_SEEN_AFTER_DAYS):
        return "stale"
    return "not_seen"


def _accounts_by_device(db: Session, tenant_id: str, endpoint_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
    from app.services.account_identity_service import ACCOUNT_APPS

    out: dict[str, list[dict[str, Any]]] = {}
    if not endpoint_ids:
        return out
    rows = db.scalars(
        select(AIAccountObservation)
        .where(AIAccountObservation.tenant_id == tenant_id, AIAccountObservation.device_id.in_(endpoint_ids))
        .order_by(AIAccountObservation.last_seen.desc())
    ).all()
    for row in rows:
        out.setdefault(str(row.device_id), []).append({
            "app": row.app,
            "app_label": ACCOUNT_APPS.get(row.app, row.app),
            "workspace_type": row.workspace_type,
            "classification": row.classification,
            "account_email_domain": row.email_domain,
            "account_ref": (row.email_local_hash or "")[:12],
            "last_seen": _iso(row.last_seen),
        })
    return out


def _apps_by_device(db: Session, tenant_id: str, endpoint_ids: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if not endpoint_ids:
        return out
    rows = db.execute(
        select(AISession.endpoint_id, AISession.ai_app)
        .where(AISession.tenant_id == tenant_id, AISession.endpoint_id.in_(endpoint_ids), AISession.ai_app.is_not(None))
        .distinct()
    ).all()
    for endpoint_id, app in rows:
        if app and app not in out.setdefault(str(endpoint_id), []):
            out[str(endpoint_id)].append(str(app))
    for apps in out.values():
        apps.sort()
    return out


def _is_extension_endpoint(row: DeploymentEndpoint) -> bool:
    surface = str((row.metadata_json or {}).get("source_surface") or "browser_extension")
    return surface in {"browser_extension", "browser"} or row.enrolled_at is not None


def device_to_dict(row: DeploymentEndpoint, *, now: datetime, people: dict[str, User], accounts: list[dict[str, Any]], apps: list[str]) -> dict[str, Any]:
    person_user = people.get(str(row.user_id)) if row.user_id else None
    app_names = list(apps)
    for account in accounts:
        if account["app_label"] not in app_names:
            app_names.append(account["app_label"])
    return {
        "device_id": row.endpoint_id,
        "hostname": row.hostname,
        "serial_number": row.serial_number,
        "asset_tag": row.asset_tag,
        "device_type": row.device_type,
        "os_type": row.os_type,
        "os_version": row.os_version,
        "browser_type": row.browser_type,
        "browser_version": row.browser_version,
        "extension_version": row.extension_version,
        "managed": row.enrolled_at is not None,
        "enrolled_at": _iso(row.enrolled_at),
        "first_seen_at": _iso(row.first_seen_at),
        "last_seen_at": _iso(row.last_seen_at),
        "last_heartbeat_at": _iso(row.last_heartbeat_at),
        "last_policy_version": row.last_policy_version,
        "status": device_status(row, now=now),
        "hardware_source": row.hardware_source,
        "person": {
            "email": row.profile_email or (person_user.email if person_user else None),
            "name": person_user.full_name if person_user else None,
            "user_id": row.user_id,
            "os_user": row.os_user,
            "source": row.identity_source or ("signed_in" if person_user else "none"),
            "mapped": person_user is not None and not person_user.is_service_account,
        },
        "ai_apps": app_names,
        "accounts": accounts,
    }


def list_devices(
    db: Session,
    *,
    tenant_id: str,
    status_filter: str | None = None,
    os_filter: str | None = None,
    browser_filter: str | None = None,
    query: str | None = None,
    limit: int = 1000,
) -> dict[str, Any]:
    now = _now()
    rows = [
        row for row in db.scalars(
            select(DeploymentEndpoint).where(DeploymentEndpoint.tenant_id == tenant_id).order_by(DeploymentEndpoint.last_seen_at.desc())
        ).all()
        if _is_extension_endpoint(row)
    ]
    summary = {"installed": len(rows), "active": 0, "stale": 0, "not_seen": 0, "revoked": 0, "managed": 0, "identified": 0}
    for row in rows:
        state = device_status(row, now=now)
        summary["active" if state == "online" else state] += 1
        summary["managed"] += 1 if row.enrolled_at is not None else 0
        summary["identified"] += 1 if (row.profile_email or row.user_id or row.os_user) else 0

    wanted_status = str(status_filter or "").strip().lower()
    wanted_os = str(os_filter or "").strip().lower()
    wanted_browser = str(browser_filter or "").strip().lower()
    needle = str(query or "").strip().lower()
    filtered: list[DeploymentEndpoint] = []
    for row in rows:
        if wanted_status and device_status(row, now=now) != wanted_status:
            continue
        if wanted_os and str(row.os_type or "").lower() != wanted_os:
            continue
        if wanted_browser and str(row.browser_type or "").lower() != wanted_browser:
            continue
        if needle:
            haystack = " ".join(str(v or "") for v in (row.hostname, row.serial_number, row.asset_tag, row.profile_email, row.os_user, row.endpoint_id)).lower()
            if needle not in haystack:
                continue
        filtered.append(row)
    filtered = filtered[: max(1, min(int(limit or 1000), 5000))]
    ids = [row.endpoint_id for row in filtered]
    user_ids = {str(row.user_id) for row in filtered if row.user_id}
    people = {str(u.id): u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()} if user_ids else {}
    accounts = _accounts_by_device(db, tenant_id, ids)
    apps = _apps_by_device(db, tenant_id, ids)
    return {
        "summary": summary,
        "thresholds": {"online_within_minutes": ONLINE_WITHIN_MINUTES, "not_seen_after_days": NOT_SEEN_AFTER_DAYS},
        "devices": [
            device_to_dict(row, now=now, people=people, accounts=accounts.get(row.endpoint_id, []), apps=apps.get(row.endpoint_id, []))
            for row in filtered
        ],
    }


CSV_COLUMNS = [
    "device_id", "hostname", "serial_number", "asset_tag", "os_type", "os_version", "browser_type", "browser_version",
    "extension_version", "person_email", "person_source", "os_user", "status", "managed", "last_seen_at", "enrolled_at",
    "ai_apps", "account_types",
]


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    # A cell a spreadsheet would run as a formula is kept as text.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def devices_csv(listing: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for device in listing["devices"]:
        person = device["person"]
        account_types = sorted({f"{a['app_label']}:{a['classification']}" for a in device["accounts"]})
        writer.writerow([_csv_safe(v) for v in (
            device["device_id"], device["hostname"], device["serial_number"], device["asset_tag"], device["os_type"],
            device["os_version"], device["browser_type"], device["browser_version"], device["extension_version"],
            person["email"], person["source"], person["os_user"], device["status"], "yes" if device["managed"] else "no",
            device["last_seen_at"], device["enrolled_at"], "; ".join(device["ai_apps"]), "; ".join(account_types),
        )])
    return buffer.getvalue()


def token_summary(db: Session, *, tenant_id: str) -> dict[str, Any]:
    tokens = list_tokens(db, tenant_id=tenant_id)
    active = [t for t in tokens if t["state"] == "active"]
    return {
        "active": len(active),
        "total": len(tokens),
        "newest": active[0] if active else None,
        "state": "ready" if active else ("none" if not tokens else "all_revoked_or_expired"),
    }
