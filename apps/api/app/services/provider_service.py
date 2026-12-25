"""The provider console (HK-00.03.78): one Hawk AI server, several customer tenants, one console for the provider.

Who: provider operators (``users.is_provider_operator``), granted from the server's command line only
(app/cli/provider_operator.py). The flag opens the provider console (/provider) and nothing else: it reads no
tenant's data and changes nothing in one.

What they see across tenants: counts only (people, browsers, endpoints, open critical findings, connectors in error,
when someone last did something), and the licence's state. Never a prompt, an evidence record, a finding's text or a
person's name from a customer tenant.

How they work in one: a delegated session (app/db/models/provider.py), for one tenant, with a reason, for 15 minutes
to 4 hours. The tenant's own setting decides: ``always`` starts it at once, ``approval`` waits for one of the tenant's
owners or admins, ``never`` refuses. In it the operator holds an admin's permissions in that tenant and nothing more:
never the tenant's provider access setting, never a membership for themselves, never the installation's own tenant.
Each request in it is checked against the session on the server (app/core/tenant.py) and recorded twice in the audit
log: in the tenant's chain, where its owners see it, and in the provider's (the installation's ``system`` chain).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.provider import ProviderDelegation
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.services.audit_service import write_audit_log

ACCESS_MODES = ("always", "approval", "never")
#: How long a delegated session may last, in minutes.
SESSION_MINUTES = (15, 30, 60, 120, 240)
DEFAULT_SESSION_MINUTES = 60
#: A request waiting for the tenant's approval lapses after this long.
PENDING_HOURS = 24
MAX_REASON = 500
MIN_REASON = 8
ACTOR_TYPE = "provider_operator"
#: Tenants made from the console: at most this many per operator per hour.
CREATE_PER_HOUR = 10

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CONTROL = re.compile(r"[\u0000-\u001f\u007f]+")


class ProviderRefusal(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def now() -> datetime:
    return datetime.now(UTC)


def aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def iso(value: datetime | None) -> str | None:
    value = aware(value)
    return value.isoformat() if value else None


def clean(value: Any, limit: int) -> str:
    return _CONTROL.sub(" ", str(value if value is not None else "")).strip()[:limit]


def installation_tenant_id(db: Session) -> str | None:
    from app.core.installation import default_tenant

    return default_tenant(db)


# ---------------------------------------------------------------------------------------------------------------------
# Audit: the tenant's chain and the provider's
# ---------------------------------------------------------------------------------------------------------------------


def audit(
    db: Session,
    *,
    tenant_id: str | None,
    operator_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: dict[str, Any] | None = None,
    actor_type: str = ACTOR_TYPE,
) -> None:
    """One entry in the provider's log (the installation's chain, no tenant) and, for an action about a tenant, the
    same in that tenant's own log, where its owners and admins read it."""

    body = dict(payload or {})
    if tenant_id:
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=operator_id,
            actor_type=actor_type,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id[:128],
            payload=body,
        )
    write_audit_log(
        db,
        tenant_id=None,
        actor_user_id=operator_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id[:128],
        payload={**body, "tenantId": tenant_id} if tenant_id else body,
    )


# ---------------------------------------------------------------------------------------------------------------------
# Delegated sessions
# ---------------------------------------------------------------------------------------------------------------------


def _end(row: ProviderDelegation, *, reason: str, by: str | None, at: datetime | None = None) -> None:
    row.status = "ended" if row.status == "active" else "cancelled"
    row.ended_at = at or now()
    row.ended_reason = reason
    row.ended_by_user_id = by


def lapse(db: Session, row: ProviderDelegation) -> bool:
    """Close a session past its end, or a request that waited too long. True when it changed."""

    moment = now()
    if row.status == "active" and (aware(row.expires_at) or moment) <= moment:
        _end(row, reason="timeout", by=None, at=aware(row.expires_at))
        return True
    if row.status == "pending" and (aware(row.created_at) or moment) + timedelta(hours=PENDING_HOURS) <= moment:
        _end(row, reason="timeout", by=None)
        return True
    return False


def delegated_session(db: Session, *, user: User, tenant: Tenant) -> ProviderDelegation | None:
    """The operator's session in this tenant, if it is in force right now: active, not past its end, the operator still
    an operator, and the tenant's access not "never". Checked on every request made in it; read-only (an ended one is
    closed by the next request that writes, see :func:`tidy`)."""

    if not getattr(user, "is_provider_operator", False) or user.is_service_account:
        return None
    # Two-step sign-in turned off since the session began: the session no longer counts.
    if settings.provider_require_two_step and user.mfa_enabled_at is None:
        return None
    if (tenant.provider_access or "approval") == "never":
        return None
    if tenant.id == installation_tenant_id(db):
        return None
    row = db.scalar(
        select(ProviderDelegation)
        .where(
            ProviderDelegation.operator_user_id == user.id,
            ProviderDelegation.tenant_id == tenant.id,
            ProviderDelegation.status == "active",
        )
        .order_by(ProviderDelegation.started_at.desc())
        .limit(1)
    )
    if row is None:
        return None
    expires = aware(row.expires_at)
    if expires is None or expires <= now():
        return None
    return row


def tidy(db: Session, *, operator_id: str | None = None, tenant_id: str | None = None) -> None:
    query = select(ProviderDelegation).where(ProviderDelegation.status.in_(("active", "pending")))
    if operator_id:
        query = query.where(ProviderDelegation.operator_user_id == operator_id)
    if tenant_id:
        query = query.where(ProviderDelegation.tenant_id == tenant_id)
    for row in db.scalars(query):
        if lapse(db, row):
            audit(
                db,
                tenant_id=row.tenant_id,
                operator_id=row.operator_user_id,
                action="provider.session.timeout" if row.status == "ended" else "provider.request.lapsed",
                resource_type="provider_delegation",
                resource_id=row.id,
                payload={"outcome": "ended"},
                actor_type="system",
            )


def current_for_operator(db: Session, operator: User) -> ProviderDelegation | None:
    tidy(db, operator_id=operator.id)
    return db.scalar(
        select(ProviderDelegation)
        .where(ProviderDelegation.operator_user_id == operator.id, ProviderDelegation.status.in_(("active", "pending")))
        .order_by(ProviderDelegation.created_at.desc())
        .limit(1)
    )


def view(db: Session, row: ProviderDelegation | None) -> dict[str, Any] | None:
    if row is None:
        return None
    tenant = db.get(Tenant, row.tenant_id)
    operator = db.get(User, row.operator_user_id)
    expires = aware(row.expires_at)
    return {
        "id": row.id,
        "tenantId": row.tenant_id,
        "tenantName": tenant.name if tenant else "",
        "operator": operator.email if operator else "",
        "operatorName": (operator.full_name if operator else "") or "",
        "reason": row.reason,
        "status": row.status,
        "minutes": row.minutes,
        "requestedAt": iso(row.created_at),
        "decidedAt": iso(row.decided_at),
        "startedAt": iso(row.started_at),
        "expiresAt": iso(expires),
        "secondsLeft": max(0, int((expires - now()).total_seconds())) if expires and row.status == "active" else 0,
        "endedAt": iso(row.ended_at),
        "endedReason": row.ended_reason or None,
    }


def _start(row: ProviderDelegation, *, by: str | None) -> None:
    moment = now()
    row.status = "active"
    row.decided_at = row.decided_at or moment
    row.decided_by_user_id = by
    row.started_at = moment
    row.expires_at = moment + timedelta(minutes=row.minutes)


def request_session(db: Session, *, operator: User, tenant_id: str, reason: Any, minutes: Any) -> ProviderDelegation:
    """Ask to work in a tenant. Ends (or withdraws) the operator's other session first: one tenant at a time."""

    if settings.provider_require_two_step and operator.mfa_enabled_at is None:
        raise ProviderRefusal(403, "Turn on two-step sign-in for your account before working in a customer tenant.")
    text = clean(reason, MAX_REASON)
    if len(text) < MIN_REASON:
        raise ProviderRefusal(400, "Say why you need access (a ticket number or a few words).")
    try:
        length = int(minutes) if minutes not in (None, "") else DEFAULT_SESSION_MINUTES
    except (TypeError, ValueError):
        length = 0
    if length not in SESSION_MINUTES:
        raise ProviderRefusal(400, "Choose 15, 30, 60, 120 or 240 minutes.")
    tenant = db.get(Tenant, str(tenant_id or ""))
    if tenant is None:
        raise ProviderRefusal(404, "Tenant not found.")
    if tenant.id == installation_tenant_id(db):
        raise ProviderRefusal(400, "This is the server's own tenant: work in it with your own membership.")
    if not tenant.is_active:
        raise ProviderRefusal(409, "This tenant is suspended. Reactivate it first.")
    if db.scalar(select(UserTenantRole.id).where(UserTenantRole.user_id == operator.id, UserTenantRole.tenant_id == tenant.id)):
        raise ProviderRefusal(409, "You are a member of this tenant: switch to it instead.")
    access = tenant.provider_access or "approval"
    if access == "never":
        audit(db, tenant_id=tenant.id, operator_id=operator.id, action="provider.request.refused", resource_type="tenant", resource_id=tenant.id, payload={"outcome": "refused", "reason": "access_never"})
        db.commit()
        raise ProviderRefusal(403, "This tenant does not allow provider access.")
    # One request at a time per operator: the operator's row is locked where the database can (PostgreSQL), and a
    # unique index on open rows refuses the loser of a race everywhere.
    db.execute(select(User.id).where(User.id == operator.id).with_for_update())
    tidy(db, operator_id=operator.id)
    for other in db.scalars(
        select(ProviderDelegation).where(ProviderDelegation.operator_user_id == operator.id, ProviderDelegation.status.in_(("active", "pending")))
    ):
        _end(other, reason="replaced", by=operator.id)
        audit(db, tenant_id=other.tenant_id, operator_id=operator.id, action="provider.session.ended", resource_type="provider_delegation", resource_id=other.id, payload={"outcome": "ended", "reason": "replaced"})
    db.flush()
    row = ProviderDelegation(operator_user_id=operator.id, tenant_id=tenant.id, reason=text, minutes=length, status="pending")
    db.add(row)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        raise ProviderRefusal(409, "Another request of yours is being made at the same time. Try again.") from None
    if access == "always":
        _start(row, by=None)
        audit(db, tenant_id=tenant.id, operator_id=operator.id, action="provider.session.started", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "active", "reason": text, "minutes": length, "access": "always"})
    else:
        audit(db, tenant_id=tenant.id, operator_id=operator.id, action="provider.request.created", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "pending", "reason": text, "minutes": length, "access": "approval"})
    return row


def leave(db: Session, *, operator: User) -> ProviderDelegation | None:
    row = current_for_operator(db, operator)
    if row is None:
        return None
    was = row.status
    _end(row, reason="left" if was == "active" else "withdrawn", by=operator.id)
    audit(db, tenant_id=row.tenant_id, operator_id=operator.id, action="provider.session.ended" if was == "active" else "provider.request.withdrawn", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "ended", "reason": row.ended_reason})
    return row


def end_all_for_tenant(db: Session, *, tenant_id: str, reason: str, by: str | None) -> int:
    count = 0
    for row in db.scalars(select(ProviderDelegation).where(ProviderDelegation.tenant_id == tenant_id, ProviderDelegation.status.in_(("active", "pending")))):
        _end(row, reason=reason, by=by)
        audit(db, tenant_id=tenant_id, operator_id=row.operator_user_id, action="provider.session.ended", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "ended", "reason": reason, "by": by}, actor_type="human" if by else "system")
        count += 1
    return count


# ---------------------------------------------------------------------------------------------------------------------
# The tenant's side: its setting, approvals, ending a session
# ---------------------------------------------------------------------------------------------------------------------


def tenant_view(db: Session, tenant: Tenant) -> dict[str, Any]:
    tidy(db, tenant_id=tenant.id)
    rows = list(
        db.scalars(select(ProviderDelegation).where(ProviderDelegation.tenant_id == tenant.id).order_by(ProviderDelegation.created_at.desc()).limit(50))
    )
    return {
        "access": tenant.provider_access or "approval",
        "modes": list(ACCESS_MODES),
        "createdByProvider": bool(tenant.created_by_provider),
        "pending": [view(db, row) for row in rows if row.status == "pending"],
        "active": [view(db, row) for row in rows if row.status == "active"],
        "recent": [view(db, row) for row in rows if row.status not in ("pending", "active")][:20],
    }


def set_access(db: Session, *, tenant: Tenant, mode: Any, by: User) -> None:
    value = str(mode or "")
    if value not in ACCESS_MODES:
        raise ProviderRefusal(400, "Choose always, approval or never.")
    before = tenant.provider_access or "approval"
    tenant.provider_access = value
    write_audit_log(db, tenant_id=tenant.id, actor_user_id=by.id, actor_type="human", action="provider.access.changed", resource_type="tenant", resource_id=tenant.id, payload={"before": before, "after": value})
    write_audit_log(db, tenant_id=None, actor_user_id=by.id, actor_type="human", action="provider.access.changed", resource_type="tenant", resource_id=tenant.id, payload={"before": before, "after": value, "tenantId": tenant.id})
    if value == "never":
        end_all_for_tenant(db, tenant_id=tenant.id, reason="access_never", by=by.id)


def _tenant_row(db: Session, tenant: Tenant, delegation_id: str) -> ProviderDelegation:
    row = db.get(ProviderDelegation, str(delegation_id or ""))
    if row is None or row.tenant_id != tenant.id:
        raise ProviderRefusal(404, "Request not found.")
    return row


def decide(db: Session, *, tenant: Tenant, delegation_id: str, approve: bool, by: User) -> ProviderDelegation:
    row = _tenant_row(db, tenant, delegation_id)
    lapse(db, row)
    if row.status != "pending":
        raise ProviderRefusal(409, "This request is no longer waiting.")
    if row.operator_user_id == by.id:
        raise ProviderRefusal(403, "You cannot approve your own request.")
    if (tenant.provider_access or "approval") == "never":
        raise ProviderRefusal(409, "Provider access is set to never.")
    if approve:
        _start(row, by=by.id)
    else:
        row.status = "denied"
        row.decided_at = now()
        row.decided_by_user_id = by.id
    for target in (tenant.id, None):
        write_audit_log(
            db,
            tenant_id=target,
            actor_user_id=by.id,
            actor_type="human",
            action="provider.request.approved" if approve else "provider.request.denied",
            resource_type="provider_delegation",
            resource_id=row.id,
            payload={"outcome": row.status, "operatorUserId": row.operator_user_id, **({} if target else {"tenantId": tenant.id})},
        )
    return row


def end_by_tenant(db: Session, *, tenant: Tenant, delegation_id: str, by: User) -> ProviderDelegation:
    row = _tenant_row(db, tenant, delegation_id)
    lapse(db, row)
    if row.status not in ("active", "pending"):
        raise ProviderRefusal(409, "This session has already ended.")
    _end(row, reason="tenant", by=by.id)
    for target in (tenant.id, None):
        write_audit_log(db, tenant_id=target, actor_user_id=by.id, actor_type="human", action="provider.session.ended", resource_type="provider_delegation", resource_id=row.id, payload={"outcome": "ended", "reason": "tenant", **({} if target else {"tenantId": tenant.id})})
    return row


# ---------------------------------------------------------------------------------------------------------------------
# Tenants: the list with counts, creating, suspending
# ---------------------------------------------------------------------------------------------------------------------


def _counts(db: Session, query) -> dict[str, int]:  # type: ignore[no-untyped-def]
    return {str(tenant_id): int(count or 0) for tenant_id, count in db.execute(query)}


def tenants_overview(db: Session) -> dict[str, Any]:
    """Every tenant, with counts only: nothing from inside a tenant but how many."""

    from app.db.models.endpoint_identity import EndpointDeviceIdentity
    from app.db.models.extension_device import ExtensionDeviceCredential
    from app.db.models.finding import Finding
    from app.db.models.monitoring import Connector
    from app.db.models.platform_records import UserActivity
    from app.services import activation_service

    tidy(db)
    people = _counts(
        db,
        select(UserTenantRole.tenant_id, func.count())
        .join(User, User.id == UserTenantRole.user_id)
        .where(User.is_active.is_(True), User.is_service_account.is_(False))
        .group_by(UserTenantRole.tenant_id),
    )
    browsers = _counts(db, select(ExtensionDeviceCredential.tenant_id, func.count(func.distinct(ExtensionDeviceCredential.endpoint_id))).where(ExtensionDeviceCredential.revoked_at.is_(None)).group_by(ExtensionDeviceCredential.tenant_id))
    endpoints = _counts(db, select(EndpointDeviceIdentity.tenant_id, func.count()).where(EndpointDeviceIdentity.status == "active").group_by(EndpointDeviceIdentity.tenant_id))
    critical = _counts(db, select(Finding.tenant_id, func.count()).where(Finding.severity == "critical", Finding.status == "open").group_by(Finding.tenant_id))
    connector_errors = _counts(db, select(Connector.tenant_id, func.count()).where(Connector.enabled.is_(True), Connector.last_pull_status == "error").group_by(Connector.tenant_id))
    last_activity = {str(tenant_id): at for tenant_id, at in db.execute(select(UserActivity.tenant_id, func.max(UserActivity.at)).group_by(UserActivity.tenant_id))}
    sessions = {
        row.tenant_id: row.status
        for row in db.scalars(select(ProviderDelegation).where(ProviderDelegation.status.in_(("active", "pending"))))
    }
    max_tenants, max_users = activation_service.tenant_limits(db)
    licence = activation_service.licence_for_admins(db)
    installation = installation_tenant_id(db)
    rows = []
    for tenant in db.scalars(select(Tenant).order_by(Tenant.name)):
        rows.append(
            {
                "id": tenant.id,
                "name": tenant.name,
                "slug": tenant.slug,
                "active": bool(tenant.is_active),
                "installation": tenant.id == installation,
                "protectionMode": tenant.platform_mode,
                "providerAccess": tenant.provider_access or "approval",
                "createdByProvider": bool(tenant.created_by_provider),
                "people": people.get(tenant.id, 0),
                "seatCap": max_users,
                "browsers": browsers.get(tenant.id, 0),
                "endpoints": endpoints.get(tenant.id, 0),
                "openCritical": critical.get(tenant.id, 0),
                "connectorErrors": connector_errors.get(tenant.id, 0),
                "lastActivity": iso(last_activity.get(tenant.id)),
                "providerSession": sessions.get(tenant.id),
                "createdAt": iso(tenant.created_at) if hasattr(tenant, "created_at") else None,
            }
        )
    active = sum(1 for row in rows if row["active"])
    return {
        "licence": {
            "active": bool(licence.get("active")),
            "reason": licence.get("reason"),
            "until": licence.get("until"),
            "daysLeft": licence.get("daysLeft"),
            "warn": bool(licence.get("warn")),
            "licenceType": licence.get("licenceType"),
            "maxTenants": max_tenants,
            "activeTenants": active,
            "maxUsersPerTenant": max_users,
        },
        "tenants": rows,
        "sessionMinutes": list(SESSION_MINUTES),
    }


@dataclass
class Created:
    tenant: Tenant
    admin: User
    temporary_password: str | None


def create_tenant(db: Session, *, operator: User, body: dict[str, Any]) -> Created:
    from app.core.security import get_password_hash
    from app.services import account_security, activation_service
    from app.services.passwords import generate_password
    from app.services.platform_mode_service import (
        DEFAULT_NEW_TENANT_PROTECTION_MODE,
        PROTECTION_MODES,
    )

    name = clean(body.get("name"), 255)
    if len(name) < 2:
        raise ProviderRefusal(400, "Give the tenant a name.")
    slug = clean(body.get("slug"), 64).lower() or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64]
    if not _SLUG.match(slug):
        raise ProviderRefusal(400, "The short name uses 3 to 64 lower-case letters, digits and hyphens.")
    if db.scalar(select(Tenant.id).where(Tenant.slug == slug)):
        raise ProviderRefusal(409, "That short name is taken.")
    mode = clean(body.get("protectionMode"), 16) or DEFAULT_NEW_TENANT_PROTECTION_MODE
    if mode not in PROTECTION_MODES:
        raise ProviderRefusal(400, "Choose monitor, mask or block.")
    email = clean(body.get("adminEmail"), 254).lower()
    if not _EMAIL.match(email):
        raise ProviderRefusal(400, "Give the first administrator's email address.")
    if email == (operator.email or "").lower():
        raise ProviderRefusal(400, "The first administrator must be someone at the customer, not you.")
    admin_name = clean(body.get("adminName"), 120) or email.split("@")[0]
    existing = account_security.find_by_email(db, email)
    if existing is not None:
        # Never someone who already has an account (a member of another tenant, an operator, an application key): they
        # would become a new tenant's owner without agreeing to it. The tenant's own owner adds them later.
        raise ProviderRefusal(409, "That address cannot be this tenant's first administrator. Use an address with no Hawk AI account; the tenant's owner can add others later.")
    activation_service.assert_may_add_tenant(db)
    tenant = Tenant(name=name, slug=slug, is_active=True, platform_mode=mode, provider_access="always", created_by_provider=True)
    db.add(tenant)
    db.flush()
    temporary = generate_password()
    admin = User(email=email, full_name=admin_name, hashed_password=get_password_hash(temporary), is_active=True, must_change_password=True)
    db.add(admin)
    db.flush()
    activation_service.assert_may_add_member(db, tenant.id)
    db.add(UserTenantRole(user_id=admin.id, tenant_id=tenant.id, role="owner"))
    db.flush()
    audit(db, tenant_id=tenant.id, operator_id=operator.id, action="provider.tenant.created", resource_type="tenant", resource_id=tenant.id, payload={"name": name, "slug": slug, "protectionMode": mode, "adminEmail": email})
    return Created(tenant=tenant, admin=admin, temporary_password=temporary)


def set_active(db: Session, *, operator: User, tenant_id: str, active: bool) -> Tenant:
    from app.services import activation_service

    tenant = db.get(Tenant, str(tenant_id or ""))
    if tenant is None:
        raise ProviderRefusal(404, "Tenant not found.")
    if tenant.id == installation_tenant_id(db):
        raise ProviderRefusal(400, "The server's own tenant cannot be suspended.")
    if bool(tenant.is_active) == active:
        return tenant
    if active:
        activation_service.assert_may_add_tenant(db)
    tenant.is_active = active
    if not active:
        end_all_for_tenant(db, tenant_id=tenant.id, reason="suspended", by=None)
    audit(db, tenant_id=tenant.id, operator_id=operator.id, action="provider.tenant.reactivated" if active else "provider.tenant.suspended", resource_type="tenant", resource_id=tenant.id, payload={"active": active})
    return tenant


PROVIDER_ACTIONS_PREFIX = "provider."


def provider_audit(db: Session, *, limit: int = 100, before: str | None = None) -> list[dict[str, Any]]:
    from app.db.models.audit import AuditLog

    query = select(AuditLog).where(AuditLog.tenant_id.is_(None), AuditLog.action.like(f"{PROVIDER_ACTIONS_PREFIX}%"))
    if before:
        query = query.where(AuditLog.created_at < before)
    rows = db.scalars(query.order_by(AuditLog.created_at.desc()).limit(max(1, min(limit, 500))))
    actors: dict[str, str] = {}
    out = []
    for row in rows:
        if row.actor_user_id and row.actor_user_id not in actors:
            person = db.get(User, row.actor_user_id)
            actors[row.actor_user_id] = person.email if person else ""
        payload = row.payload if isinstance(row.payload, dict) else {}
        out.append(
            {
                "id": row.id,
                "at": iso(row.created_at),
                "action": row.action,
                "actor": actors.get(row.actor_user_id or "", ""),
                "actorType": row.actor_type,
                "tenantId": payload.get("tenantId"),
                "resourceType": row.resource_type,
                "resourceId": row.resource_id,
                "route": payload.get("route"),
                "method": payload.get("method"),
                "status": payload.get("status"),
                "outcome": payload.get("outcome"),
                "reason": payload.get("reason") if isinstance(payload.get("reason"), str) else None,
            }
        )
    return out


def record_delegated_request(db: Session, entry: dict[str, Any]) -> None:
    """A request made in a delegated session, once answered: in the tenant's log and the provider's. The route as
    declared (no ids), the method, the status and the names of the fields sent, never their values."""

    audit(
        db,
        tenant_id=str(entry.get("tenant_id") or "") or None,
        operator_id=str(entry.get("user_id") or "") or None,
        action="provider.delegated.request",
        resource_type="route",
        resource_id=f"{entry.get('method', '')} {entry.get('route', '')}"[:128],
        payload={
            "delegationId": entry.get("delegation_id"),
            "method": entry.get("method"),
            "route": entry.get("route"),
            "status": entry.get("status"),
            "fields": list(entry.get("fields") or [])[:40],
            "outcome": "ok" if int(entry.get("status") or 0) < 400 else "refused",
        },
    )


def record_delegated_intent(db: Session, entry: dict[str, Any]) -> None:
    """A change asked for in a delegated session, written before the route runs (HK-00.03.78): if this cannot be
    written, the change is not made (app/core/tenant.py answers 503). The outcome follows once answered."""

    audit(
        db,
        tenant_id=str(entry.get("tenant_id") or "") or None,
        operator_id=str(entry.get("user_id") or "") or None,
        action="provider.delegated.intent",
        resource_type="route",
        resource_id=f"{entry.get('method', '')} {entry.get('route', '')}"[:128],
        payload={
            "delegationId": entry.get("delegation_id"),
            "method": entry.get("method"),
            "route": entry.get("route"),
        },
    )
