from __future__ import annotations

import logging

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, oauth2_scheme
from app.core.log_config import update_log_context
from app.db.models.user import User, UserTenantRole
from app.db.models.tenant import Tenant
from app.db.session import SessionLocal, get_db


class TenantContext:
    """Who is asking, in which tenant, and what they may do there.

    ``permissions``: what their role holds in this tenant (app/services/iam_service.py). ``role_key``: the role their
    membership carries (a built-in id, or a role someone made). ``role``: the highest built-in role their permissions
    cover, for code that still reasons in role names (for the built-in roles, unchanged: the role itself)."""

    def __init__(
        self,
        tenant: Tenant,
        role: str,
        user: User | None = None,
        *,
        permissions: frozenset[str] | None = None,
        role_key: str | None = None,
        membership: UserTenantRole | None = None,
    ):
        self.tenant = tenant
        self.role = role
        self.user = user
        self.role_key = role_key if role_key is not None else role
        if permissions is None:
            from app.core.permissions import default_permissions

            permissions = default_permissions(role)
        self.permissions = frozenset(permissions)
        self.membership = membership
        #: Set when the request was made with an application key (app/services/gateway_app_key_service.py).
        self.app_key = None
        #: Set when a provider operator works in this tenant through a delegated session (app/services/provider_service.py).
        self.delegation = None


def _tenant_context_for_user(*, tenant_id: str | None, db: Session, current_user: User, allow_delegation: bool = True) -> TenantContext:
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing X-Tenant-ID header")

    membership = db.scalar(
        select(UserTenantRole).where(
            UserTenantRole.user_id == current_user.id,
            UserTenantRole.tenant_id == tenant_id,
        )
    )
    if not membership:
        delegated = _delegated_context(tenant_id=tenant_id, db=db, current_user=current_user) if allow_delegation else None
        if delegated is not None:
            return delegated
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User not in tenant")

    tenant = db.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if not tenant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    if not tenant.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")

    from app.services import iam_service

    permissions, floor = iam_service.resolve(db, tenant.id, membership.role)
    return TenantContext(tenant=tenant, role=floor, user=current_user, permissions=permissions, role_key=membership.role, membership=membership)


#: What a provider operator holds in a tenant through a delegated session: an admin's permissions, never an owner's.
DELEGATED_ROLE = "admin"


#: What a delegated session never does: anything that leaves a way in, or a way out for the tenant's data, after it ends
#: (a password, two-step sign-in or single sign-on reset, the sign-in and join rules, single sign-on and SCIM settings,
#: an application key or a long-lived token, the evidence signing and backup keys, new alert, SIEM or report
#: destinations), and the tenant's own decisions on provider access. (method, route as declared.) Refused with 403
#: before the route runs, and recorded like every request in it. Role grants are limited in app/api/routers/iam.py.
DELEGATION_REFUSED: frozenset[tuple[str, str]] = frozenset(
    {
        ("PUT", "/auth/sign-in-settings"),
        ("DELETE", "/auth/sign-in-settings/people/{user_id}/two-step"),
        ("DELETE", "/auth/sign-in-settings/people/{user_id}/sso-link"),
        ("POST", "/iam/people/{user_id}/reset"),
        ("POST", "/iam/people/{user_id}/two-step-reset"),
        ("PUT", "/sso/settings"),
        ("POST", "/sso/saml/metadata"),
        ("POST", "/sso/scim-tokens"),
        ("POST", "/sso/group-mappings"),
        ("PUT", "/sso/group-mappings/{mapping_id}"),
        ("POST", "/ai-systems/{ai_system_id}/app-keys"),
        ("POST", "/evidence-signing/rotate"),
        # Who may join by themselves, and tokens that outlive the session (an executive MCP token, an agent's token).
        ("PUT", "/iam/join-settings"),
        ("POST", "/mcp/executive/token"),
        ("POST", "/ai-iam/agents/{agent_id}/tokens"),
        # The backup encryption key, never shown to a provider operator.
        ("POST", "/backups/key/show"),
        # Where the tenant's alerts, audit log and reports go: a provider operator never sends them anywhere new.
        ("POST", "/settings/alerts/destinations"),
        ("PATCH", "/settings/alerts/destinations/{destination_id}"),
        ("POST", "/settings/alerts/destinations/{destination_id}/rotate-secret"),
        ("POST", "/settings/siem/streams"),
        ("PATCH", "/settings/siem/streams/{stream_id}"),
        ("POST", "/settings/report-schedules"),
        ("PATCH", "/settings/report-schedules/{schedule_id}"),
        # Deleting where the tenant's alerts, audit log and reports go, or how its identity provider removes leavers:
        # a provider operator never silences the tenant's own outbound trail before working in it.
        ("DELETE", "/settings/alerts/destinations/{destination_id}"),
        ("DELETE", "/settings/siem/streams/{stream_id}"),
        ("DELETE", "/settings/report-schedules/{schedule_id}"),
        ("DELETE", "/sso/scim-tokens/{token_id}"),
        ("DELETE", "/sso/group-mappings/{mapping_id}"),
        # People and roles: a provider operator never adds an account (or lets one in) that would outlast the session,
        # and never edits what a role may do (a harmless role given first, then widened).
        ("POST", "/iam/people"),
        ("POST", "/iam/people/{user_id}/approve"),
        ("PUT", "/iam/roles/{role_id}"),
        ("DELETE", "/iam/roles/{role_id}"),
        # Other routes that hand out a credential that outlives the session: an MCP connection's app key and agent
        # token, enrolment tokens, delegated and purpose capability tokens, workload credentials, prompt reveal rights.
        ("POST", "/ai-systems/{ai_system_id}/mcp-connections"),
        ("POST", "/ai-systems/{ai_system_id}/mcp-connections/{agent_id}/renew"),
        ("POST", "/extension/enrollment-tokens"),
        ("POST", "/ai-iam/delegate"),
        ("POST", "/ai-iam/purpose-sessions"),
        ("POST", "/endpoint-agent/enrollment-authorizations"),
        ("POST", "/endpoint-agent/identities/{endpoint_id}/reenroll-authorizations"),
        ("POST", "/endpoint-agent/msi-enrollment-tokens"),
        ("POST", "/native-controls/integrations/{integration_id}/credentials"),
        ("POST", "/user-visibility/access-grants"),
        ("POST", "/user-visibility/prompts/{action_id}/reveal-grants"),
        ("PUT", "/user-visibility/privacy-settings"),
        # The installation's and the tenant's logs leave the server as a file: never in a delegated session.
        ("GET", "/logs/download"),
        ("PUT", "/settings/provider-access"),
        ("POST", "/settings/provider-access/requests/{delegation_id}/approve"),
        ("POST", "/settings/provider-access/requests/{delegation_id}/deny"),
        ("POST", "/settings/provider-access/sessions/{delegation_id}/end"),
        # Hawk AI Deceive (HK-00.03.82): a provider operator reads decoys and their hits, and changes none of them (a
        # decoy credential is a credential, the allowlist decides who raises no alert).
        ("POST", "/deception/decoys"),
        ("PATCH", "/deception/decoys/{decoy_id}"),
        ("POST", "/deception/decoys/{decoy_id}/retire"),
        ("POST", "/deception/decoys/{decoy_id}/rotate"),
        ("POST", "/deception/decoys/{decoy_id}/placements"),
        ("POST", "/deception/allowlist"),
        ("DELETE", "/deception/allowlist/{entry_id}"),
        ("POST", "/deception/mcp/hits"),
        ("POST", "/deception/mcp/canaries"),
    }
)
DELEGATION_REFUSED_MESSAGE = "A provider operator cannot do this in a customer tenant. Ask the tenant's own owners or admins."


def _refuse_in_delegation(request: Request | None) -> None:
    route = getattr((request.scope if request is not None else {}).get("route"), "path", "") if request is not None else ""
    method = request.method.upper() if request is not None else ""
    if (method, route) in DELEGATION_REFUSED:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=DELEGATION_REFUSED_MESSAGE)


def _delegated_context(*, tenant_id: str, db: Session, current_user: User) -> TenantContext | None:
    """A provider operator's delegated session in this tenant (HK-00.03.78), checked on every request against its row:
    this operator, this tenant, active, not past its end, the tenant active and its provider access not "never". The
    browser chooses nothing but the tenant it asks for, and gets the same 403 as anyone else when there is no session."""

    if not getattr(current_user, "is_provider_operator", False):
        return None
    tenant = db.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None or not tenant.is_active:
        return None
    from app.services import iam_service, provider_service

    delegation = provider_service.delegated_session(db, user=current_user, tenant=tenant)
    if delegation is None:
        return None
    permissions, floor = iam_service.resolve(db, tenant.id, DELEGATED_ROLE)
    context = TenantContext(tenant=tenant, role=floor, user=current_user, permissions=permissions, role_key=DELEGATED_ROLE, membership=None)
    context.delegation = delegation
    return context


async def _tenant_credential(request: Request) -> str | None:
    """The person's access token, or None when the request carries an application key instead (checked in
    require_tenant)."""

    from app.services.gateway_app_key_service import credential_from_request

    if credential_from_request(request):
        return None
    return await oauth2_scheme(request)


def _tenant_context_for_app_key(*, request: Request, raw_key: str, tenant_id: str | None, db: Session) -> TenantContext:
    """The context of a call made with an application key: its tenant, the key's AI system binding, the key's own
    service principal as the user (never the person who made the key), and no permission but gateway.operate. Refused
    outside the gateway's call routes, and once the key or its principal is no longer active."""

    from app.services import gateway_app_key_service as app_keys

    try:
        principal, _row = app_keys.authenticate(
            db, raw_key=raw_key, method=request.method, path=request.url.path, x_tenant_id=tenant_id
        )
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        if detail.get("code") == "invalid_app_key":
            # A decoy application key (Hawk AI Deceive) is refused exactly like any unknown key; its use is recorded
            # in the background (app/services/deception_service.py).
            from app.services import deception_service

            deception_service.note_credential_attempt(db, kind="gateway_app_key", raw_secret=raw_key, channel="gateway_app_key")
        raise
    tenant = db.scalar(select(Tenant).where(Tenant.id == principal.tenant_id))
    if not tenant or not tenant.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")
    service_user = db.scalar(
        select(User).where(User.id == principal.service_user_id, User.is_active.is_(True), User.is_service_account.is_(True))
    )
    if service_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "app_key_without_principal", "message": "This application key has no active service identity."},
        )
    context = TenantContext(
        tenant=tenant,
        role="operator",
        user=service_user,
        permissions=app_keys.APP_KEY_PERMISSIONS,
        role_key="app_key",
        membership=None,
    )
    context.app_key = principal
    return context


def require_tenant(
    request: Request,
    x_tenant_id: str | None = Header(default=None),
    db: Session = Depends(get_db),
    token: str | None = Depends(_tenant_credential),
) -> TenantContext:
    from app.services.gateway_app_key_service import credential_from_request
    from app.services import extension_device_service

    # A browser extension's device credential (silent rollout): the extension's own routes only, deployments.view only.
    device_credential = extension_device_service.credential_from_request(request)
    if device_credential:
        context = extension_device_service.tenant_context(db, request=request, raw=device_credential, x_tenant_id=x_tenant_id)
        update_log_context(tenant_id=context.tenant.id, user_id=context.user.id if context.user else None)
        return context

    app_key = credential_from_request(request)
    if app_key:
        context = _tenant_context_for_app_key(request=request, raw_key=app_key, tenant_id=x_tenant_id, db=db)
        update_log_context(tenant_id=context.tenant.id, user_id=context.user.id if context.user else None)
        try:
            request.state.activity_actor = {
                "tenant_id": context.tenant.id,
                "user_id": context.user.id if context.user else "",
                "user": context.app_key.actor,
                "name": context.app_key.name,
                "role": "app_key",
            }
        except Exception:  # noqa: BLE001 - never stands in the way of the request
            pass
        return context
    current_user = get_current_user(request=request, token=token, db=db)
    context = _tenant_context_for_user(tenant_id=x_tenant_id, db=db, current_user=current_user)
    # The tenant, on every log line of this request from now on (app/core/log_config.py).
    update_log_context(tenant_id=context.tenant.id, user_id=current_user.id)
    # Who made this request, for the user activity log (app/services/user_activity.py), read once it is answered.
    try:
        request.state.activity_actor = {
            "tenant_id": context.tenant.id,
            "user_id": current_user.id,
            "user": current_user.email or "",
            "name": current_user.full_name or "",
            "role": "provider_operator" if context.delegation is not None else (context.role_key or ""),
        }
        if context.delegation is not None:
            # Every request of a delegated session is also written to the tenant's and the provider's audit log (app/main.py).
            request.state.activity_actor["delegation_id"] = context.delegation.id
    except Exception:  # noqa: BLE001 - never stands in the way of the request
        pass
    if context.delegation is not None:
        _refuse_in_delegation(request)
        _record_delegated_intent(request, context, current_user)
    return context


_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _record_delegated_intent(request: Request | None, context: TenantContext, current_user: User) -> None:
    """A change in a delegated session is written to both audit logs before the route runs: when that write fails,
    the change is refused (503) rather than made without a trace. Reads are recorded once answered (app/main.py)."""

    if request is None or request.method.upper() not in _WRITE_METHODS:
        return
    from app.services import provider_service, user_activity

    entry = {
        "tenant_id": context.tenant.id,
        "user_id": current_user.id,
        "delegation_id": context.delegation.id,
        "method": request.method.upper(),
        "route": getattr(request.scope.get("route"), "path", "") or "",
    }
    try:
        with user_activity.session_factory() as audit_db:
            provider_service.record_delegated_intent(audit_db, entry)
            audit_db.commit()
    except Exception:  # any failure to write the trail refuses the change
        logging.getLogger("app.provider").warning("A delegated change was refused: the audit log could not be written.", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The audit log could not be written, so this change was not made. Try again in a moment.",
        ) from None


def require_stream_tenant(
    request: Request = None,  # type: ignore[assignment]  # FastAPI fills it; direct callers may pass it
    x_tenant_id: str | None = Header(default=None),
    token: str = Depends(oauth2_scheme),
) -> TenantContext:
    with SessionLocal() as db:
        current_user = get_current_user(request=request, token=token, db=db)
        # Not through a delegated session: its requests are recorded once answered, which a stream never is.
        context = _tenant_context_for_user(tenant_id=x_tenant_id, db=db, current_user=current_user, allow_delegation=False)
    return context
