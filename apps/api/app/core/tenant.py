from __future__ import annotations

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


def _tenant_context_for_user(*, tenant_id: str | None, db: Session, current_user: User) -> TenantContext:
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing X-Tenant-ID header")

    membership = db.scalar(
        select(UserTenantRole).where(
            UserTenantRole.user_id == current_user.id,
            UserTenantRole.tenant_id == tenant_id,
        )
    )
    if not membership:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User not in tenant")

    tenant = db.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if not tenant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")
    if not tenant.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive")

    from app.services import iam_service

    permissions, floor = iam_service.resolve(db, tenant.id, membership.role)
    return TenantContext(tenant=tenant, role=floor, user=current_user, permissions=permissions, role_key=membership.role, membership=membership)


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

    principal, _row = app_keys.authenticate(
        db, raw_key=raw_key, method=request.method, path=request.url.path, x_tenant_id=tenant_id
    )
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
            "role": context.role_key or "",
        }
    except Exception:  # noqa: BLE001 - never stands in the way of the request
        pass
    return context


def require_stream_tenant(
    request: Request = None,  # type: ignore[assignment]  # FastAPI fills it; direct callers may pass it
    x_tenant_id: str | None = Header(default=None),
    token: str = Depends(oauth2_scheme),
) -> TenantContext:
    with SessionLocal() as db:
        current_user = get_current_user(request=request, token=token, db=db)
        context = _tenant_context_for_user(tenant_id=x_tenant_id, db=db, current_user=current_user)
    return context
