"""The provider console (HK-00.03.78, app/services/provider_service.py).

Provider operators only (``users.is_provider_operator``; anyone else gets 404, as for a route that is not there):

- GET  /provider/overview: every tenant with counts only, and the licence's state.
- POST /provider/tenants: a new customer tenant and its first owner (at most 10 an hour per operator).
- POST /provider/tenants/{tenant_id}/suspend and /reactivate (``confirm: true``).
- POST /provider/tenants/{tenant_id}/sessions: ask for a delegated session (reason, minutes).
- GET  /provider/session, POST /provider/session/leave: the operator's session or request, and leaving it.
- GET  /provider/audit: the provider's audit log.

A tenant's owners and admins (settings.manage), never a provider operator in a delegated session:

- GET/PUT /settings/provider-access: always, approval or never, and the requests and sessions.
- POST /settings/provider-access/requests/{delegation_id}/approve, /deny; POST /settings/provider-access/sessions/{delegation_id}/end.

Every change is in the audit log: the tenant's and the provider's.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.config import settings
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.user import User
from app.db.session import get_db
from app.services import provider_service
from app.services.provider_service import ProviderRefusal
from app.services.rate_limit_service import TenantRateLimiter

router = APIRouter(tags=["provider"])
NO_STORE = {"Cache-Control": "no-store"}
_limiter = TenantRateLimiter()
#: Asking for delegated sessions: each one also notifies and is recorded in a customer tenant.
SESSION_REQUESTS_PER_HOUR = 30


def require_provider_operator(user: Annotated[User, Depends(get_current_user)]) -> User:
    if not getattr(user, "is_provider_operator", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    return user


def require_provider_operator_two_step(user: Annotated[User, Depends(require_provider_operator)]) -> User:
    """Creating, suspending and reactivating tenants: like a delegated session, two-step sign-in is required
    (``PROVIDER_REQUIRE_TWO_STEP``, on by default)."""

    if settings.provider_require_two_step and user.mfa_enabled_at is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Turn on two-step sign-in for your account before changing tenants.")
    return user


Operator = Annotated[User, Depends(require_provider_operator)]
OperatorWrite = Annotated[User, Depends(require_provider_operator_two_step)]
TenantAdmin = Annotated[TenantContext, Depends(require_permission("settings.manage"))]


def _ok(content: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status_code, headers=NO_STORE)


def _refused(refusal: ProviderRefusal) -> JSONResponse:
    return JSONResponse(content={"error": refusal.message, "detail": refusal.message}, status_code=refusal.status_code, headers=NO_STORE)


def _body(body: dict[str, Any] | None) -> dict[str, Any]:
    return body if isinstance(body, dict) else {}


# ---- The provider's side ---------------------------------------------------------------------------------------------


@router.get("/provider/overview")
def overview(operator: Operator, db: Session = Depends(get_db)):
    content = provider_service.tenants_overview(db)
    db.commit()
    return _ok(content)


@router.post("/provider/tenants")
def create_tenant(operator: OperatorWrite, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    allowed, retry_after = _limiter.check_and_consume(
        route_key="provider.tenants.create", tenant_id=operator.id, qps_limit=provider_service.CREATE_PER_HOUR, window_seconds=3600.0
    )
    if not allowed:
        response = _ok({"error": "Too many tenants made in the last hour. Try again later."}, 429)
        response.headers["Retry-After"] = str(max(1, int(retry_after + 0.999)))
        return response
    try:
        created = provider_service.create_tenant(db, operator=operator, body=_body(body))
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    return _ok(
        {
            "tenant": {"id": created.tenant.id, "name": created.tenant.name, "slug": created.tenant.slug},
            "admin": {"email": created.admin.email},
            # Shown once, for the operator to hand to the customer's administrator; they must change it at first sign-in.
            "temporaryPassword": created.temporary_password,
        },
        201,
    )


def _set_active(operator: User, tenant_id: str, body: dict[str, Any] | None, db: Session, active: bool) -> JSONResponse:
    if _body(body).get("confirm") is not True:
        return _refused(ProviderRefusal(400, "Confirm the change."))
    try:
        tenant = provider_service.set_active(db, operator=operator, tenant_id=tenant_id, active=active)
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    return _ok({"id": tenant.id, "active": bool(tenant.is_active)})


@router.post("/provider/tenants/{tenant_id}/suspend")
def suspend(tenant_id: str, operator: OperatorWrite, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    return _set_active(operator, tenant_id, body, db, False)


@router.post("/provider/tenants/{tenant_id}/reactivate")
def reactivate(tenant_id: str, operator: OperatorWrite, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    return _set_active(operator, tenant_id, body, db, True)


@router.post("/provider/tenants/{tenant_id}/sessions")
def ask_for_session(tenant_id: str, operator: Operator, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    allowed, retry_after = _limiter.check_and_consume(route_key="provider.sessions.request", tenant_id=operator.id, qps_limit=SESSION_REQUESTS_PER_HOUR, window_seconds=3600.0)
    if not allowed:
        response = _ok({"error": "Too many session requests in the last hour. Try again later."}, 429)
        response.headers["Retry-After"] = str(max(1, int(retry_after + 0.999)))
        return response
    payload = _body(body)
    try:
        row = provider_service.request_session(db, operator=operator, tenant_id=tenant_id, reason=payload.get("reason"), minutes=payload.get("minutes"))
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    return _ok({"session": provider_service.view(db, row)}, 201)


@router.get("/provider/session")
def current_session(operator: Operator, db: Session = Depends(get_db)):
    row = provider_service.current_for_operator(db, operator)
    content = {"session": provider_service.view(db, row)}
    db.commit()
    return _ok(content)


@router.post("/provider/session/leave")
def leave_session(operator: Operator, db: Session = Depends(get_db)):
    row = provider_service.leave(db, operator=operator)
    content = {"session": provider_service.view(db, row)}
    db.commit()
    return _ok(content)


@router.get("/provider/audit")
def provider_audit(operator: Operator, limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    return _ok({"entries": provider_service.provider_audit(db, limit=limit)})


# ---- The tenant's side -----------------------------------------------------------------------------------------------


def _not_delegated(ctx: TenantContext) -> None:
    if ctx.delegation is not None:
        raise ProviderRefusal(403, "Only this tenant's own owners and admins decide on provider access.")


@router.get("/settings/provider-access")
def provider_access(ctx: TenantAdmin, db: Session = Depends(get_db)):
    content = provider_service.tenant_view(db, ctx.tenant)
    content["canChange"] = ctx.delegation is None
    db.commit()
    return _ok(content)


@router.put("/settings/provider-access")
def change_provider_access(ctx: TenantAdmin, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    try:
        _not_delegated(ctx)
        provider_service.set_access(db, tenant=ctx.tenant, mode=_body(body).get("access"), by=ctx.user)
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    content = provider_service.tenant_view(db, ctx.tenant)
    content["canChange"] = True
    return _ok(content)


def _decide(ctx: TenantContext, delegation_id: str, db: Session, approve: bool) -> JSONResponse:
    try:
        _not_delegated(ctx)
        row = provider_service.decide(db, tenant=ctx.tenant, delegation_id=delegation_id, approve=approve, by=ctx.user)
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    return _ok({"session": provider_service.view(db, row)})


@router.post("/settings/provider-access/requests/{delegation_id}/approve")
def approve_request(delegation_id: str, ctx: TenantAdmin, db: Session = Depends(get_db)):
    return _decide(ctx, delegation_id, db, True)


@router.post("/settings/provider-access/requests/{delegation_id}/deny")
def deny_request(delegation_id: str, ctx: TenantAdmin, db: Session = Depends(get_db)):
    return _decide(ctx, delegation_id, db, False)


@router.post("/settings/provider-access/sessions/{delegation_id}/end")
def end_session(delegation_id: str, ctx: TenantAdmin, db: Session = Depends(get_db)):
    try:
        _not_delegated(ctx)
        row = provider_service.end_by_tenant(db, tenant=ctx.tenant, delegation_id=delegation_id, by=ctx.user)
        db.commit()
    except ProviderRefusal as refusal:
        db.rollback()
        return _refused(refusal)
    return _ok({"session": provider_service.view(db, row)})
