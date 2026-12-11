"""SAML sign-in, SCIM tokens, identity-provider group mappings and enforced single sign-on, per tenant.

Before signing in (app/services/saml_service.py):
- GET  /auth/saml/{workspace}/metadata   this service provider's SAML metadata, for the identity provider
- GET  /auth/saml/{workspace}/start      the identity provider's address to go to (SP-initiated), and a browser cookie
- POST /auth/saml/{workspace}/acs        the identity provider's answer (HTTP-POST binding)
- POST /auth/saml/complete               the console trades the one-minute ticket for its sign-in (cookies)

An owner or admin (security.sso), for their tenant (Settings → Single sign-on, Settings → Provisioning (SCIM)):
- GET/PUT /sso/settings                  SAML, just-in-time accounts, email domains, enforcing single sign-on
- POST /sso/saml/metadata                import the identity provider's metadata (https address or XML)
- POST /sso/saml/test, GET /sso/saml/test-result/{key}   "Test sign-in": a real round trip that signs nobody in
- POST /sso/scim-tokens, DELETE /sso/scim-tokens/{id}    provisioning tokens (shown once)
- POST /sso/group-mappings, PUT/DELETE /sso/group-mappings/{id}

Every change is in the audit log; never a certificate's key, a token or an assertion.
"""

from __future__ import annotations

import logging
import re
from typing import Annotated, Any

from fastapi import APIRouter, Body, Cookie, Depends, Form, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.routers.auth import LoginResponse
from app.core import session_cookies
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.iam import IamTeam
from app.db.models.sso import IdpGroupMapping, ScimGroup, ScimIdentity, ScimToken, TenantSso
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import get_db
from app.services import account_security, iam_service, idp_groups, refusal_audit, saml_service, scim_service
from app.services.audit_service import write_audit_log
from app.services.auth_service import issue_tokens
from app.services.saml_service import SamlError

router = APIRouter(tags=["sso"])
logger = logging.getLogger(__name__)

AdminContext = Annotated[TenantContext, Depends(require_permission("security.sso"))]


def _no_store(content: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=content, headers={"Cache-Control": "no-store"})


def _refused(status_code: int, message: str) -> JSONResponse:
    return _no_store({"detail": message}, status_code)


def _tenant(db: Session, workspace: str) -> Tenant | None:
    slug = str(workspace or "").strip()[:100]
    return db.scalar(select(Tenant).where(Tenant.slug == slug, Tenant.is_active.is_(True))) if slug else None


# ---------------------------------------------------------------------------------------------------------------------
# Signing in with SAML
# ---------------------------------------------------------------------------------------------------------------------


@router.get("/auth/saml/{workspace}/metadata")
def saml_metadata(workspace: str, db: Session = Depends(get_db)):
    tenant = _tenant(db, workspace)
    if tenant is None:
        return _refused(404, "No such workspace.")
    return Response(content=saml_service.sp_metadata(tenant), media_type="application/samlmetadata+xml", headers={"Cache-Control": "no-store"})


def _state_cookie(response: Response, browser: str) -> None:
    # The identity provider posts its answer from another site: only a SameSite=None cookie comes back with it.
    response.set_cookie(saml_service.STATE_COOKIE, browser, max_age=saml_service.REQUEST_TTL_SECONDS, secure=True, httponly=True, samesite="none", path="/")


@router.get("/auth/saml/{workspace}/start")
def saml_start(workspace: str, response: Response, db: Session = Depends(get_db)):
    tenant = _tenant(db, workspace)
    if tenant is None:
        return _refused(404, "Single sign-on is not set up for this workspace.")
    try:
        started = saml_service.start(db, tenant)
        db.commit()
    except SamlError as exc:
        db.rollback()
        return _refused(400 if exc.code != "off" else 404, "Single sign-on is not set up for this workspace.")
    _state_cookie(response, started.browser)
    response.headers["Cache-Control"] = "no-store"
    return {"authorization_url": started.url}


def _login_page() -> str:
    from app.core.config import settings

    base = (settings.oidc_frontend_url or "").split("#", 1)[0]
    if base.endswith("/oidc/callback"):
        return base.rsplit("/oidc/callback", 1)[0]
    return f"{saml_service.console_base()}/login"


def _callback_page() -> str:
    from app.core.config import settings

    base = (settings.oidc_frontend_url or "").split("#", 1)[0]
    return base or f"{saml_service.console_base()}/login/oidc/callback"


def _redirect(url: str) -> RedirectResponse:
    answer = RedirectResponse(url=url, status_code=303)
    answer.headers["Cache-Control"] = "no-store"
    answer.headers["Referrer-Policy"] = "no-referrer"
    return answer


def _saml_refused(db: Session, tenant: Tenant | None, exc: SamlError) -> RedirectResponse:
    db.rollback()
    try:
        if refusal_audit.may_list(db, "sign_in", f"saml {tenant.slug if tenant else ''}"):
            write_audit_log(
                db,
                tenant_id=tenant.id if tenant else None,
                actor_user_id=None,
                actor_type="system",
                action="auth.sso.refused",
                resource_type="single-sign-on",
                resource_id=f"saml:{tenant.slug}" if tenant else "saml",
                payload={"reason": f"SAML sign-in refused ({exc.code}): {exc}."},
            )
        db.commit()
    except Exception:  # noqa: BLE001 - the refusal is still answered
        db.rollback()
    logger.warning("[single sign-on] SAML sign-in refused (%s): %s.", exc.code, exc, extra={"reason_code": exc.code})
    answer = _redirect(f"{_login_page()}#sso={re.sub(r'[^a-z]', '', exc.code)[:20] or 'token'}")
    answer.delete_cookie(saml_service.STATE_COOKIE, path="/")
    return answer


def _test_redirect(db: Session, tenant: Tenant, result: dict[str, Any]) -> RedirectResponse:
    key = saml_service.keep_test_result(db, tenant.id, result)
    db.commit()
    answer = _redirect(f"{saml_service.console_base()}/settings/sso#samltest={key}")
    answer.delete_cookie(saml_service.STATE_COOKIE, path="/")
    return answer


@router.post("/auth/saml/{workspace}/acs")
def saml_acs(
    workspace: str,
    request: Request,
    SAMLResponse: str = Form(default="", max_length=800_000),  # noqa: N803 - the SAML binding's field name
    RelayState: str = Form(default="", max_length=200),  # noqa: N803
    browser: str | None = Cookie(default=None, alias=saml_service.STATE_COOKIE),
    db: Session = Depends(get_db),
):
    tenant = _tenant(db, workspace)
    if account_security.too_many_sign_ins(request):
        return _saml_refused(db, tenant, SamlError("too many sign-in attempts from this address", "busy"))
    if tenant is None:
        return _saml_refused(db, None, SamlError("no such workspace", "setup"))
    try:
        found = saml_service.read_response(db, tenant, SAMLResponse, browser=browser)
        # The request id and the assertion id are used up whatever happens next.
        db.commit()
    except SamlError as exc:
        if getattr(exc, "test", False):
            db.rollback()
            return _test_redirect(db, tenant, {"ok": False, "step": "assertion", "error": str(exc), "code": exc.code})
        return _saml_refused(db, tenant, exc)

    if found.test:
        result: dict[str, Any] = {"ok": False, "step": "person", "email": found.email, "name": found.name, "nameId": found.name_id, "groups": found.groups, "attributes": found.attribute_names}
        try:
            user, sentence = saml_service.resolve_user(db, tenant, found, dry_run=True)
            keys = {idp_groups.key_of(g) for g in found.groups}
            result["mappings"] = [{"group": m.idp_group, "teamId": m.team_id, "role": m.role} for m in idp_groups.mappings(db, tenant.id) if m.group_key in keys]
            result.update(ok=True, step="done", sentence=sentence)
            row = db.get(TenantSso, tenant.id)
            if row is not None:
                row.tested_at = saml_service.utcnow()
            write_audit_log(db, tenant_id=tenant.id, actor_user_id=found.actor or None, actor_type="human", action="sso.saml.tested", resource_type="single-sign-on", resource_id=f"saml:{tenant.slug}", payload={"reason": f"Tested SAML sign-in: {sentence}"})
        except SamlError as exc:
            result.update(error=str(exc), code=exc.code)
        return _test_redirect(db, tenant, result)

    try:
        user, _ = saml_service.resolve_user(db, tenant, found)
        ticket, ticket_browser = saml_service.issue_ticket(db, tenant, user)
        write_audit_log(db, tenant_id=tenant.id, actor_user_id=user.id, actor_type="human", action="auth.sign_in", resource_type="user", resource_id=user.id, payload={"reason": f"{user.email} signed in with SAML single sign-on{' (started at the identity provider)' if found.unsolicited else ''}.", "ip": account_security.client_ip(request)})
        db.commit()
    except SamlError as exc:
        return _saml_refused(db, tenant, exc)
    answer = _redirect(f"{_callback_page()}#ticket={ticket}&via=saml")
    answer.delete_cookie(saml_service.STATE_COOKIE, path="/")
    answer.set_cookie(saml_service.TICKET_COOKIE, ticket_browser, max_age=saml_service.TICKET_TTL_SECONDS, secure=True, httponly=True, samesite="lax", path="/")
    return answer


class TicketRequest(BaseModel):
    ticket: str


@router.post("/auth/saml/complete", response_model=LoginResponse)
def saml_complete(payload: TicketRequest, request: Request, response: Response, db: Session = Depends(get_db), browser: str | None = Cookie(default=None, alias=saml_service.TICKET_COOKIE)):
    request.state.cookie_session = True
    try:
        user, membership, tenant = saml_service.take_ticket(db, payload.ticket[:200], browser)
    except SamlError:
        db.rollback()
        return _refused(401, "Sign in could not be completed.")
    tokens = issue_tokens(db, user=user, tenant_id=tenant.id, role=membership.role)
    tenants = []
    for row in db.scalars(select(UserTenantRole).where(UserTenantRole.user_id == user.id)):
        item = db.get(Tenant, row.tenant_id)
        if item is not None and item.is_active:
            tenants.append({"id": item.id, "name": item.name, "role": row.role})
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    response.delete_cookie(saml_service.TICKET_COOKIE, path="/")
    body = {**tokens, "user": {"id": user.id, "email": user.email, "full_name": user.full_name}, "tenants": tenants, "selected_tenant_id": tenant.id}
    return LoginResponse(**session_cookies.deliver(request, response, body))


# ---------------------------------------------------------------------------------------------------------------------
# Settings → Single sign-on (per tenant)
# ---------------------------------------------------------------------------------------------------------------------


def _row(db: Session, tenant_id: str) -> TenantSso:
    row = db.get(TenantSso, tenant_id)
    if row is None:
        row = TenantSso(tenant_id=tenant_id, idp_certificates=[], domains=[])
        db.add(row)
        db.flush()
    return row


def _audit(db: Session, ctx: TenantContext, action: str, reason: str, **details: Any) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=action,
        resource_type="single-sign-on",
        resource_id=ctx.tenant.id,
        payload={"reason": reason, **{k: v for k, v in details.items() if v is not None}},
    )


def _jit_roles(db: Session, tenant_id: str) -> list[dict[str, str]]:
    return [{"id": r.key, "name": r.name} for r in iam_service.roles(db, tenant_id) if r.key not in ("owner", "admin")]


def _oidc_rows(tenant: Tenant) -> list[dict[str, str]]:
    from app.core.config import settings
    from app.services import oidc_auth_service

    if not settings.company_sso_enabled:
        return []
    try:
        return [{"key": p.key, "label": p.display_name, "issuer": p.issuer} for p in oidc_auth_service.providers(workspace_slug=tenant.slug)]
    except oidc_auth_service.OIDCError:
        return []


def _owners(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    rows = db.execute(select(User, UserTenantRole).join(UserTenantRole, UserTenantRole.user_id == User.id).where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.role == "owner", User.is_active.is_(True))).all()
    return [{"id": u.id, "email": u.email, "name": u.full_name or u.email, "hasPassword": bool(u.hashed_password) and not u.hashed_password.startswith("!")} for u, _ in rows]


def _known_groups(db: Session, tenant_id: str) -> list[str]:
    names = [g.display_name for g in db.scalars(select(ScimGroup).where(ScimGroup.tenant_id == tenant_id).order_by(ScimGroup.display_name))]
    for identity in db.scalars(select(ScimIdentity).where(ScimIdentity.tenant_id == tenant_id)):
        names.extend(str(g) for g in (identity.sso_groups or []))
    return idp_groups.clean_groups(names)[:500]


def _mapping_view(m: IdpGroupMapping, teams: list[IamTeam]) -> dict[str, Any]:
    return {"id": m.id, "group": m.idp_group, "teamId": m.team_id, "team": iam_service.path_text(teams, m.team_id) if m.team_id else "", "role": m.role, "priority": m.priority, "createdBy": m.created_by}


def settings_view(db: Session, tenant: Tenant) -> dict[str, Any]:
    row = _row(db, tenant.id)
    teams = iam_service.teams(db, tenant.id)
    certificates = []
    for pem in row.idp_certificates or []:
        try:
            certificates.append(saml_service.certificate_view(pem))
        except ValueError:
            certificates.append({"subject": "(unreadable)", "notAfter": "", "sha256": "", "expired": True})
    oidc = _oidc_rows(tenant)
    tokens = db.scalars(select(ScimToken).where(ScimToken.tenant_id == tenant.id).order_by(ScimToken.created_at.desc()))
    return {
        "workspace": tenant.slug,
        "saml": {
            "enabled": bool(row.saml_enabled),
            "ready": saml_service.ready(row),
            "idpEntityId": row.idp_entity_id,
            "idpSsoUrl": row.idp_sso_url,
            "certificates": certificates,
            "metadataUrl": row.metadata_url,
            "signatureMode": row.signature_mode,
            "signatureModes": list(saml_service.SIGNATURE_MODES),
            "allowIdpInitiated": bool(row.allow_idp_initiated),
            "attributes": {"email": row.attr_email, "name": row.attr_name, "groups": row.attr_groups},
            "testedAt": row.tested_at.isoformat() if row.tested_at else None,
        },
        "sp": {"entityId": saml_service.sp_entity_id(tenant), "acsUrl": saml_service.acs_url(tenant), "metadataUrl": saml_service.sp_entity_id(tenant), "nameIdFormat": saml_service.EMAIL_FORMAT},
        "jit": {"enabled": bool(row.jit_enabled), "role": row.jit_role, "roles": _jit_roles(db, tenant.id)},
        "domains": list(row.domains or []),
        "enforce": {"on": bool(row.enforce_sso), "breakGlassUserId": row.break_glass_user_id, "owners": _owners(db, tenant.id), "basis": _enforce_basis(row, oidc)},
        "oidc": oidc,
        "scim": {"baseUrl": f"{saml_service.api_base()}/scim/v2", "tokens": [scim_service.token_view(t) for t in tokens]},
        "mappings": [_mapping_view(m, teams) for m in idp_groups.mappings(db, tenant.id)],
        "teams": [{"id": t.id, "name": t.name, "path": iam_service.path_text(teams, t.id)} for t in teams],
        "roles": [{"id": r.key, "name": r.name} for r in iam_service.roles(db, tenant.id) if r.key != "owner"],
        "groups": _known_groups(db, tenant.id),
    }


def _enforce_basis(row: TenantSso, oidc: list[dict[str, str]]) -> str:
    """What single sign-on enforcement would rely on: "saml" (on and tested), "oidc", or "" (nothing yet)."""

    if saml_service.ready(row) and row.tested_at is not None:
        return "saml"
    if oidc:
        return "oidc"
    return ""


@router.get("/sso/settings")
def get_settings(ctx: AdminContext, db: Session = Depends(get_db)):
    view = settings_view(db, ctx.tenant)
    db.commit()
    return _no_store(view)


class Problem(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise Problem(400, f"{name} must be true or false.")
    return value


def _text(value: Any, limit: int) -> str:
    return "".join(ch for ch in str(value or "") if ch.isprintable()).strip()[:limit]


@router.put("/sso/settings")
def put_settings(ctx: AdminContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body or {}
    row = _row(db, ctx.tenant.id)
    changed: list[str] = []
    try:
        saml = body.get("saml")
        if isinstance(saml, dict):
            identity_changed = False
            if "idpEntityId" in saml:
                value = _text(saml.get("idpEntityId"), 512)
                identity_changed |= value != row.idp_entity_id
                row.idp_entity_id = value
            if "idpSsoUrl" in saml:
                value = _text(saml.get("idpSsoUrl"), 1024)
                if value:
                    try:
                        saml_service.check_sso_url(value)
                    except SamlError as exc:
                        raise Problem(400, "The identity provider's sign-in address must be an https address.") from exc
                identity_changed |= value != row.idp_sso_url
                row.idp_sso_url = value
            if "certificates" in saml:
                items = saml.get("certificates")
                if not isinstance(items, list) or len(items) > 4:
                    raise Problem(400, "Give one to four signing certificates.")
                try:
                    pems = [saml_service.clean_certificate(str(c)) for c in items if str(c or "").strip()]
                except SamlError as exc:
                    raise Problem(400, "A signing certificate cannot be read: paste it in PEM form (BEGIN CERTIFICATE).") from exc
                identity_changed |= pems != list(row.idp_certificates or [])
                row.idp_certificates = pems
            if "signatureMode" in saml:
                if saml.get("signatureMode") not in saml_service.SIGNATURE_MODES:
                    raise Problem(400, "What must be signed is the assertion, the response, or both.")
                row.signature_mode = str(saml["signatureMode"])
            if "allowIdpInitiated" in saml:
                row.allow_idp_initiated = _bool(saml.get("allowIdpInitiated"), "allowIdpInitiated")
            attributes = saml.get("attributes")
            if isinstance(attributes, dict):
                row.attr_email = _text(attributes.get("email", row.attr_email), 256)
                row.attr_name = _text(attributes.get("name", row.attr_name), 256)
                row.attr_groups = _text(attributes.get("groups", row.attr_groups), 256)
            if identity_changed:
                # Another identity provider (or certificate) is tested again before it is relied on.
                row.tested_at = None
                changed.append("identity provider")
            if "enabled" in saml:
                enabled = _bool(saml.get("enabled"), "enabled")
                if enabled and not (row.idp_entity_id and row.idp_sso_url and row.idp_certificates):
                    raise Problem(400, "Set the identity provider's entity id, sign-in address and signing certificate first (or import its metadata).")
                row.saml_enabled = enabled
            changed.append("saml")
        jit = body.get("jit")
        if isinstance(jit, dict):
            if "role" in jit:
                role = str(jit.get("role") or "")
                if role in ("owner", "admin") or iam_service.role(db, ctx.tenant.id, role) is None:
                    raise Problem(400, "People added at their first sign-in get a role below Admin.")
                row.jit_role = role
            if "enabled" in jit:
                row.jit_enabled = _bool(jit.get("enabled"), "jit.enabled")
            changed.append("just-in-time accounts")
        if "domains" in body:
            try:
                row.domains = account_security.clean_domains(body.get("domains"))
            except ValueError as exc:
                raise Problem(400, str(exc)) from exc
            changed.append("email domains")
        enforce = body.get("enforce")
        if isinstance(enforce, dict):
            if "breakGlassUserId" in enforce:
                wanted = str(enforce.get("breakGlassUserId") or "") or None
                if wanted is not None:
                    owner = next((o for o in _owners(db, ctx.tenant.id) if o["id"] == wanted), None)
                    if owner is None:
                        raise Problem(400, "The break-glass account must be an active Owner of this workspace.")
                    if not owner["hasPassword"]:
                        raise Problem(400, "The break-glass account must have a password of its own.")
                row.break_glass_user_id = wanted
            if "on" in enforce:
                on = _bool(enforce.get("on"), "enforce.on")
                if on:
                    if not row.break_glass_user_id:
                        raise Problem(400, "Choose the break-glass Owner first: the one account that may still sign in with a password.")
                    if not _enforce_basis(row, _oidc_rows(ctx.tenant)):
                        raise Problem(400, "Single sign-on must work first: turn SAML on and run Test sign-in (or set up OpenID Connect for this workspace).")
                row.enforce_sso = on
            if row.enforce_sso and not row.break_glass_user_id:
                raise Problem(400, "While single sign-on is enforced, a break-glass Owner is required.")
            changed.append("enforcement")
        row.updated_by = ctx.user.email if ctx.user else ""
        db.flush()
        if changed:
            fingerprints = []
            for pem in row.idp_certificates or []:
                try:
                    fingerprints.append(saml_service.certificate_view(pem)["sha256"])
                except ValueError:
                    pass
            _audit(
                db,
                ctx,
                "sso.settings.changed",
                f"Changed single sign-on: {', '.join(dict.fromkeys(changed))}.",
                saml={"enabled": row.saml_enabled, "entityId": row.idp_entity_id, "ssoUrl": row.idp_sso_url, "certificates": fingerprints, "signatureMode": row.signature_mode, "idpInitiated": row.allow_idp_initiated},
                jit={"enabled": row.jit_enabled, "role": row.jit_role},
                domains=list(row.domains or []),
                enforce={"on": row.enforce_sso, "breakGlassUserId": row.break_glass_user_id},
            )
        view = settings_view(db, ctx.tenant)
        db.commit()
    except Problem as problem:
        db.rollback()
        return _refused(problem.status_code, problem.message)
    return _no_store(view)


@router.post("/sso/saml/metadata")
def import_metadata(ctx: AdminContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body or {}
    url = _text(body.get("url"), 1024)
    xml = str(body.get("xml") or "")
    try:
        if url:
            data = saml_service.fetch_metadata(url)
        elif xml.strip():
            data = xml.strip().encode("utf-8")
        else:
            return _refused(400, "Give the metadata's https address, or paste its XML.")
        found = saml_service.parse_idp_metadata(data)
    except SamlError as exc:
        db.rollback()
        return _refused(400, f"The metadata could not be used: {exc}.")
    row = _row(db, ctx.tenant.id)
    row.idp_entity_id = found["entityId"]
    row.idp_sso_url = found["ssoUrl"]
    row.idp_certificates = found["certificates"]
    row.metadata_url = url
    row.tested_at = None
    row.updated_by = ctx.user.email if ctx.user else ""
    db.flush()
    _audit(db, ctx, "sso.saml.metadata_imported", f"Imported the SAML identity provider's metadata ({found['entityId'][:120]}).", entityId=found["entityId"], ssoUrl=found["ssoUrl"], certificates=[saml_service.certificate_view(p)["sha256"] for p in found["certificates"]], fromUrl=url or None)
    view = settings_view(db, ctx.tenant)
    db.commit()
    return _no_store(view)


@router.post("/sso/saml/test")
def test_start(ctx: AdminContext, response: Response, db: Session = Depends(get_db)):
    try:
        started = saml_service.start(db, ctx.tenant, test=True, actor_user_id=ctx.user.id if ctx.user else None)
        db.commit()
    except SamlError as exc:
        db.rollback()
        return _refused(400, f"Test sign-in cannot start: {exc}.")
    _state_cookie(response, started.browser)
    response.headers["Cache-Control"] = "no-store"
    return {"authorization_url": started.url}


@router.get("/sso/saml/test-result/{key}")
def test_result(key: str, ctx: AdminContext, db: Session = Depends(get_db)):
    result = saml_service.take_test_result(db, ctx.tenant.id, key[:200])
    db.commit()
    if result is None:
        return _refused(404, "That test result is gone: results are kept ten minutes and shown once.")
    return _no_store(result)


# --- SCIM tokens ------------------------------------------------------------------------------------------------------


@router.post("/sso/scim-tokens")
def create_scim_token(ctx: AdminContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body or {}
    live = [t for t in db.scalars(select(ScimToken).where(ScimToken.tenant_id == ctx.tenant.id, ScimToken.revoked_at.is_(None)))]
    if len(live) >= 10:
        return _refused(409, "A workspace has at most ten provisioning tokens: revoke one first.")
    row, value = scim_service.create_token(db, ctx.tenant.id, name=_text(body.get("name"), 120) or "SCIM", actor_email=ctx.user.email if ctx.user else "", actor_user_id=ctx.user.id if ctx.user else None)
    view = scim_service.token_view(row)
    db.commit()
    # The token itself is in this answer only: it is kept as a hash.
    return _no_store({"token": value, "row": view, "baseUrl": f"{saml_service.api_base()}/scim/v2"})


@router.delete("/sso/scim-tokens/{token_id}")
def revoke_scim_token(token_id: str, ctx: AdminContext, db: Session = Depends(get_db)):
    row = scim_service.revoke_token(db, ctx.tenant.id, token_id[:36], actor_user_id=ctx.user.id if ctx.user else None)
    if row is None:
        db.rollback()
        return _refused(404, "No such token.")
    view = scim_service.token_view(row)
    db.commit()
    return _no_store({"row": view})


# --- Group mappings ---------------------------------------------------------------------------------------------------


def _mapping_fields(db: Session, ctx: TenantContext, body: dict[str, Any], mapping: IdpGroupMapping) -> None:
    if "group" in body or not mapping.idp_group:
        group = _text(body.get("group"), 255)
        if not group:
            raise Problem(400, "Name the identity provider's group (its name, or its id for Entra ID).")
        key = idp_groups.key_of(group)
        clash = db.scalar(select(IdpGroupMapping.id).where(IdpGroupMapping.tenant_id == ctx.tenant.id, IdpGroupMapping.group_key == key, IdpGroupMapping.id != (mapping.id or "")))
        if clash is not None:
            raise Problem(409, "That group is already mapped.")
        mapping.idp_group = group
        mapping.group_key = key
    if "teamId" in body:
        team_id = str(body.get("teamId") or "") or None
        if team_id and db.scalar(select(IamTeam.id).where(IamTeam.tenant_id == ctx.tenant.id, IamTeam.id == team_id)) is None:
            raise Problem(400, "That team no longer exists.")
        mapping.team_id = team_id
    if "role" in body:
        role_key = str(body.get("role") or "") or None
        if role_key:
            found = iam_service.role(db, ctx.tenant.id, role_key)
            if role_key == "owner" or found is None:
                raise Problem(400, "A group can give any role but Owner.")
            if not iam_service.can_grant(ctx.permissions, ctx.role_key, found):
                raise Problem(403, "You cannot give that role yourself, so a group mapping cannot either.")
        mapping.role = role_key
    if "priority" in body:
        try:
            mapping.priority = max(0, min(10_000, int(body.get("priority"))))
        except (TypeError, ValueError) as exc:
            raise Problem(400, "priority must be a number.") from exc
    if not mapping.team_id and not mapping.role:
        raise Problem(400, "A mapping gives a team, a role, or both.")


def _mappings_answer(db: Session, ctx: TenantContext, action: str, mapping: IdpGroupMapping, verb: str) -> JSONResponse:
    count = idp_groups.reapply_tenant(db, ctx.tenant.id, actor=f"mapping {verb} by {ctx.user.email if ctx.user else 'an admin'}")
    _audit(db, ctx, action, f"{verb.capitalize()} the group mapping {mapping.idp_group[:120]} (team {mapping.team_id or 'none'}, role {mapping.role or 'none'}); {count} person(s) changed.", group=mapping.idp_group, teamId=mapping.team_id, role=mapping.role, priority=mapping.priority)
    teams = iam_service.teams(db, ctx.tenant.id)
    rows = [_mapping_view(m, teams) for m in idp_groups.mappings(db, ctx.tenant.id)]
    db.commit()
    return _no_store({"mappings": rows, "changedPeople": count})


@router.post("/sso/group-mappings")
def create_mapping(ctx: AdminContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body or {}
    mapping = IdpGroupMapping(tenant_id=ctx.tenant.id, idp_group="", group_key="", priority=100, created_by=ctx.user.email if ctx.user else "")
    try:
        _mapping_fields(db, ctx, body, mapping)
    except Problem as problem:
        db.rollback()
        return _refused(problem.status_code, problem.message)
    db.add(mapping)
    db.flush()
    return _mappings_answer(db, ctx, "sso.group_mapping.created", mapping, "added")


@router.put("/sso/group-mappings/{mapping_id}")
def change_mapping(mapping_id: str, ctx: AdminContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    mapping = db.scalar(select(IdpGroupMapping).where(IdpGroupMapping.tenant_id == ctx.tenant.id, IdpGroupMapping.id == mapping_id[:36]))
    if mapping is None:
        return _refused(404, "No such mapping.")
    try:
        _mapping_fields(db, ctx, body or {}, mapping)
    except Problem as problem:
        db.rollback()
        return _refused(problem.status_code, problem.message)
    db.flush()
    return _mappings_answer(db, ctx, "sso.group_mapping.changed", mapping, "changed")


@router.delete("/sso/group-mappings/{mapping_id}")
def delete_mapping(mapping_id: str, ctx: AdminContext, db: Session = Depends(get_db)):
    mapping = db.scalar(select(IdpGroupMapping).where(IdpGroupMapping.tenant_id == ctx.tenant.id, IdpGroupMapping.id == mapping_id[:36]))
    if mapping is None:
        return _refused(404, "No such mapping.")
    if mapping.role and not iam_service.can_grant(ctx.permissions, ctx.role_key, iam_service.role(db, ctx.tenant.id, mapping.role)):
        return _refused(403, "You cannot give that role yourself, so you cannot remove its mapping either.")
    db.delete(mapping)
    db.flush()
    return _mappings_answer(db, ctx, "sso.group_mapping.removed", mapping, "removed")
