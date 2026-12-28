"""The private access gate's routes (app/services/private_gate.py).

- ``GET /private-gate/check``: asked by the front proxy (Caddy ``forward_auth``) before every request. 200 lets the
  request through; otherwise a 302 to the gate page for a page load, or a plain 401.
- ``/private-gate/ui/...``: the gate page an unapproved browser sees (the proxy serves it at ``/__gate/``). No product
  name, no version, not indexed, no script, nothing loaded from elsewhere.
- ``/settings/private-access...``: Settings → Private access, for the installation's administrators (behind the gate
  and Hawk AI's own sign-in).

Every approval, denial, revocation, setup-code use and lockout is written to the audit chain.
"""

from __future__ import annotations

import html
import threading
import time
from collections import defaultdict, deque
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Form, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.installation import require_installation_admin
from app.core.tenant import TenantContext
from app.db.session import SessionLocal, get_db
from app.services import private_gate as gate
from app.services.account_security import client_ip
from app.services.audit_service import write_audit_log

router = APIRouter(tags=["private-access"])
#: Where the gate page's own audit entries and credential checks go (the routes below that are not behind Hawk AI's
#: sign-in have no request-scoped session). Tests point it at their database.
session_factory = SessionLocal
InstallationContext = Annotated[TenantContext, Depends(require_installation_admin("settings.manage"))]

GATE_PATH = "/__gate/"
_PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
}


# ---------------------------------------------------------------------------------------------------------------------
# Rate limits (per network address, per process)
# ---------------------------------------------------------------------------------------------------------------------


class _Window:
    def __init__(self, limit: int, seconds: float) -> None:
        self.limit, self.seconds = limit, seconds
        self.hits: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            hits = self.hits[key]
            while hits and now - hits[0] > self.seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self.hits) > 10_000:
                self.hits = defaultdict(deque, {k: v for k, v in self.hits.items() if v})
            return True


SETUP_ATTEMPTS = _Window(10, 600)
NEW_REQUESTS = _Window(10, 3600)
PAGE_LOADS = _Window(240, 600)
EMAILS = _Window(3, 3600)


def _audit(action: str, *, payload: dict[str, Any], resource_id: str = "private-gate", tenant_id: str | None = None, actor_user_id: str | None = None, db: Session | None = None) -> None:
    owned = db is None
    session = db or session_factory()
    try:
        write_audit_log(
            session,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="user" if actor_user_id else "system",
            action=action,
            resource_type="private_gate",
            resource_id=resource_id,
            payload=payload,
        )
        session.commit()
    except Exception:  # noqa: BLE001 - the audit must not take the gate down; the failure is logged by the chain
        session.rollback()
    finally:
        if owned:
            session.close()


def _set_device_cookie(response: Response, device_id: str, device: dict[str, Any]) -> None:
    expires = float(device.get("expires_at") or (time.time() + gate.DEVICE_LIFETIME_SECONDS))
    response.set_cookie(
        gate.DEVICE_COOKIE,
        gate.device_cookie_value(device_id, expires_at=expires),
        max_age=max(0, int(expires - time.time())),
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def _ua(request: Request) -> str:
    return str(request.headers.get("user-agent") or "")[:300]


# ---------------------------------------------------------------------------------------------------------------------
# The proxy's question
# ---------------------------------------------------------------------------------------------------------------------


def _machine_credential_valid(request: Request, method: str, path: str) -> bool:
    """Whether this API request carries a credential valid here and now (the route checks it again, fully)."""

    from app.core.security import decode_endpoint_access_token, decode_token
    from app.services import extension_device_service, gateway_app_key_service

    scheme, _, value = str(request.headers.get("authorization") or "").strip().partition(" ")
    value = value.strip()
    if scheme.lower() == "dpop" and value:
        try:
            decode_endpoint_access_token(value)
            return True
        except ValueError:
            return False
    device_raw = extension_device_service.credential_from_request(request)
    app_key = gateway_app_key_service.credential_from_request(request)
    if device_raw or app_key:
        with session_factory() as db:
            try:
                if device_raw:
                    extension_device_service.authenticate(db, raw=device_raw, method=method, path=path, x_tenant_id=None)
                else:
                    gateway_app_key_service.authenticate(db, raw_key=app_key or "", method=method, path=path, x_tenant_id=None)
                return True
            except Exception:  # noqa: BLE001 - any refusal: not valid here
                return False
    if scheme.lower() == "bearer" and value and value.count(".") == 2:
        try:
            payload = decode_token(value)
        except ValueError:
            return False
        return payload.get("type") == "access"
    return False


@router.get("/private-gate/check", include_in_schema=False)
def check(request: Request) -> Response:
    if not gate.enabled():
        return PlainTextResponse("ok")
    device = gate.device_from_cookie(request.cookies.get(gate.DEVICE_COOKIE))
    if device:
        gate.touch(str(device["id"]))
        return PlainTextResponse("ok")
    uri = str(request.headers.get("x-forwarded-uri") or "/")
    method = str(request.headers.get("x-forwarded-method") or "GET").upper()
    path = uri.split("?", 1)[0]
    if path == "/api" or path.startswith("/api/"):
        api_path = path[4:] or "/"
        if _machine_credential_valid(request, method, api_path):
            return PlainTextResponse("ok")
        if gate.enrolment_open() and gate.enrolment_route(method, api_path):
            return PlainTextResponse("ok")
    accept = str(request.headers.get("accept") or "")
    if method == "GET" and "text/html" in accept:
        return RedirectResponse(GATE_PATH, status_code=302, headers={"Cache-Control": "no-store"})
    return PlainTextResponse("Private access only.", status_code=401, headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------------------------------------------------
# The gate page
# ---------------------------------------------------------------------------------------------------------------------


def _page(title: str, body: str, *, refresh: int | None = None, status_code: int = 200) -> HTMLResponse:
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    text = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}<title>{html.escape(title)}</title>
<style>
body{{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#0b0f14;color:#e6e9ee;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}
main{{max-width:420px;padding:32px;background:#121821;border:1px solid #232c38;border-radius:12px}}
h1{{font-size:20px;margin:0 0 12px}} p{{color:#a7b0bd;margin:8px 0}} .code{{font:600 28px/1.2 ui-monospace,monospace;letter-spacing:.12em;color:#fff;margin:16px 0}}
input{{font:inherit;width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #2c3746;background:#0b0f14;color:#e6e9ee}}
button{{font:inherit;margin-top:10px;padding:10px 14px;border-radius:8px;border:0;background:#e6e9ee;color:#0b0f14;cursor:pointer}}
.err{{color:#ffb4a8}} hr{{border:0;border-top:1px solid #232c38;margin:20px 0}}
</style></head><body><main>{body}</main></body></html>"""
    return HTMLResponse(text, status_code=status_code, headers=_PAGE_HEADERS)


def _setup_form(error: str = "") -> str:
    message = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return (
        '<form method="post" action="/__gate/setup">'
        '<p>Or enter the one-time setup code from the server:</p>'
        f'{message}<input name="code" autocomplete="one-time-code" maxlength="40" aria-label="Setup code">'
        '<button type="submit">Use setup code</button></form>'
    )


def _email_form() -> str:
    from app.services import mailer

    if not mailer.configured(mailer.smtp_settings()):
        return ""
    return '<form method="post" action="/__gate/email"><button type="submit">Email the administrators for approval</button></form>'


def _waiting_page(pending: gate.Pending, *, note: str = "", error: str = "", status_code: int = 200) -> HTMLResponse:
    extra = f"<p>{html.escape(note)}</p>" if note else ""
    body = (
        "<h1>Private access</h1>"
        "<p>This device is not approved yet. Ask an administrator to approve this request code:</p>"
        f'<div class="code">{html.escape(pending.code)}</div>'
        f"{extra}<p>This page checks again every 10 seconds.</p>"
        f"{_email_form()}<hr>{_setup_form(error)}"
    )
    return _page("Private access", body, refresh=10, status_code=status_code)


@router.get("/private-gate/ui/", include_in_schema=False)
def gate_page(request: Request) -> Response:
    if not gate.enabled():
        return RedirectResponse("/", status_code=303)
    ip = client_ip(request)
    if not PAGE_LOADS.allow(ip):
        return PlainTextResponse("Too many requests.", status_code=429, headers={"Retry-After": "60"})
    if gate.device_from_cookie(request.cookies.get(gate.DEVICE_COOKIE)):
        return RedirectResponse("/", status_code=303)
    token = request.cookies.get(gate.REQUEST_COOKIE)
    pending = gate.pending_for(token)
    if pending and pending.status == "approved" and token:
        claimed = gate.claim(token)
        if claimed:
            device_id, device = claimed
            response = RedirectResponse("/", status_code=303)
            _set_device_cookie(response, device_id, device)
            response.delete_cookie(gate.REQUEST_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
            return response
    if pending and pending.status == "denied":
        response = _page("Private access", "<h1>Private access</h1><p>This request was not approved.</p>" + _setup_form(), status_code=403)
        response.delete_cookie(gate.REQUEST_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response
    if pending:
        return _waiting_page(pending)
    if not NEW_REQUESTS.allow(ip):
        return _page("Private access", "<h1>Private access</h1><p>Too many requests from this network. Try again later.</p>", status_code=429)
    token, pending = gate.open_request(user_agent=_ua(request), ip=ip)
    response = _waiting_page(pending)
    response.set_cookie(gate.REQUEST_COOKIE, token, max_age=gate.REQUEST_LIFETIME_SECONDS, path="/", secure=True, httponly=True, samesite="lax")
    return response


@router.post("/private-gate/ui/setup", include_in_schema=False)
def gate_setup(request: Request, code: str = Form("", max_length=64)) -> Response:
    if not gate.enabled():
        return RedirectResponse("/", status_code=303)
    ip = client_ip(request)
    if not SETUP_ATTEMPTS.allow(ip):
        return _page("Private access", "<h1>Private access</h1><p>Too many attempts. Try again in 10 minutes.</p>", status_code=429)
    try:
        device_id, device, _ = gate.use_setup_code(code, user_agent=_ua(request), ip=ip)
    except gate.GateError as error:
        _audit("private_gate.setup_code.refused", payload={"ip": ip, "reason": error.message, "status": error.status_code})
        pending = gate.pending_for(request.cookies.get(gate.REQUEST_COOKIE))
        if pending:
            return _waiting_page(pending, error=error.message, status_code=error.status_code)
        return _page("Private access", "<h1>Private access</h1>" + _setup_form(error.message), status_code=error.status_code)
    _audit("private_gate.device.approved", resource_id=device_id, payload={"by": "setup code", "ip": ip, "device": device.get("name")})
    response = RedirectResponse("/", status_code=303)
    _set_device_cookie(response, device_id, device)
    response.delete_cookie(gate.REQUEST_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


def _admin_emails(db: Session) -> list[str]:
    from app.db.models.user import User, UserTenantRole
    from app.services.first_run_service import ADMIN_ROLES

    rows = db.scalars(
        select(User.email)
        .join(UserTenantRole, UserTenantRole.user_id == User.id)
        .where(UserTenantRole.role.in_(ADMIN_ROLES), User.is_active.is_(True))
        .distinct()
    ).all()
    return [str(r) for r in rows if r and not str(r).endswith("@hawk.local")][:20]


@router.post("/private-gate/ui/email", include_in_schema=False)
def gate_email(request: Request) -> Response:
    from app.services import mailer

    if not gate.enabled():
        return RedirectResponse("/", status_code=303)
    ip = client_ip(request)
    pending = gate.pending_for(request.cookies.get(gate.REQUEST_COOKIE))
    if not pending or pending.status != "pending":
        return RedirectResponse(GATE_PATH, status_code=303)
    if not EMAILS.allow(ip):
        return _waiting_page(pending, error="Too many emails from this network. Try again later.")
    smtp = mailer.smtp_settings()
    if not mailer.configured(smtp):
        return _waiting_page(pending, error="No mail server is set up.")
    try:
        token = gate.email_link_for(pending.request_id)
    except gate.GateError as error:
        return _waiting_page(pending, error=error.message)
    host = str(request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    link = f"https://{host}{GATE_PATH}approve?t={token}"
    with session_factory() as db:
        recipients = _admin_emails(db)
    if not recipients:
        return _waiting_page(pending, error="No administrator has an email address to send to.")
    try:
        mailer.send_mail(
            recipients,
            subject="Approve a new device?",
            text=(
                f"A browser asked for private access.\n\nRequest code: {pending.code}\nBrowser: {_ua(request)[:160]}\n"
                f"Network address: {ip}\n\nIf this is you, open this link (valid 30 minutes, once) and confirm:\n{link}\n\n"
                "If it is not you, ignore this email: nothing is approved without that confirmation."
            ),
            smtp=smtp,
        )
    except Exception:  # noqa: BLE001 - the mailer's own errors never carry the password
        return _waiting_page(pending, error="The email could not be sent.")
    _audit("private_gate.approval_email.sent", resource_id=pending.request_id, payload={"ip": ip, "recipients": len(recipients)})
    return _waiting_page(pending, note="An approval email was sent to the administrators.")


@router.get("/private-gate/ui/approve", include_in_schema=False)
def gate_approve_confirm(t: str = "") -> Response:
    # A confirmation with a button (a POST): mail scanners that open links must not approve anything.
    if not gate.enabled():
        return RedirectResponse("/", status_code=303)
    safe = html.escape(str(t)[:128], quote=True)
    body = (
        "<h1>Approve the device?</h1><p>Approve only if you asked for access from that device just now.</p>"
        f'<form method="post" action="/__gate/approve"><input type="hidden" name="t" value="{safe}"><button type="submit">Approve</button></form>'
    )
    return _page("Approve the device?", body)


@router.post("/private-gate/ui/approve", include_in_schema=False)
def gate_approve(request: Request, t: str = Form("", max_length=128)) -> Response:
    if not gate.enabled():
        return RedirectResponse("/", status_code=303)
    ip = client_ip(request)
    if not SETUP_ATTEMPTS.allow(ip):
        return _page("Private access", "<h1>Private access</h1><p>Too many attempts. Try again later.</p>", status_code=429)
    try:
        entry = gate.approve_by_email(t)
    except gate.GateError as error:
        _audit("private_gate.approval_email.refused", payload={"ip": ip, "reason": error.message})
        return _page("Private access", f"<h1>Private access</h1><p class=\"err\">{html.escape(error.message)}</p>", status_code=error.status_code)
    _audit("private_gate.device.approved", resource_id=str(entry.get("device_id")), payload={"by": "email link", "ip": ip, "request": entry.get("id")})
    return _page("Approved", "<h1>Approved</h1><p>The other device can now continue. You can close this page.</p>")


# ---------------------------------------------------------------------------------------------------------------------
# Settings → Private access
# ---------------------------------------------------------------------------------------------------------------------


def _public_device(device: dict[str, Any], current: str | None) -> dict[str, Any]:
    keys = ("id", "name", "user_agent", "ip", "approved_at", "approved_by", "last_seen_at", "expires_at")
    out = {k: device.get(k) for k in keys}
    out["current"] = bool(current and device.get("id") == current)
    return out


def _current_device(request: Request) -> str | None:
    device = gate.device_from_cookie(request.cookies.get(gate.DEVICE_COOKIE))
    return str(device["id"]) if device else None


def _refuse(error: gate.GateError) -> JSONResponse:
    return JSONResponse(status_code=error.status_code, content={"detail": error.message})


def _who(ctx: TenantContext) -> str:
    return str(getattr(ctx.user, "email", "") or "administrator")


@router.get("/settings/private-access")
def private_access(request: Request, ctx: InstallationContext) -> dict[str, Any]:
    current = _current_device(request)
    state = gate.read_state()
    return {
        "enabled": gate.enabled(),
        "devices": [_public_device(d, current) for d in gate.list_devices()],
        "pending": gate.list_pending(),
        "enrolment_open_until": float(state.get("enrolment_until") or 0) or None,
        "setup_code_pending": gate.enabled() and gate.setup_code_needed(),
    }


@router.post("/settings/private-access/requests/{request_id}/approve")
def approve_request(request_id: str, ctx: InstallationContext, db: Session = Depends(get_db)) -> Any:
    try:
        entry = gate.decide(request_id, approve=True, by=_who(ctx))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.approved", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=str(entry.get("device_id")), payload={"by": "administrator", "request": entry.get("id"), "code": entry.get("code"), "ip": entry.get("ip")})
    return {"status": "approved", "device_id": entry.get("device_id")}


@router.post("/settings/private-access/requests/{request_id}/deny")
def deny_request(request_id: str, ctx: InstallationContext, db: Session = Depends(get_db)) -> Any:
    try:
        entry = gate.decide(request_id, approve=False, by=_who(ctx))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.request.denied", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=str(entry.get("id")), payload={"code": entry.get("code"), "ip": entry.get("ip")})
    return {"status": "denied"}


@router.post("/settings/private-access/devices/{device_id}/revoke")
def revoke_device(device_id: str, ctx: InstallationContext, db: Session = Depends(get_db)) -> Any:
    try:
        device = gate.revoke(device_id)
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.revoked", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=device_id, payload={"device": device.get("name")})
    return {"status": "revoked"}


@router.post("/settings/private-access/devices/revoke-all")
def revoke_all_devices(request: Request, ctx: InstallationContext, payload: dict[str, Any] = Body(default_factory=dict), db: Session = Depends(get_db)) -> dict[str, Any]:
    # Unless asked to include it, the device making the request stays approved: nobody locks themselves out by accident.
    keep = None if bool(payload.get("include_this_device")) else _current_device(request)
    count = gate.revoke_all(keep=keep)
    _audit("private_gate.device.revoked_all", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, payload={"revoked": count, "kept_this_device": bool(keep)})
    return {"status": "revoked", "revoked": count}


@router.patch("/settings/private-access/devices/{device_id}")
def rename_device(device_id: str, ctx: InstallationContext, payload: dict[str, Any] = Body(...), db: Session = Depends(get_db)) -> Any:
    try:
        device = gate.rename(device_id, str(payload.get("name") or ""))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.renamed", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=device_id, payload={"name": device.get("name")})
    return {"status": "renamed", "name": device.get("name")}


@router.post("/settings/private-access/rotate-key")
def rotate_cookie_key(request: Request, ctx: InstallationContext, db: Session = Depends(get_db)) -> Response:
    current = _current_device(request)
    gate.rotate_key()
    response = JSONResponse({"status": "rotated", "this_device_kept": bool(current)})
    if current:
        device = gate.read_state()["devices"].get(current)
        if device:
            _set_device_cookie(response, current, device)
    _audit("private_gate.key.rotated", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, payload={"this_device_kept": bool(current)})
    return response


@router.post("/settings/private-access/enrolment")
def set_enrolment_window(ctx: InstallationContext, payload: dict[str, Any] = Body(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        minutes = int(payload.get("minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    until = gate.open_enrolment(minutes * 60)
    _audit("private_gate.enrolment_window", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, payload={"minutes": min(max(minutes, 0), gate.MAX_ENROLMENT_WINDOW_SECONDS // 60)})
    return {"enrolment_open_until": until or None}
