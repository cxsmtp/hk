"""The private access gate's routes (app/services/private_gate.py).

- ``GET /private-gate/check``: asked by the front proxy (Caddy ``forward_auth``) before every request. 200 lets the
  request through; otherwise a 302 to the gate page for a page load, or a plain 401.
- ``/private-gate/ui/...``: the gate page an unapproved browser sees (the proxy serves it at ``/__gate/``). No product
  name, no version, not indexed, no script, nothing loaded from elsewhere.
- ``/settings/private-access...``: Settings → Private access, for the installation's administrators, from an approved
  device (behind the gate and Hawk AI's own sign-in).

Every approval, denial, revocation, setup-code use and lockout is written to the audit chain.
"""

from __future__ import annotations

import html
import os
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

from app.core.config import settings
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

    def full(self, key: str) -> bool:
        """Whether the key is over its limit now (without counting this as a hit)."""

        now = time.monotonic()
        with self.lock:
            hits = self.hits.get(key)
            while hits and now - hits[0] > self.seconds:
                hits.popleft()
            return bool(hits) and len(hits) >= self.limit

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
#: Wrong machine credentials from one address (an IPv6 /64 counts as one): past this, the gate stops looking them up
#: and answers 401 at once, so guessing keys cannot keep the database busy.
BAD_CREDENTIALS = _Window(30, 300)
#: The remote MCP server's JSON-RPC routes (as the API sees them): the only routes a person's or MCP connector's token
#: opens through the gate.
MCP_RPC_ROUTES = frozenset({("POST", "/mcp/executive"), ("POST", "/mcp/executive/rpc")})
#: The endpoint agent's routes a DPoP-bound token opens (as the API sees them); its enrolment and token exchange go
#: through the enrolment window, and its administrators' routes need the device cookie.
ENDPOINT_AGENT_PREFIX = "/endpoint-agent/"
ENDPOINT_AGENT_NOT_BY_TOKEN = ("/endpoint-agent/enroll", "/endpoint-agent/auth/", "/endpoint-agent/msi-enrollment-tokens", "/endpoint-agent/identities/")
#: What a refused request is told: nothing about what is behind the gate.
REFUSED_BODY = "Unauthorized"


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
    except Exception:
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


def _dpop_valid(request: Request, token: str, method: str, path: str) -> bool:
    """An endpoint agent's access token, on one of its own routes, with a proof of possession signed by the key the
    token is bound to, for this method and path, at most 60 seconds old. The route checks it all again (and records the
    proof against replay)."""

    from app.core import endpoint_auth
    from app.core.security import decode_endpoint_access_token

    if not path.startswith(ENDPOINT_AGENT_PREFIX) or path.startswith(ENDPOINT_AGENT_NOT_BY_TOKEN):
        return False
    proof = str(request.headers.get("dpop") or "").strip()
    if not proof or len(proof) > 4096:
        return False
    try:
        claims = decode_endpoint_access_token(token)
        cnf = claims.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("jkt"), str):
            return False
        parts = proof.split(".")
        if len(parts) != 3:
            return False
        htu = str(endpoint_auth._json_part(parts[1]).get("htu") or "")
        from urllib.parse import urlsplit

        htu_path = urlsplit(htu).path
        if htu_path not in {path, "/api" + path}:
            return False
        endpoint_auth._parse_and_verify_proof(proof, access_token=token, method=method, url=htu, expected_thumbprint=cnf["jkt"])
        return True
    except Exception:
        return False


def _person_token_valid(token: str, method: str, path: str) -> bool:
    """A remote MCP connector token, or a person's access token, on the remote MCP server's JSON-RPC routes only, for
    an active person (not a service account) not signed out since it was issued: as app/core/auth.py checks it."""

    from datetime import timezone

    from app.core.security import decode_token
    from app.db.models.user import User
    from app.services.executive_remote_mcp_service import (
        EXECUTIVE_REMOTE_MCP_SCOPE_READ,
    )

    if (method, path) not in MCP_RPC_ROUTES or token.count(".") != 2:
        return False
    try:
        payload = decode_token(token)
    except ValueError:
        return False
    kind = payload.get("type")
    if kind not in {"access", "mcp_connector"}:
        return False
    if kind == "mcp_connector" and EXECUTIVE_REMOTE_MCP_SCOPE_READ not in str(payload.get("scope") or "").split():
        return False
    user_id = str(payload.get("sub") or "")
    if not user_id:
        return False
    with session_factory() as db:
        user = db.scalar(select(User).where(User.id == user_id, User.is_active.is_(True)))
        if user is None or user.is_service_account:
            return False
        signed_out = user.signed_out_at
        if signed_out is not None:
            if signed_out.tzinfo is None:
                signed_out = signed_out.replace(tzinfo=timezone.utc)
            if int(payload.get("iat") or 0) < int(signed_out.timestamp()):
                return False
    return True


def _app_key_valid(raw: str, method: str, path: str) -> bool:
    """An application key on a gateway route its scopes allow: gateway_app_key_service.authenticate's checks, without
    spending the key's rate limit (the route spends it)."""

    from datetime import datetime, timezone

    from app.db.models.model_endpoint import GatewayAppKey
    from app.db.models.user import User
    from app.services import gateway_app_key_service as keys

    scope = keys.route_scope(method, path)
    if scope is None or path.endswith("/") or not raw.startswith(keys.APP_KEY_PREFIX) or len(raw) > 256:
        return False
    with session_factory() as db:
        row = db.scalar(select(GatewayAppKey).where(GatewayAppKey.key_hash == keys.hash_key(raw)))
        if row is None or row.revoked_at is not None or scope not in (row.scopes or []):
            return False
        expires = row.expires_at
        if expires is not None:
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= datetime.now(timezone.utc):
                return False
        service_user = db.get(User, row.service_user_id) if row.service_user_id else None
        return bool(service_user is not None and service_user.is_service_account and service_user.is_active)


def _device_credential_valid(raw: str, method: str, path: str) -> bool:
    from app.services import extension_device_service

    if path.endswith("/") or not extension_device_service.route_allowed(method, path):
        return False
    with session_factory() as db:
        try:
            extension_device_service.authenticate(db, raw=raw, method=method, path=path, x_tenant_id=None)
            return True
        except Exception:
            return False


def _machine_credential_valid(request: Request, method: str, path: str) -> bool:
    """Whether this API request carries a credential valid here and now, on a route that credential is for (``path``
    is the API's path, already canonical). The route checks the credential again, fully."""

    from app.services import extension_device_service, gateway_app_key_service

    scheme, _, value = str(request.headers.get("authorization") or "").strip().partition(" ")
    value = value.strip()
    if scheme.lower() == "dpop" and value:
        return _dpop_valid(request, value, method, path)
    device_raw = extension_device_service.credential_from_request(request)
    if device_raw:
        return _device_credential_valid(device_raw, method, path)
    app_key = gateway_app_key_service.credential_from_request(request)
    if app_key:
        return _app_key_valid(app_key, method, path)
    if scheme.lower() == "bearer" and value:
        return _person_token_valid(value, method, path)
    return False


def _has_credential(request: Request) -> bool:
    from app.services import extension_device_service, gateway_app_key_service

    return bool(
        str(request.headers.get("authorization") or "").strip()
        or extension_device_service.credential_from_request(request)
        or gateway_app_key_service.credential_from_request(request)
    )


def _refused(method: str, accept: str) -> Response:
    if method == "GET" and "text/html" in accept:
        return RedirectResponse(GATE_PATH, status_code=302, headers={"Cache-Control": "no-store"})
    return PlainTextResponse(REFUSED_BODY, status_code=401, headers={"Cache-Control": "no-store"})


@router.get("/private-gate/check", include_in_schema=False)
def check(request: Request) -> Response:
    method = str(request.headers.get("x-forwarded-method") or "GET").upper()
    accept = str(request.headers.get("accept") or "")
    try:
        on = gate.setting()
    except gate.GateConfigError:
        on = True  # a value that is neither on nor off: closed (the API also refuses to start with it)
    if not on:
        return PlainTextResponse("ok")
    try:
        device = gate.device_from_cookie(request.cookies.get(gate.DEVICE_COOKIE))
        if device:
            ip = client_ip(request)
            change = gate.touch(str(device["id"]), ip=ip, user_agent=_ua(request))
            if change:
                _audit("private_gate.device.seen_elsewhere", resource_id=str(device["id"]), payload={"device": device.get("name"), **change})
            return PlainTextResponse("ok")
        path = gate.canonical_path(str(request.headers.get("x-forwarded-uri") or "/"))
        if path is None:
            return _refused(method, accept)
        if gate.public_route(method, path):
            return PlainTextResponse("ok")
        if path.startswith("/api/"):
            api_path = path[4:]
            if _has_credential(request):
                who = gate.address_key(client_ip(request))
                if BAD_CREDENTIALS.full(who):
                    return _refused(method, accept)
                if _machine_credential_valid(request, method, api_path):
                    return PlainTextResponse("ok")
                BAD_CREDENTIALS.allow(who)
            if gate.enrolment_open() and gate.enrolment_route(method, api_path):
                return PlainTextResponse("ok")
    except gate.GateStateError:
        # The state cannot be read: nothing passes (the file is left as it is).
        return PlainTextResponse(REFUSED_BODY, status_code=503, headers={"Cache-Control": "no-store", "Retry-After": "30"})
    return _refused(method, accept)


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
    try:
        token, pending = gate.open_request(user_agent=_ua(request), ip=ip)
    except gate.GateError as error:
        return _page("Private access", f"<h1>Private access</h1><p>{html.escape(error.message)}</p>", status_code=error.status_code)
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
    """The installation's administrators only (owners and admins of its first tenant), never other tenants' people."""

    from app.core.installation import default_tenant
    from app.db.models.user import User, UserTenantRole
    from app.services.first_run_service import ADMIN_ROLES

    tenant_id = default_tenant(db)
    if not tenant_id:
        return []
    rows = db.scalars(
        select(User.email)
        .join(UserTenantRole, UserTenantRole.user_id == User.id)
        .where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.role.in_(ADMIN_ROLES), User.is_active.is_(True), User.is_service_account.is_(False))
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
    with session_factory() as db:
        recipients = _admin_emails(db)
    if not recipients:
        return _waiting_page(pending, error="No administrator has an email address to send to.")
    try:
        gate.mark_emailed(pending.request_id)
    except gate.GateError as error:
        return _waiting_page(pending, error=error.message)
    # The link is built from the configured address only (WEB_ORIGIN, from HAWK_HOST or PUBLIC_URL), never from the
    # request's Host header; and it approves nothing: it opens Settings → Private access.
    link = f"{str(settings.web_origin or '').rstrip('/')}/settings/private-access"
    try:
        mailer.send_mail(
            recipients,
            subject="Approve a new device?",
            text=(
                f"A browser asked for private access.\n\nRequest code: {pending.code}\nBrowser: {_ua(request)[:160]}\n"
                f"Network address: {ip}\n\nIf this is you, approve the request with that code in Settings → Private access,\n"
                f"signed in from a device that is already approved:\n{link}\n\n"
                "If it is not you, ignore this email: nothing is approved unless an administrator approves it there."
            ),
            smtp=smtp,
        )
    except Exception:
        return _waiting_page(pending, error="The email could not be sent.")
    _audit("private_gate.approval_email.sent", resource_id=pending.request_id, payload={"ip": ip, "recipients": len(recipients)})
    return _waiting_page(pending, note="An approval email was sent to the administrators.")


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


def _approved_device(request: Request) -> str | None:
    """With the gate on, Settings → Private access answers only on an approved device (its cookie): a stolen sign-in
    token alone, from anywhere else, can neither see nor approve anything here."""

    if not gate.enabled():
        return _current_device(request)
    try:
        device = _current_device(request)
    except gate.GateStateError:
        device = None
    if not device:
        from fastapi import HTTPException

        raise HTTPException(status_code=403, detail="Use a device that is already approved for private access.")
    return device


ApprovedDevice = Annotated[str | None, Depends(_approved_device)]


def enforcement(env: dict[str, str] | None = None) -> str:
    """What the gate really does here: on (the proxy puts every request to the check), off, not_enforced (on, but this
    server's proxy configuration does not ask the check), not_supported (Kubernetes: the gate's state is a file on
    one server), or misconfigured (HAWK_PRIVATE_GATE is neither on nor off)."""

    from app.services.https_proxy import GATE_CHECK_URI, ProxyConfig

    env = dict(os.environ) if env is None else env
    if env.get("KUBERNETES_SERVICE_HOST"):
        return "not_supported"
    try:
        on = gate.setting(env)
    except gate.GateConfigError:
        return "misconfigured"
    if not on:
        return "off"
    try:
        proxy = ProxyConfig.from_env(env)
    except (gate.GateConfigError, ValueError):
        return "misconfigured"
    return "on" if proxy.enabled and GATE_CHECK_URI in proxy.caddyfile() else "not_enforced"


def _refuse(error: gate.GateError) -> JSONResponse:
    return JSONResponse(status_code=error.status_code, content={"detail": error.message})


def _who(ctx: TenantContext) -> str:
    return str(getattr(ctx.user, "email", "") or "administrator")


@router.get("/settings/private-access")
def private_access(request: Request, ctx: InstallationContext, current: ApprovedDevice) -> dict[str, Any]:
    state = gate.read_state()
    status = enforcement()
    return {
        "enabled": status == "on",
        "status": status,
        "devices": [_public_device(d, current) for d in gate.list_devices()],
        "pending": gate.list_pending(),
        "enrolment_open_until": float(state.get("enrolment_until") or 0) or None,
        "setup_code_pending": gate.enabled() and gate.setup_code_needed(),
    }


@router.post("/settings/private-access/requests/{request_id}/approve")
def approve_request(request_id: str, ctx: InstallationContext, _device: ApprovedDevice, db: Session = Depends(get_db)) -> Any:
    try:
        entry = gate.decide(request_id, approve=True, by=_who(ctx))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.approved", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=str(entry.get("device_id")), payload={"by": "administrator", "request": entry.get("id"), "code": entry.get("code"), "ip": entry.get("ip")})
    return {"status": "approved", "device_id": entry.get("device_id")}


@router.post("/settings/private-access/requests/{request_id}/deny")
def deny_request(request_id: str, ctx: InstallationContext, _device: ApprovedDevice, db: Session = Depends(get_db)) -> Any:
    try:
        entry = gate.decide(request_id, approve=False, by=_who(ctx))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.request.denied", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=str(entry.get("id")), payload={"code": entry.get("code"), "ip": entry.get("ip")})
    return {"status": "denied"}


@router.post("/settings/private-access/devices/{device_id}/revoke")
def revoke_device(device_id: str, ctx: InstallationContext, _device: ApprovedDevice, db: Session = Depends(get_db)) -> Any:
    try:
        device = gate.revoke(device_id)
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.revoked", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=device_id, payload={"device": device.get("name")})
    return {"status": "revoked"}


@router.post("/settings/private-access/devices/revoke-all")
def revoke_all_devices(request: Request, ctx: InstallationContext, _device: ApprovedDevice, payload: dict[str, Any] = Body(default_factory=dict), db: Session = Depends(get_db)) -> dict[str, Any]:
    # Unless asked to include it, the device making the request stays approved: nobody locks themselves out by accident.
    keep = None if bool(payload.get("include_this_device")) else _current_device(request)
    count = gate.revoke_all(keep=keep)
    _audit("private_gate.device.revoked_all", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, payload={"revoked": count, "kept_this_device": bool(keep)})
    return {"status": "revoked", "revoked": count}


@router.patch("/settings/private-access/devices/{device_id}")
def rename_device(device_id: str, ctx: InstallationContext, _device: ApprovedDevice, payload: dict[str, Any] = Body(...), db: Session = Depends(get_db)) -> Any:
    try:
        device = gate.rename(device_id, str(payload.get("name") or ""))
    except gate.GateError as error:
        return _refuse(error)
    _audit("private_gate.device.renamed", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, resource_id=device_id, payload={"name": device.get("name")})
    return {"status": "renamed", "name": device.get("name")}


@router.post("/settings/private-access/rotate-key")
def rotate_cookie_key(request: Request, ctx: InstallationContext, _device: ApprovedDevice, db: Session = Depends(get_db)) -> Response:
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
def set_enrolment_window(ctx: InstallationContext, _device: ApprovedDevice, payload: dict[str, Any] = Body(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        minutes = int(payload.get("minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    until = gate.open_enrolment(minutes * 60)
    _audit("private_gate.enrolment_window", db=db, tenant_id=ctx.tenant.id, actor_user_id=ctx.user.id if ctx.user else None, payload={"minutes": min(max(minutes, 0), gate.MAX_ENROLMENT_WINDOW_SECONDS // 60)})
    return {"enrolment_open_until": until or None}
