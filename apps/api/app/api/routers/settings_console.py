"""Settings → General, Branding, Email (SMTP) and About, and what the Settings menu needs, ported from FTR Command
Center's server/routes/branding.js and server/routes/email.js (CC-01.116.00), with CxMissionZero's tested-send rule.

- GET /settings/me: the permissions of the person signed in, so the Settings menu shows only what they may open
  (FTR's settingsNav filters by can(…)).
- GET /settings/general: the server address and the host names this server answers to, as set when it started.
- GET /branding, /branding/logo, /branding/icon: open to anyone (the sign-in page shows them, as FTR's). PUT
  /settings/branding: saved as it changes; everything is checked first, so a refused change leaves the last good one.
- GET/PUT /settings/smtp, POST /settings/smtp/test and /settings/smtp/send-test: the one email server Hawk AI sends
  through (app/services/mailer.py). Saved as typed and tested at once: settings that fail give way to the last ones
  that worked. Nothing is sent for sign-in, people, support or hands-off until the settings in force were tested.
- GET /settings/about: the version, the licence (the activation), the terms of use and the version log (CHANGELOG.md,
  in the API image), and third-party notices when the image carries them.

Everything but /settings/me, /settings/about and the branding images needs settings.manage (Owners and Admins).
"""

from __future__ import annotations

from email.utils import parseaddr
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Body, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.installation import SET_BY_SERVER, is_installation_admin, require_installation_admin
from app.core.rbac import require_permission
from app.core.tenant import TenantContext, require_tenant
from app.db.session import get_db
from app.services import account_security, branding, mailer, password_reset_service, terms_copy_service
from app.services.audit_service import write_audit_log
from app.version import APP_VERSION, PACKAGE_VERSION, VERSION_FILE

router = APIRouter(tags=["settings"])
SettingsContext = Annotated[TenantContext, Depends(require_permission("settings.manage"))]
#: Branding and the email server are kept once for the whole server: only its administrators change them
#: (app/core/installation.py); a tenant's admins see them read-only.
InstallationContext = Annotated[TenantContext, Depends(require_installation_admin("settings.manage"))]
NO_STORE = {"Cache-Control": "no-store"}
#: Third-party notices, when the image carries them (beside VERSION and CHANGELOG.md).
NOTICE_FILES = ("THIRD_PARTY_NOTICES", "THIRD_PARTY_NOTICES.txt", "NOTICE", "NOTICE.txt")


def _refused(status_code: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": message, "detail": message}, headers=NO_STORE)


def _audit(db: Session, ctx: TenantContext, action: str, target: str, payload: dict[str, Any]) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=action,
        resource_type="settings",
        resource_id=(target or "-")[:128],
        payload=payload,
    )


def _organisation(db: Session) -> str:
    from app.services import terms_service

    try:
        return terms_service.organisation_name(db)
    except Exception:  # noqa: BLE001 - a name is never worth an error
        return ""


# ---- The Settings menu ----------------------------------------------------------------------------------------------


@router.get("/settings/me")
def settings_me(ctx: TenantContext = Depends(require_tenant), db: Session = Depends(get_db)):
    # installationAdmin: whether the settings of the whole server (sign-in rules, compliance, email, HTTPS, network,
    # updates, backups, hands-off, branding, the licence) may be changed, or only read (app/core/installation.py).
    installation = is_installation_admin(db, ctx)
    return JSONResponse(
        {"role": ctx.role_key, "permissions": sorted(ctx.permissions), "installationAdmin": installation, "readOnlyNote": "" if installation else SET_BY_SERVER},
        headers=NO_STORE,
    )


# ---- General --------------------------------------------------------------------------------------------------------


@router.get("/settings/general")
def general(ctx: SettingsContext):
    del ctx
    hosts = [h.strip() for h in str(settings.trusted_hosts or "").split(",") if h.strip()]
    return JSONResponse(
        {
            "serverAddress": password_reset_service.link_base(),
            "webOrigin": str(settings.web_origin or ""),
            "trustedHosts": hosts,
        },
        headers=NO_STORE,
    )


# ---- Prompt text ----------------------------------------------------------------------------------------------------
# What Hawk AI keeps of the prompts it sees (app/services/prompt_text_service.py): by default no prompt text, only a
# hash and length, or the redacted form when something was found. Keeping the full text is an Owner's or admin's choice,
# for a number of days, encrypted at rest.


@router.get("/settings/prompt-text")
def get_prompt_text(ctx: SettingsContext, db: Session = Depends(get_db)):
    from app.services import prompt_text_service

    return JSONResponse(prompt_text_service.view(db, ctx.tenant.id), headers=NO_STORE)


@router.put("/settings/prompt-text")
def put_prompt_text(ctx: SettingsContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    from app.services import prompt_text_service

    body = body if isinstance(body, dict) else {}
    keep = body.get("keepPromptText")
    if not isinstance(keep, bool):
        return _refused(400, "Say whether to keep prompt text (keepPromptText: true or false).")
    days = body.get("retentionDays")
    if days is not None and (isinstance(days, bool) or not isinstance(days, int)):
        return _refused(400, "The retention period is a whole number of days.")
    try:
        view = prompt_text_service.update_setting(db, ctx.tenant.id, keep_prompt_text=keep, retention_days=days)
    except prompt_text_service.PromptTextError as error:
        db.rollback()
        return _refused(400, str(error))
    _audit(db, ctx, "settings.prompt_text", "kept" if keep else "not kept", {"keepPromptText": keep, "retentionDays": view["retentionDays"]})
    db.commit()
    return JSONResponse(view, headers=NO_STORE)


@router.post("/settings/prompt-text/purge")
def purge_prompt_text(ctx: SettingsContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    from app.services import prompt_text_service

    body = body if isinstance(body, dict) else {}
    if body.get("confirm") is not True:
        return _refused(400, "Confirm the purge (confirm: true): the stored prompt text cannot be brought back.")
    count = prompt_text_service.purge_prompt_text(db, ctx.tenant.id)
    _audit(db, ctx, "settings.prompt_text.purge", f"{count} prompts", {"purged": count})
    db.commit()
    return JSONResponse({**prompt_text_service.view(db, ctx.tenant.id), "purged": count}, headers=NO_STORE)


# ---- Connector keys -------------------------------------------------------------------------------------------------
# Key rotation for the secrets Hawk AI keeps for its connectors (app/services/connector_key_rotation.py). The keys are
# the server's own (CONNECTOR_SECRETS_KEY, HAWK_CONNECTOR_KEYS), so only its administrators see or run this.


@router.get("/settings/connector-keys")
def get_connector_keys(ctx: InstallationContext, db: Session = Depends(get_db)):
    from app.services import connector_key_rotation

    return JSONResponse(connector_key_rotation.key_status(db), headers=NO_STORE)


@router.post("/settings/connector-keys/rotate")
def rotate_connector_keys(ctx: InstallationContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    from app.services import connector_key_rotation

    body = body if isinstance(body, dict) else {}
    dry_run = body.get("dryRun") is True
    if not dry_run and body.get("confirm") is not True:
        return _refused(400, "Confirm the rotation (confirm: true), or ask for a dry run (dryRun: true) first.")
    report = connector_key_rotation.rotate_connector_keys(db, dry_run=dry_run, actor_user_id=ctx.user.id if ctx.user else None)
    return JSONResponse(report.as_dict(), headers=NO_STORE)


# ---- Branding -------------------------------------------------------------------------------------------------------


@router.get("/branding")
def get_branding(db: Session = Depends(get_db)):
    return JSONResponse(branding.public_view(branding.load(), _organisation(db)), headers=NO_STORE)


def _image(key: str) -> Response:
    # Hawk AI's logo and browser icon are fixed and served with the console (apps/web/public/hawk-ai/logo.png,
    # app/icon.png): an organisation's upload from before is no longer served.
    return _refused(404, "The logo is Hawk AI's own, served with the console." if key == "logo" else "The browser icon is Hawk AI's own, served with the console.")


@router.get("/branding/logo")
def branding_logo():
    return _image("logo")


@router.get("/branding/icon")
def branding_icon():
    return _image("icon")


@router.put("/settings/branding")
def put_branding(ctx: InstallationContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body if isinstance(body, dict) else {}
    try:
        after, changed = branding.merge(branding.load(), body)
    except branding.BrandingError as error:
        return _refused(error.status_code, error.message)
    branding.save(after)
    _audit(db, ctx, "settings.branding", ", ".join(changed), {"changed": changed})
    db.commit()
    return JSONResponse(branding.public_view(after, _organisation(db)), headers=NO_STORE)


# ---- Email (SMTP) ---------------------------------------------------------------------------------------------------


def smtp_view(db: Session) -> dict[str, Any]:
    from app.api.routers.sign_in import password_reset_ready

    smtp = mailer.current()
    saved = mailer.read_saved()
    row = account_security.policy(db)
    return {
        "smtp": mailer.public_smtp(smtp),
        "source": mailer.source(),
        "verified": mailer.verified(db, smtp),
        "verifiedAt": saved.get("verifiedAt") if mailer.verified(db, smtp) else None,
        "passwordReset": row.password_reset,
        "reset": password_reset_ready(db),
        "publicUrl": password_reset_service.link_base(),
    }


@router.get("/settings/smtp")
def get_smtp(ctx: SettingsContext, db: Session = Depends(get_db)):
    may = is_installation_admin(db, ctx)
    view = {**smtp_view(db), "mayChange": may, "readOnlyNote": "" if may else SET_BY_SERVER}
    db.commit()
    return JSONResponse(view, headers=NO_STORE)


def _send_waiting_copies(background: BackgroundTasks, db: Session) -> None:
    """A test of the email server passed: the copies of the licence agreement waiting for it go out now
    (app/services/terms_copy_service.py)."""

    background.add_task(terms_copy_service.deliver_with, db.get_bind())


@router.put("/settings/smtp")
async def put_smtp(ctx: InstallationContext, background: BackgroundTasks, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body if isinstance(body, dict) else {}
    incoming = body.get("smtp") if isinstance(body.get("smtp"), dict) else None
    changed: list[str] = []
    if incoming is not None:
        try:
            next_smtp = mailer.merge_smtp(mailer.current(), incoming)
        except mailer.MailError as error:
            return _refused(400, str(error))
        mailer.save_smtp(next_smtp)
        changed = [k for k in incoming if k != "password"] + (["password"] if incoming.get("password") else [])
    # Saved as typed, then tested at once: settings that do not work give way to the last ones that did (FTR).
    if body.get("test") is True and incoming is not None and mailer.current().host:
        smtp = mailer.current()
        try:
            await run_in_threadpool(mailer.test_connection, smtp)
        except mailer.MailError as error:
            good = mailer.put_back_good()
            if good is not None:
                if mailer.configured(good):
                    account_security.policy(db).smtp_verified = mailer.fingerprint(good)
                _audit(db, ctx, "settings.smtp.rollback", good.host, {"error": str(error)})
                db.commit()
                return _refused(409, f"{error} The last email settings that worked are back.")
            # These settings were just seen not to work: nothing goes out with them until a test passes.
            account_security.policy(db).smtp_verified = ""
            _audit(db, ctx, "settings.smtp", smtp.host, {"tested": False, "error": str(error)})
            db.commit()
            return _refused(400, f"Saved, but the test failed: {error}")
        mailer.mark_verified(db, smtp)
        _send_waiting_copies(background, db)
    if "passwordReset" in body:
        wanted = str(body.get("passwordReset") or "")
        if wanted not in password_reset_service.RESET_POLICIES:
            return _refused(400, "Choose who may reset a forgotten password by email.")
        account_security.policy(db).password_reset = wanted
        changed.append("passwordReset")
    _audit(db, ctx, "settings.smtp", mailer.current().host, {"changed": changed})
    db.commit()
    return JSONResponse(smtp_view(db), headers=NO_STORE)


@router.post("/settings/smtp/test")
async def test_smtp(ctx: InstallationContext, background: BackgroundTasks, db: Session = Depends(get_db)):
    smtp = mailer.current()
    try:
        await run_in_threadpool(mailer.test_connection, smtp)
    except mailer.MailError as error:
        _audit(db, ctx, "settings.smtp.test", smtp.host, {"ok": False, "error": str(error)})
        db.commit()
        return _refused(400, str(error))
    mailer.mark_verified(db, smtp)
    _audit(db, ctx, "settings.smtp.test", smtp.host, {"ok": True})
    db.commit()
    _send_waiting_copies(background, db)
    signed = " and signed in" if smtp.signs_in else ""
    return JSONResponse({**smtp_view(db), "message": f"Connected to {smtp.host}:{smtp.port}{signed}. Email can be sent."}, headers=NO_STORE)


@router.post("/settings/smtp/send-test")
async def send_test_smtp(ctx: InstallationContext, background: BackgroundTasks, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    body = body if isinstance(body, dict) else {}
    to = mailer.plain(body.get("to")).lower() or (str(ctx.user.email).lower() if ctx.user else "")
    if not mailer.EMAIL.match(to) or parseaddr(to)[1] != to:
        return _refused(400, "That is not an email address.")
    smtp = mailer.current()
    if not mailer.configured(smtp):
        return _refused(400, "Set up the email server first: a mail server and a From address.")
    name = mailer.brand_name()
    message = mailer.system_email(
        subject=f"{name}: test message",
        lines=[f"This is a test message from {name}.", "The email server is working: password reset links, welcome emails, support cases and hands-off emails can be sent."],
    )
    try:
        await run_in_threadpool(mailer.send, message, to, smtp=smtp)
    except mailer.MailError as error:
        _audit(db, ctx, "settings.smtp.sendTest", to, {"ok": False, "error": str(error)})
        db.commit()
        return _refused(400, str(error))
    # A test email that went out proves these settings as well as a connection test (MZ's isVerified).
    mailer.mark_verified(db, smtp)
    _audit(db, ctx, "settings.smtp.sendTest", to, {"ok": True})
    db.commit()
    _send_waiting_copies(background, db)
    return JSONResponse({"message": f"A test message went to {to}."}, headers=NO_STORE)


@router.delete("/settings/smtp")
def forget_smtp(ctx: InstallationContext, db: Session = Depends(get_db)):
    """Back to the environment's settings (SMTP_*): the saved ones, and their password, are removed."""

    mailer.forget_saved()
    _audit(db, ctx, "settings.smtp.forgotten", "-", {})
    db.commit()
    return JSONResponse(smtp_view(db), headers=NO_STORE)


# ---- About ----------------------------------------------------------------------------------------------------------


def _read(name: str, limit: int = 2_000_000) -> str:
    try:
        return (VERSION_FILE.parent / name).read_text(encoding="utf-8")[:limit]
    except OSError:
        return ""


def _residency(db: Session) -> dict[str, Any]:
    from app.services import compliance_service

    try:
        location = compliance_service.data_location(db)
    except Exception:  # noqa: BLE001 - About must answer
        location = ""
    return {
        "location": location,
        "region": str(settings.deployment_region or ""),
        "statement": (
            "Hawk AI runs on this server, which the customer installs and operates. Everything it keeps (the database, "
            "backups, logs and evidence) stays on this server and where its backups are sent; nothing is sent to the "
            "vendor. It connects out only where its administrators set it up: AI providers through the gateways, the "
            "email server, the identity provider, connectors and risk-intelligence feeds (such as NVD), the backup mailbox, and, when updates are on, the image "
            "registry and GitHub's signing service."
        ),
    }


def _text_in_images() -> dict[str, Any]:
    from app.services.ocr_engine import status_view

    status = status_view()
    return {
        "available": bool(status["available"]),
        "engine": f"tesseract {status['version']}".strip() if status["version"] else "tesseract",
        "languages": list(status["languages"]),
        "reason": status["reason"],
    }


@router.get("/settings/about")
def about(ctx: TenantContext = Depends(require_tenant), db: Session = Depends(get_db)):
    from app.services import activation_service, terms_service

    product = activation_service.load_store(db).product()
    try:
        terms = terms_service.current()
        terms_version = terms.version
    except OSError:
        terms_version = ""
    org = terms_service.organisation(db)
    accepted = bool(ctx.user and org is not None and terms_service.accepted_by(db, ctx.user, org))
    mine = terms_service.user_acceptance(db, ctx.user.id) if ctx.user else None
    at = mine.accepted_at if mine else (org.accepted_at if org is not None and org.everyone else None)
    notices = next(((name, text) for name in NOTICE_FILES if (text := _read(name))), None)
    view = {
        "appName": branding.app_name(),
        "version": PACKAGE_VERSION,
        "versionLabel": APP_VERSION,
        "licence": {
            "active": product["active"],
            "until": product["until"],
            "daysLeft": product["daysLeft"],
            "reason": product["reason"],
            "installationId": product["installationId"],
            "activation": product["activation"],
            "message": product["message"],
        },
        "terms": {
            "version": terms_version,
            "accepted": accepted,
            "at": at.isoformat() if at else None,
            "acceptanceId": mine.id if mine else None,
            "scope": mine.scope if mine else None,
            "canManage": bool(ctx.user and terms_service.may_accept_for_organisation(db, ctx.user)),
        },
        "organisationName": branding.load().get("organisationName") or _organisation(db),
        "changelog": _read("CHANGELOG.md"),
        "notices": {"name": notices[0], "text": notices[1]} if notices else None,
        "canUpdate": "system.update" in ctx.permissions,
        # Where the data is (Settings → Compliance): everything stays on this server.
        "dataResidency": _residency(db),
        # "Text in images: available / unavailable" (the OCR engine, app/services/ocr_engine.py): without it, images
        # and scanned PDFs are content that could not be checked.
        "textInImages": _text_in_images(),
    }
    db.commit()
    return JSONResponse(view, headers=NO_STORE)
