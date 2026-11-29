"""Google Drive agent access (Pillar 3): which third-party apps and AI agents hold Drive access in a Google Workspace
domain, how risky each is, and revoking them.

Inventory (through app/services/google_workspace_integration_service.py GoogleWorkspaceDirectoryClient, a service
account with domain-wide delegation impersonating an admin):

- Admin SDK Directory ``users.list`` then ``tokens.list`` per user: the OAuth tokens each user granted; only tokens
  with a Drive (or Docs/Sheets/Slides content) scope are kept, aggregated by ``clientId`` across users;
- Admin SDK Reports ``activities.list`` for the ``token`` application: the last time each client was used
  (``activity`` events) or authorised.

AI apps are recognised by Hawk AI's AI app catalogue (app/services/provider_catalog resolve_provider), never a copy
of it here.

Actions: revoking a client's token for one user or every user (``tokens.delete``): a dry-run preview first (recorded in
agent_access_actions), then executed only with confirm=true and that preview's id, once, within 15 minutes; every
preview and execution is recorded and written to the audit log (the same pattern as the Microsoft 365 lane). Blocking an app for the whole domain is
an Admin console setting (API controls) that Google's public APIs do not let Hawk AI set: Hawk AI gives the exact steps
instead (``block_steps``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.agent_access import AgentAccessAction, AgentAccessGrant
from app.db.models.drive_agent_access import DriveAgentAccessConnection
from app.services.agent_access_http import ProviderHttpError
from app.services.audit_service import write_audit_log


logger = logging.getLogger(__name__)

# The shared agent_access_grants provider value (as the Microsoft 365 lane documents it).
PROVIDER = "google_workspace"
REVOKE_ACTION = "revoke_oauth_token"
PREVIEW_VALID_MINUTES = 15
UNUSED_AFTER_DAYS = 90
ACTIVITY_LOOKBACK_DAYS = 180  # Google keeps token audit events for about six months.

_G = "https://www.googleapis.com/auth/"

# breadth -> (points, label). The breadth of a Drive scope is what it lets an app reach.
SCOPE_BREADTH: dict[str, str] = {
    f"{_G}drive": "full",
    "https://docs.google.com/feeds": "full",  # legacy Documents List API: every file
    f"{_G}docs": "full",
    f"{_G}drive.readonly": "read_all",
    f"{_G}drive.scripts": "scripts",
    f"{_G}documents": "editor_all",
    f"{_G}spreadsheets": "editor_all",
    f"{_G}presentations": "editor_all",
    f"{_G}documents.readonly": "read_editor",
    f"{_G}spreadsheets.readonly": "read_editor",
    f"{_G}presentations.readonly": "read_editor",
    f"{_G}drive.photos.readonly": "read_some",
    f"{_G}drive.metadata": "metadata",
    f"{_G}drive.metadata.readonly": "metadata",
    f"{_G}drive.activity": "activity",
    f"{_G}drive.activity.readonly": "activity",
    f"{_G}drive.file": "app_files",
    f"{_G}drive.appdata": "app_data",
    f"{_G}drive.appfolder": "app_data",
    f"{_G}drive.apps.readonly": "low",
    f"{_G}drive.install": "low",
    f"{_G}drive.meet.readonly": "app_files",
}

BREADTH_POINTS: dict[str, tuple[int, str]] = {
    "full": (40, "Full access to every Drive file the users can open (drive scope)"),
    "read_all": (30, "Can read every Drive file the users can open (drive.readonly)"),
    "scripts": (30, "Can change Apps Script projects in Drive (drive.scripts)"),
    "editor_all": (30, "Can read and edit every Google Doc, Sheet or Slides file of the users"),
    "read_editor": (20, "Can read every Google Doc, Sheet or Slides file of the users"),
    "read_some": (15, "Can read some Drive content (photos)"),
    "metadata": (10, "Can see Drive file names and metadata"),
    "activity": (8, "Can see Drive activity"),
    "app_files": (5, "Only files the app created or the user opened with it (drive.file)"),
    "app_data": (3, "Only the app's own hidden data folder"),
    "low": (2, "Limited Drive scope"),
    "other": (5, "Other Drive scope"),
}
BREADTH_ORDER = ["full", "read_all", "scripts", "editor_all", "read_editor", "read_some", "metadata", "activity", "app_files", "app_data", "low", "other"]


def normalize_scope(scope: str) -> str:
    value = str(scope or "").strip()
    if value and not value.startswith("http"):
        value = _G + value
    return value


def is_drive_scope(scope: str) -> bool:
    value = normalize_scope(scope)
    return value in SCOPE_BREADTH or value.startswith(f"{_G}drive")


def scope_breadth(scope: str) -> str:
    value = normalize_scope(scope)
    return SCOPE_BREADTH.get(value, "other" if is_drive_scope(value) else "")


def broadest_breadth(scopes: Iterable[str]) -> str:
    breadths = {scope_breadth(scope) for scope in scopes} - {""}
    for breadth in BREADTH_ORDER:
        if breadth in breadths:
            return breadth
    return ""


def classify_ai_app(name: str) -> dict[str, Any]:
    """Whether an app is an AI app, by Hawk AI's AI app catalogue (provider_catalog.resolve_provider)."""

    text = str(name or "").strip()
    if not text:
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False, "ai_capable": False}
    try:
        from app.services.provider_catalog import resolve_provider

        match = resolve_provider({"tool_name": text, "app_name": text})
    except Exception:  # noqa: BLE001 - the catalogue never stops the inventory
        logger.warning("AI app catalogue lookup failed for a Drive app", exc_info=True)
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False, "ai_capable": False}
    if not match.get("catalog_match"):
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False, "ai_capable": False}
    matched_on = list(match.get("matched_on") or [])
    # An embedded copilot matched on an alias alone ("Slack", "Notion") is the host product, not its AI feature.
    alias_only_host = match.get("provider_type") == "embedded_copilot" and matched_on == ["alias_match"]
    return {
        "is_ai": not alias_only_host,
        "ai_app_id": str(match.get("provider_id") or "") or None,
        "catalog_match": True,
        "catalog_name": match.get("provider_name"),
        "provider_type": match.get("provider_type"),
        "matched_on": matched_on,
        "ai_capable": alias_only_host,
    }


def risk_level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_grant(
    *,
    scopes: Iterable[str],
    user_count: int,
    is_ai: bool,
    anonymous: bool,
    display_name: str,
    last_used_at: datetime | None,
    activity_known: bool,
    now: datetime | None = None,
    ai_capable: bool = False,
) -> tuple[int, list[dict[str, Any]]]:
    """A 0-100 risk score and its reasons (each with its points)."""

    reasons: list[dict[str, Any]] = []
    breadth = broadest_breadth(scopes)
    if breadth:
        points, label = BREADTH_POINTS[breadth]
        reasons.append({"code": f"scope_{breadth}", "label": label, "points": points})
    if user_count >= 50:
        reasons.append({"code": "many_users", "label": f"Granted by {user_count} users", "points": 20})
    elif user_count >= 10:
        reasons.append({"code": "several_users", "label": f"Granted by {user_count} users", "points": 12})
    elif user_count >= 2:
        reasons.append({"code": "few_users", "label": f"Granted by {user_count} users", "points": 5})
    if is_ai:
        reasons.append({"code": "ai_app", "label": "AI app or agent (Hawk AI catalogue)", "points": 20})
    elif ai_capable:
        reasons.append({"code": "ai_capable_app", "label": "Product with built-in AI features", "points": 5})
    if anonymous:
        reasons.append({"code": "unverified_app", "label": "App not registered with Google (anonymous client)", "points": 15})
    if not str(display_name or "").strip():
        reasons.append({"code": "unknown_app", "label": "App has no name: identity unknown", "points": 10})
    if activity_known:
        moment = now or datetime.now(timezone.utc)
        if last_used_at is None:
            reasons.append({"code": "unused", "label": f"No use seen in the last {ACTIVITY_LOOKBACK_DAYS} days", "points": 10})
        elif moment - last_used_at > timedelta(days=UNUSED_AFTER_DAYS):
            reasons.append({"code": "unused", "label": f"Not used for more than {UNUSED_AFTER_DAYS} days", "points": 10})
    score = min(100, sum(int(reason["points"]) for reason in reasons))
    return score, reasons


def _parse_time(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _event_param(event: dict[str, Any], name: str) -> Any:
    for parameter in event.get("parameters") or []:
        if parameter.get("name") == name:
            return parameter.get("value") if "value" in parameter else parameter.get("multiValue")
    return None


def aggregate_token_activity(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """client_id -> {last_used_at, last_authorized_at} from Reports API token events."""

    out: dict[str, dict[str, Any]] = {}
    for item in items:
        moment = _parse_time((item.get("id") or {}).get("time"))
        if moment is None:
            continue
        for event in item.get("events") or []:
            client_id = str(_event_param(event, "client_id") or "").strip()
            if not client_id:
                continue
            entry = out.setdefault(client_id, {"last_used_at": None, "last_authorized_at": None})
            name = str(event.get("name") or "").lower()
            key = "last_authorized_at" if name == "authorize" else ("last_used_at" if name in {"activity", "request"} else "")
            if key and (entry[key] is None or moment > entry[key]):
                entry[key] = moment
    return out


def aggregate_tokens(per_user: Iterable[tuple[dict[str, Any], list[dict[str, Any]]]]) -> dict[str, dict[str, Any]]:
    """client_id -> aggregated Drive grant, from (user, tokens) pairs. Tokens without a Drive scope are left out."""

    apps: dict[str, dict[str, Any]] = {}
    for user, tokens in per_user:
        for token in tokens:
            scopes = [normalize_scope(scope) for scope in token.get("scopes") or []]
            drive_scopes = sorted({scope for scope in scopes if is_drive_scope(scope)})
            client_id = str(token.get("clientId") or "").strip()
            if not drive_scopes or not client_id:
                continue
            app = apps.setdefault(
                client_id,
                {
                    "client_id": client_id,
                    "display_text": "",
                    "anonymous": False,
                    "native_app": False,
                    "drive_scopes": set(),
                    "all_scopes": set(),
                    "users": [],
                },
            )
            app["display_text"] = app["display_text"] or str(token.get("displayText") or "")
            app["anonymous"] = app["anonymous"] or bool(token.get("anonymous"))
            app["native_app"] = app["native_app"] or bool(token.get("nativeApp"))
            app["drive_scopes"].update(drive_scopes)
            app["all_scopes"].update(scopes)
            app["users"].append(
                {"user_id": str(user.get("id") or ""), "email": str(user.get("primaryEmail") or ""), "scopes": drive_scopes}
            )
    return apps


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment else None


def grant_view(row: AgentAccessGrant) -> dict[str, Any]:
    """The console's view of a shared agent_access_grants row (Google Workspace or Zoho WorkDrive)."""

    raw = dict(row.raw or {})
    consented = list(row.consented_by or [])
    return {
        "id": row.id,
        "provider": row.provider,
        "connection_id": row.connection_id,
        "external_id": row.external_id,
        "grant_type": row.grant_type,
        "principal_id": row.principal_id,
        "principal_name": row.principal_name,
        "principal_type": row.principal_type,
        "resource_name": row.resource_name,
        "is_ai": bool(row.is_ai),
        "ai_app_id": row.ai_app_id,
        "ai_app_name": row.ai_app_name,
        "scopes": list(row.scopes or []),
        "scope_breadth": raw.get("scope_breadth") or broadest_breadth(row.scopes or []),
        "consent_type": row.consent_type,
        "consented_by": consented,
        "user_count": len([c for c in consented if c.get("user_id")]),
        "risk_score": int(row.risk_score or 0),
        "risk_level": row.risk_level or risk_level(int(row.risk_score or 0)),
        "risk_reasons": list(row.risk_reasons or []),
        "last_used_at": _iso(row.last_sign_in_at),
        "status": row.status,
        "first_seen_at": _iso(row.first_seen_at),
        "last_seen_at": _iso(row.last_seen_at),
        "revoked_at": _iso(row.revoked_at),
        "available_actions": ["revoke_oauth_token"] if row.provider == PROVIDER and row.status == "active" else [],
        "details": {
            k: v
            for k, v in raw.items()
            if k in {"anonymous", "native_app", "activity_known", "last_authorized_at", "catalog", "link", "file_name", "team_folder", "role", "is_password_protected", "allow_download", "is_expired", "created_by", "created_time"}
        },
    }


def sync_google_drive(
    db: Session,
    *,
    connection: DriveAgentAccessConnection,
    client: Any,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Read every user's Drive tokens and the token activity, and upsert the tenant's google_workspace grants."""

    moment = now or datetime.now(timezone.utc)
    config = dict(connection.config or {})
    max_users = int(config.get("max_users") or 20000)
    users_seen = 0
    token_errors = 0
    per_user: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    for user in client.list_users(limit=max_users):
        users_seen += 1
        user_key = str(user.get("id") or user.get("primaryEmail") or "")
        if not user_key:
            continue
        try:
            per_user.append((user, client.list_tokens(user_key)))
        except ProviderHttpError as exc:
            token_errors += 1
            if exc.status in {401, 403} and token_errors == 1 and users_seen == 1:
                raise
    if users_seen and token_errors == users_seen:
        raise ProviderHttpError(f"Could not read any user's OAuth tokens ({token_errors} failed): check the admin.directory.user.security scope.")
    apps = aggregate_tokens(per_user)

    activity_known = True
    activity_error = ""
    try:
        start = (moment - timedelta(days=ACTIVITY_LOOKBACK_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        activity = aggregate_token_activity(client.list_token_activities(start_time=start))
    except ProviderHttpError as exc:
        activity_known = False
        activity = {}
        activity_error = str(exc)

    existing = {
        row.external_id: row
        for row in db.scalars(
            select(AgentAccessGrant).where(
                AgentAccessGrant.tenant_id == connection.tenant_id,
                AgentAccessGrant.provider == PROVIDER,
                AgentAccessGrant.connection_id == connection.id,
            )
        ).all()
    }
    ai_count = 0
    for client_id, app in apps.items():
        seen = activity.get(client_id) or {}
        classification = classify_ai_app(app["display_text"])
        ai_count += int(bool(classification["is_ai"]))
        drive_scopes = sorted(app["drive_scopes"])
        score, reasons = score_grant(
            scopes=drive_scopes,
            user_count=len(app["users"]),
            is_ai=bool(classification["is_ai"]),
            ai_capable=bool(classification.get("ai_capable")),
            anonymous=bool(app["anonymous"]),
            display_name=app["display_text"],
            last_used_at=seen.get("last_used_at"),
            activity_known=activity_known,
            now=moment,
        )
        row = existing.pop(client_id, None)
        if row is None:
            row = AgentAccessGrant(tenant_id=connection.tenant_id, provider=PROVIDER, connection_id=connection.id, external_id=client_id, first_seen_at=moment)
            db.add(row)
        row.provider_tenant_id = str(config.get("customer_id") or "my_customer")
        row.grant_type = "delegated"  # a user's OAuth consent
        row.principal_id = client_id
        row.principal_app_id = client_id
        row.principal_name = (app["display_text"] or client_id)[:512]
        row.principal_type = "anonymous_client" if app["anonymous"] else ("native_app" if app["native_app"] else "oauth_client")
        row.resource_id = "drive"
        row.resource_name = "Google Drive"
        row.publisher_name = ""
        row.publisher_verified = False  # tokens.list does not say; Google's verification status is not in the Admin SDK
        row.is_ai = bool(classification["is_ai"])
        row.ai_app_id = classification.get("ai_app_id")
        row.ai_app_name = str(classification.get("catalog_name") or "") if classification.get("catalog_match") else ""
        row.is_copilot = False
        row.scopes = drive_scopes
        row.consent_type = "Principal"  # per-user consent (tokens.list lists each user's own grant)
        row.consented_by = [{"user_id": u["user_id"], "email": u["email"], "scopes": u["scopes"]} for u in app["users"]]
        row.risk_score = score
        row.risk_level = risk_level(score)
        row.risk_reasons = reasons
        row.last_sign_in_at = seen.get("last_used_at")
        row.last_seen_at = moment
        row.status = "active"
        row.revoked_at = None
        row.raw = {
            "anonymous": bool(app["anonymous"]),
            "native_app": bool(app["native_app"]),
            "all_scopes": sorted(app["all_scopes"]),
            "scope_breadth": broadest_breadth(drive_scopes),
            "last_authorized_at": _iso(seen.get("last_authorized_at")),
            "activity_known": activity_known,
            "catalog": {k: classification.get(k) for k in ("catalog_match", "catalog_name", "provider_type", "matched_on")},
        }
    # Apps no longer holding a Drive token anywhere (revoked outside Hawk AI, or the users left). Only claimed after a
    # sync that read every user's tokens: a partial read proves nothing about the apps it did not see.
    for row in existing.values() if token_errors == 0 else ():
        if row.status == "active":
            row.status = "gone"
            row.consented_by = []
    db.flush()
    return {
        "provider": PROVIDER,
        "users_scanned": users_seen,
        "token_errors": token_errors,
        "apps_with_drive_access": len(apps),
        "ai_apps": ai_count,
        "activity_available": activity_known,
        "activity_error": activity_error,
        "status": "partial" if (token_errors or not activity_known) else "ok",
    }


def list_grants(db: Session, *, tenant_id: str, provider: str = PROVIDER, include_inactive: bool = False) -> list[dict[str, Any]]:
    query = select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == provider)
    if not include_inactive:
        query = query.where(AgentAccessGrant.status == "active")
    views = [grant_view(row) for row in db.scalars(query).all()]
    views.sort(key=lambda view: (-view["risk_score"], view["principal_name"].lower()))
    return views


def get_grant(db: Session, *, tenant_id: str, grant_id: str, provider: str = PROVIDER) -> AgentAccessGrant | None:
    return db.scalar(
        select(AgentAccessGrant).where(
            AgentAccessGrant.id == grant_id,
            AgentAccessGrant.tenant_id == tenant_id,
            AgentAccessGrant.provider == provider,
        )
    )


def block_steps(row: AgentAccessGrant) -> dict[str, Any]:
    """The Admin console steps to block (or limit) the app for the whole domain, which no public API sets."""

    client_id = row.external_id
    return {
        "api_supported": False,
        "why": (
            "Google Workspace API controls (trusted, limited or blocked apps) are set in the Admin console only: the "
            "Admin SDK has no public endpoint that Hawk AI can call to block an app. Revoking tokens removes today's "
            "access, but users can grant it again until the app is blocked."
        ),
        "client_id": client_id,
        "app_name": row.principal_name,
        "steps": [
            "Sign in to admin.google.com as a super admin (or an admin with the Security > API controls privilege).",
            "Go to Security > Access and data control > API controls.",
            'Under "App access control", click "Manage Third-Party App Access".',
            f'Click "Configure new app" (or find the app in the list), and search for the client ID {client_id}.',
            "Select the app, choose the organisational units or groups it applies to (top-level OU for everyone).",
            'Choose "Blocked" (cannot access any Google service) or "Limited" (only unrestricted services), then "Finish".',
            'Optionally, under "Google services", set Drive to "Restricted" so only trusted apps can use Drive scopes.',
            "Back in Hawk AI, revoke the existing tokens for all users so the block takes effect for current grants.",
        ],
        "docs": "https://support.google.com/a/answer/7281227",
    }


class AgentAccessError(Exception):
    def __init__(self, message: str, *, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _plan(row: AgentAccessGrant, user_ids: list[str] | None) -> dict[str, Any]:
    granted = list(row.consented_by or [])
    if user_ids:
        wanted = {str(u) for u in user_ids}
        targets = [user for user in granted if user.get("user_id") in wanted or user.get("email") in wanted]
        unknown = sorted(wanted - {u.get("user_id") for u in targets} - {u.get("email") for u in targets})
    else:
        targets, unknown = granted, []
    return {
        "scope": "selected_users" if user_ids else "all_users",
        "targets": [{"user_id": t.get("user_id"), "email": t.get("email")} for t in targets],
        "unknown_users": unknown,
        "operations": [
            {"method": "DELETE", "path": f"/admin/directory/v1/users/{t.get('user_id')}/tokens/{row.external_id}"} for t in targets
        ],
    }


def preview_revoke(
    db: Session,
    *,
    row: AgentAccessGrant,
    user_ids: list[str] | None,
    actor_user_id: str | None,
    actor_email: str = "",
) -> dict[str, Any]:
    """The dry run: which tokens tokens.delete would remove. Sends nothing to Google; recorded and audit-logged."""

    if row.status != "active":
        raise AgentAccessError(f"This grant is {row.status}; refresh the inventory first.", status_code=409)
    plan = _plan(row, user_ids)
    if not plan["targets"]:
        raise AgentAccessError("None of these users hold a token for this app.", status_code=404)
    now = datetime.now(timezone.utc)
    action = AgentAccessAction(
        tenant_id=row.tenant_id,
        provider=PROVIDER,
        connection_id=row.connection_id,
        grant_id=row.id,
        action=REVOKE_ACTION,
        mode="preview",
        status="previewed",
        target={**plan, "client_id": row.external_id, "principal_name": row.principal_name},
        response={},
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        created_at=now,
    )
    db.add(action)
    db.flush()
    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="integrations.google_workspace.agent_access.revoke_previewed",
        resource_type="agent_access_grant",
        resource_id=row.id,
        payload={
            "preview_id": action.id,
            "client_id": row.external_id,
            "principal_name": row.principal_name,
            "scope": plan["scope"],
            "target_count": len(plan["targets"]),
            "target_user_ids": [t["user_id"] for t in plan["targets"]],
            "dry_run": True,
        },
    )
    return {
        "preview_id": action.id,
        "grant_id": row.id,
        "action": REVOKE_ACTION,
        "client_id": row.external_id,
        "app_name": row.principal_name,
        "dry_run": True,
        "executed": False,
        **plan,
        "expires_at": (now + timedelta(minutes=PREVIEW_VALID_MINUTES)).isoformat(),
        "notes": [
            "Revoking deletes the user's OAuth token for this app (Admin SDK tokens.delete): the app loses access at once.",
            "Users can grant access again unless the app is blocked in the Admin console (see the block steps).",
        ],
    }


def execute_revoke(
    db: Session,
    *,
    row: AgentAccessGrant,
    client: Any | None,
    preview_id: str,
    confirm: bool,
    actor_user_id: str | None,
    actor_email: str = "",
) -> dict[str, Any]:
    """Carry out a previewed revocation: only with confirm=True and an unused preview of this grant, at most 15 minutes old."""

    if not confirm:
        raise AgentAccessError("Confirm the change: confirm must be true.", status_code=400)
    preview = db.scalar(select(AgentAccessAction).where(AgentAccessAction.id == preview_id, AgentAccessAction.tenant_id == row.tenant_id))
    if preview is None or preview.mode != "preview" or preview.grant_id != row.id or preview.action != REVOKE_ACTION:
        raise AgentAccessError("Preview the change first: no matching dry run for this grant.", status_code=409)
    created = _aware(preview.created_at)
    now = datetime.now(timezone.utc)
    if created is None or now - created > timedelta(minutes=PREVIEW_VALID_MINUTES):
        raise AgentAccessError("This preview has expired; preview the change again.", status_code=409)
    used = db.scalar(
        select(AgentAccessAction).where(
            AgentAccessAction.tenant_id == row.tenant_id, AgentAccessAction.preview_id == preview.id, AgentAccessAction.mode == "execute"
        )
    )
    if used is not None:
        raise AgentAccessError("This preview was already used; preview the change again.", status_code=409)
    if row.status != "active":
        raise AgentAccessError(f"This grant is {row.status}; nothing to do.", status_code=409)
    if client is None:
        raise AgentAccessError("Google Drive is not connected.", status_code=409)

    targets = list((preview.target or {}).get("targets") or [])
    results: list[dict[str, Any]] = []
    for target in targets:
        try:
            client.delete_token(str(target["user_id"]), row.external_id)
            results.append({**target, "outcome": "revoked"})
        except ProviderHttpError as exc:
            if exc.status == 404:
                results.append({**target, "outcome": "already_gone"})
            else:
                results.append({**target, "outcome": "failed", "error": str(exc)[:300]})
    done = {r["user_id"] for r in results if r["outcome"] in {"revoked", "already_gone"}}
    failed = [r for r in results if r["outcome"] == "failed"]
    remaining = [user for user in (row.consented_by or []) if user.get("user_id") not in done]
    row.consented_by = remaining
    if not remaining:
        row.status = "revoked"
        row.revoked_at = now
    status = "failed" if failed else "succeeded"
    counts = {
        "revoked": sum(1 for r in results if r["outcome"] == "revoked"),
        "already_gone": sum(1 for r in results if r["outcome"] == "already_gone"),
        "failed": len(failed),
    }
    action = AgentAccessAction(
        tenant_id=row.tenant_id,
        provider=PROVIDER,
        connection_id=row.connection_id,
        grant_id=row.id,
        action=REVOKE_ACTION,
        mode="execute",
        status=status,
        preview_id=preview.id,
        target=dict(preview.target or {}),
        response={"results": results, **counts},
        error="; ".join(r.get("error", "") for r in failed)[:2000],
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        created_at=now,
    )
    db.add(action)
    db.flush()
    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action=f"integrations.google_workspace.agent_access.{REVOKE_ACTION}",
        resource_type="agent_access_grant",
        resource_id=row.id,
        payload={
            "status": status,
            "action_id": action.id,
            "preview_id": preview.id,
            "client_id": row.external_id,
            "principal_name": row.principal_name,
            "target_user_ids": [t.get("user_id") for t in targets],
            "dry_run": False,
            **counts,
            "outcome": "partial" if failed and done else ("failed" if failed else "success"),
        },
    )
    return {
        "preview_id": preview.id,
        "action_id": action.id,
        "grant_id": row.id,
        "app_name": row.principal_name,
        "scope": (preview.target or {}).get("scope"),
        "targets": targets,
        "dry_run": False,
        "executed": True,
        "status": status,
        "results": results,
        "remaining_users": len(remaining),
    }
