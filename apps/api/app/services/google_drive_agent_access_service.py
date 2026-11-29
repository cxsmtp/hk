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

Actions: revoking a client's token for one user or every user (``tokens.delete``), always previewed first (dry run),
executed only with an explicit confirmation, and written to the audit log. Blocking an app for the whole domain is
an Admin console setting (API controls) that Google's public APIs do not let Hawk AI set: Hawk AI gives the exact steps
instead (``block_steps``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.agent_access import AgentAccessGrant
from app.db.models.drive_agent_access import DriveAgentAccessConnection
from app.services.agent_access_http import ProviderHttpError
from app.services.audit_service import write_audit_log


logger = logging.getLogger(__name__)

PROVIDER = "google_drive"
REVOKE_CONFIRM_TEXT = "REVOKE"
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
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False}
    try:
        from app.services.provider_catalog import resolve_provider

        match = resolve_provider({"tool_name": text, "app_name": text})
    except Exception:  # noqa: BLE001 - the catalogue never stops the inventory
        logger.warning("AI app catalogue lookup failed for a Drive app", exc_info=True)
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False}
    if not match.get("catalog_match"):
        return {"is_ai": False, "ai_app_id": None, "catalog_match": False}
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


def _grant_view(row: AgentAccessGrant) -> dict[str, Any]:
    raw = dict(row.raw or {})
    return {
        "id": row.id,
        "provider": row.provider,
        "principal_id": row.principal_id,
        "principal_name": row.principal_name,
        "principal_type": row.principal_type,
        "is_ai": bool(row.is_ai),
        "ai_app_id": row.ai_app_id,
        "scopes": list(row.scopes or []),
        "scope_breadth": broadest_breadth(row.scopes or []) if row.provider == PROVIDER else raw.get("scope_breadth", ""),
        "consent_type": row.consent_type,
        "consented_by": list(row.consented_by or []),
        "user_count": len(row.consented_by or []),
        "risk_score": int(row.risk_score or 0),
        "risk_level": risk_level(int(row.risk_score or 0)),
        "risk_reasons": list(row.risk_reasons or []),
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "details": {k: v for k, v in raw.items() if k in {"anonymous", "native_app", "last_authorized_at", "last_used_at", "catalog", "status", "link", "file_name", "team_folder", "role", "is_password_protected", "allow_download", "is_expired", "created_by", "created_time"}},
    }


def grant_view(row: AgentAccessGrant) -> dict[str, Any]:
    return _grant_view(row)


def sync_google_drive(
    db: Session,
    *,
    connection: DriveAgentAccessConnection,
    client: Any,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Read every user's Drive tokens and the token activity, and upsert the tenant's google_drive grants."""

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
        row.principal_id: row
        for row in db.scalars(
            select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == connection.tenant_id, AgentAccessGrant.provider == PROVIDER)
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
            row = AgentAccessGrant(tenant_id=connection.tenant_id, provider=PROVIDER, principal_id=client_id)
            db.add(row)
        row.principal_name = (app["display_text"] or client_id)[:255]
        row.principal_type = "oauth_app"
        row.is_ai = bool(classification["is_ai"])
        row.ai_app_id = classification.get("ai_app_id")
        row.scopes = drive_scopes
        row.consent_type = "user"
        row.consented_by = [{"user_id": u["user_id"], "email": u["email"], "scopes": u["scopes"]} for u in app["users"]]
        row.risk_score = score
        row.risk_reasons = reasons
        last_used = seen.get("last_used_at")
        row.last_seen_at = last_used or moment
        row.revoked_at = None
        row.raw = {
            "anonymous": bool(app["anonymous"]),
            "native_app": bool(app["native_app"]),
            "all_scopes": sorted(app["all_scopes"]),
            "last_used_at": last_used.isoformat() if last_used else None,
            "last_authorized_at": seen["last_authorized_at"].isoformat() if seen.get("last_authorized_at") else None,
            "catalog": {k: classification.get(k) for k in ("catalog_match", "catalog_name", "provider_type", "matched_on")},
            "status": "granted",
        }
    # Apps no longer holding a Drive token anywhere (revoked outside Hawk AI, or the users left). Only claimed after a
    # sync that read every user's tokens: a partial read proves nothing about the apps it did not see.
    for row in existing.values() if token_errors == 0 else ():
        if row.revoked_at is None:
            row.revoked_at = moment
            row.consented_by = []
            row.raw = {**dict(row.raw or {}), "status": "no_longer_granted"}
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


def list_grants(db: Session, *, tenant_id: str, provider: str = PROVIDER, include_revoked: bool = False) -> list[dict[str, Any]]:
    query = select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == provider)
    if not include_revoked:
        query = query.where(AgentAccessGrant.revoked_at.is_(None))
    rows = db.scalars(query).all()
    views = [_grant_view(row) for row in rows]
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

    client_id = row.principal_id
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


def plan_revoke(row: AgentAccessGrant, *, user_ids: list[str] | None) -> dict[str, Any]:
    granted = list(row.consented_by or [])
    if user_ids:
        wanted = {str(u) for u in user_ids}
        targets = [user for user in granted if user.get("user_id") in wanted or user.get("email") in wanted]
        unknown = sorted(wanted - {u.get("user_id") for u in targets} - {u.get("email") for u in targets})
    else:
        targets, unknown = granted, []
    return {
        "grant_id": row.id,
        "client_id": row.principal_id,
        "app_name": row.principal_name,
        "scope": "selected_users" if user_ids else "all_users",
        "targets": [{"user_id": t.get("user_id"), "email": t.get("email")} for t in targets],
        "unknown_users": unknown,
        "operations": [
            {"method": "DELETE", "path": f"/admin/directory/v1/users/{t.get('user_id')}/tokens/{row.principal_id}"}
            for t in targets
        ],
        "confirm_text": REVOKE_CONFIRM_TEXT,
        "notes": [
            "Revoking deletes the user's OAuth token for this app (Admin SDK tokens.delete): the app loses access at once.",
            "Users can grant access again unless the app is blocked in the Admin console (see the block steps).",
        ],
    }


def revoke(
    db: Session,
    *,
    row: AgentAccessGrant,
    client: Any | None,
    user_ids: list[str] | None,
    dry_run: bool,
    confirm_text: str | None,
    actor_user_id: str | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Preview (dry_run) or execute the revocation; both are written to the audit log."""

    plan = plan_revoke(row, user_ids=user_ids)
    audit_base = {
        "provider": PROVIDER,
        "client_id": row.principal_id,
        "app_name": row.principal_name,
        "scope": plan["scope"],
        "target_count": len(plan["targets"]),
        "target_user_ids": [t["user_id"] for t in plan["targets"]],
    }
    if dry_run:
        write_audit_log(
            db,
            tenant_id=row.tenant_id,
            actor_user_id=actor_user_id,
            actor_type="user",
            action="agent_access.revoke.previewed",
            resource_type="agent_access_grant",
            resource_id=row.id,
            payload={**audit_base, "dry_run": True},
        )
        return {**plan, "dry_run": True, "executed": False}
    if str(confirm_text or "").strip() != REVOKE_CONFIRM_TEXT:
        raise PermissionError(f'Type {REVOKE_CONFIRM_TEXT} to confirm the revocation.')
    if not plan["targets"]:
        raise LookupError("None of these users hold a token for this app.")
    if client is None:
        raise RuntimeError("Google Drive is not connected.")

    results: list[dict[str, Any]] = []
    for target in plan["targets"]:
        try:
            client.delete_token(str(target["user_id"]), row.principal_id)
            results.append({**target, "outcome": "revoked"})
        except ProviderHttpError as exc:
            if exc.status == 404:
                results.append({**target, "outcome": "already_gone"})
            else:
                results.append({**target, "outcome": "failed", "error": str(exc)[:300]})
    done = {r["user_id"] for r in results if r["outcome"] in {"revoked", "already_gone"}}
    remaining = [user for user in (row.consented_by or []) if user.get("user_id") not in done]
    moment = now or datetime.now(timezone.utc)
    row.consented_by = remaining
    if not remaining:
        row.revoked_at = moment
        row.raw = {**dict(row.raw or {}), "status": "revoked"}
    failed = [r for r in results if r["outcome"] == "failed"]
    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user",
        action="agent_access.revoke.executed",
        resource_type="agent_access_grant",
        resource_id=row.id,
        payload={
            **audit_base,
            "dry_run": False,
            "revoked": sum(1 for r in results if r["outcome"] == "revoked"),
            "already_gone": sum(1 for r in results if r["outcome"] == "already_gone"),
            "failed": len(failed),
            "outcome": "partial" if failed and done else ("failed" if failed else "success"),
        },
    )
    db.flush()
    return {**plan, "dry_run": False, "executed": True, "results": results, "remaining_users": len(remaining)}
