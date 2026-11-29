"""The tenant's Google Drive and Zoho WorkDrive connections for agent access (Pillar 3): saving them (credentials
encrypted with the monitoring connectors' Fernet key, app/services/connector_secret_service.py), the public view (never
a secret), the connection test, and running a sync (from "Sync now" or the background job, app/jobs/agent_access_jobs.py).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models.agent_access import AgentAccessAction, AgentAccessGrant
from app.db.models.drive_agent_access import DriveAgentAccessConnection
from app.services import google_drive_agent_access_service as gdrive
from app.services import zoho_workdrive_service as zoho
from app.services.agent_access_http import ProviderHttpError, RetryingHttpClient
from app.services.audit_service import write_audit_log
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets
from app.services.google_workspace_integration_service import (
    GOOGLE_DRIVE_AGENT_ACCESS_SCOPES,
    GoogleWorkspaceDirectoryClient,
    parse_service_account_key,
)


logger = logging.getLogger(__name__)

PROVIDERS = (gdrive.PROVIDER, zoho.PROVIDER)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def make_http(source: str) -> RetryingHttpClient:
    """The HTTP client the provider clients use (tests replace this with a mocked transport)."""

    return RetryingHttpClient(source=source)


def get_connection(db: Session, *, tenant_id: str, provider: str) -> DriveAgentAccessConnection | None:
    return db.scalar(
        select(DriveAgentAccessConnection).where(
            DriveAgentAccessConnection.tenant_id == tenant_id, DriveAgentAccessConnection.provider == provider
        )
    )


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment else None


def public_view(row: DriveAgentAccessConnection | None, *, provider: str) -> dict[str, Any]:
    """What the console shows: settings and status, never a key, secret or token."""

    if row is None:
        return {"provider": provider, "connected": False}
    config = dict(row.config or {})
    view: dict[str, Any] = {
        "provider": provider,
        "connected": True,
        "enabled": bool(row.enabled),
        "has_credentials": bool(row.encrypted_secrets),
        "sync_interval_minutes": int(row.sync_interval_minutes or 0),
        "last_test_at": _iso(row.last_test_at),
        "last_test_status": row.last_test_status,
        "last_test_detail": row.last_test_detail,
        "last_sync_at": _iso(row.last_sync_at),
        "last_sync_status": row.last_sync_status,
        "last_sync_error": row.last_sync_error,
        "inventory": dict(row.inventory or {}),
    }
    if provider == gdrive.PROVIDER:
        view["settings"] = {
            "admin_email": config.get("admin_email", ""),
            "customer_id": config.get("customer_id", "my_customer"),
            "service_account_email": config.get("service_account_email", ""),
            # The DWD client ID is what the admin authorises in the Admin console: not a secret.
            "service_account_client_id": config.get("service_account_client_id", ""),
        }
    else:
        view["settings"] = {
            "data_centre": config.get("data_centre", "us"),
            "team_id": config.get("team_id", ""),
            "client_id_hint": ("…" + str(config["client_id_hint_source"])) if config.get("client_id_hint_source") else "",
            "api_domain": config.get("api_domain", ""),
        }
    return view


def setup_guide(provider: str) -> dict[str, Any]:
    if provider == gdrive.PROVIDER:
        return {
            "provider": provider,
            "scopes": list(GOOGLE_DRIVE_AGENT_ACCESS_SCOPES),
            "scope_reasons": {
                GOOGLE_DRIVE_AGENT_ACCESS_SCOPES[0]: "List the domain's users (users.list).",
                GOOGLE_DRIVE_AGENT_ACCESS_SCOPES[1]: "List and revoke each user's third-party OAuth tokens (tokens.list, tokens.delete). Google has no read-only token scope.",
                GOOGLE_DRIVE_AGENT_ACCESS_SCOPES[2]: "Read the token audit log for when each app was last used (Reports API).",
            },
            "steps": [
                "In Google Cloud console (console.cloud.google.com), create or pick a project and enable the Admin SDK API.",
                "IAM & Admin > Service accounts > Create service account (no project roles are needed).",
                "Open the service account > Keys > Add key > Create new key > JSON, and download it. Keep it secret.",
                "Note the service account's Unique ID (OAuth 2 client ID): this is the domain-wide delegation client ID.",
                "In admin.google.com (super admin): Security > Access and data control > API controls > Manage Domain Wide Delegation > Add new.",
                "Enter the client ID and exactly these OAuth scopes, comma-separated: " + ",".join(GOOGLE_DRIVE_AGENT_ACCESS_SCOPES),
                "Choose the admin Hawk AI acts as: a super admin, or an admin whose role has Users > Read, Security > User Security Management and Reports.",
                "Paste the JSON key and that admin's email here, save, then Test connection. Changes in the Admin console can take a few minutes to apply.",
            ],
            "least_privilege_note": (
                "These three scopes are the minimum for the inventory and revocation. Hawk AI asks for no Drive scope: it "
                "never reads file content. Revocation needs admin.directory.user.security, which is also needed to list tokens."
            ),
        }
    return {
        "provider": provider,
        "scopes": list(zoho.ZOHO_WORKDRIVE_SCOPES),
        "data_centres": [{"code": code, "label": item["label"], "accounts": item["accounts"]} for code, item in zoho.DATA_CENTRES.items()],
        "steps": [
            "Sign in as a WorkDrive team admin to the Zoho API Console of your data centre (api-console.zoho.com, .eu, .in, .com.au, .jp, zohocloud.ca, .sa, .uk, .ae or .com.cn).",
            "Add Client > Self Client > Create. Copy the Client ID and Client Secret.",
            "Generate Code: paste these scopes, comma-separated: " + ",".join(zoho.ZOHO_WORKDRIVE_SCOPES) + "; choose the longest time duration (10 minutes); description \"Hawk AI\"; select the WorkDrive team if asked.",
            "Within the code's validity, paste the data centre, Client ID, Client Secret and the generated code here and save: Hawk AI exchanges the code for a refresh token and keeps only that, encrypted.",
            "Optional: the WorkDrive team ID (from the WorkDrive URL or Admin Console); otherwise Hawk AI uses the admin's first team.",
            "Test connection, then Sync now.",
        ],
        "limitations": zoho.manual_review_checklist("us")["why"],
    }


def save_google(db: Session, *, tenant_id: str, actor_user_id: str | None, payload: dict[str, Any]) -> DriveAgentAccessConnection:
    admin_email = str(payload.get("admin_email") or "").strip().lower()
    if not _EMAIL.match(admin_email):
        raise ValueError("Enter the email of the Workspace admin Hawk AI acts as.")
    customer_id = str(payload.get("customer_id") or "my_customer").strip() or "my_customer"
    if not re.match(r"^[A-Za-z0-9_]{1,64}$", customer_id):
        raise ValueError("The customer ID is letters and digits (or my_customer).")
    row = get_connection(db, tenant_id=tenant_id, provider=gdrive.PROVIDER)
    raw_key = payload.get("service_account_json")
    secrets = decrypt_connector_secrets(row.encrypted_secrets) if row is not None and row.encrypted_secrets else {}
    if raw_key:
        secrets = {"service_account": parse_service_account_key(raw_key)}
    if not secrets.get("service_account"):
        raise ValueError("Paste the service account JSON key.")
    sa = secrets["service_account"]
    created = row is None
    if row is None:
        row = DriveAgentAccessConnection(tenant_id=tenant_id, provider=gdrive.PROVIDER, config={}, inventory={})
        db.add(row)
    row.config = {
        "admin_email": admin_email,
        "customer_id": customer_id,
        "service_account_email": sa["client_email"],
        "service_account_client_id": sa["client_id"],
        "max_users": int(payload.get("max_users") or (row.config or {}).get("max_users") or 20000),
    }
    row.encrypted_secrets = encrypt_connector_secrets(secrets)
    row.enabled = bool(payload.get("enabled", True))
    row.sync_interval_minutes = _interval(payload.get("sync_interval_minutes"), row.sync_interval_minutes)
    row.last_test_status = "never"
    row.last_test_detail = ""
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user",
        action="agent_access.connection.saved",
        resource_type="drive_agent_access_connection",
        resource_id=row.id,
        payload={"provider": gdrive.PROVIDER, "created": created, "admin_email": admin_email, "key_replaced": bool(raw_key)},
    )
    return row


def save_zoho(db: Session, *, tenant_id: str, actor_user_id: str | None, payload: dict[str, Any]) -> DriveAgentAccessConnection:
    dc = str(payload.get("data_centre") or "us").strip().lower()
    zoho.data_centre(dc)
    team_id = str(payload.get("team_id") or "").strip()
    if team_id and not re.match(r"^[A-Za-z0-9_-]{1,64}$", team_id):
        raise ValueError("The WorkDrive team ID is letters and digits.")
    row = get_connection(db, tenant_id=tenant_id, provider=zoho.PROVIDER)
    secrets = decrypt_connector_secrets(row.encrypted_secrets) if row is not None and row.encrypted_secrets else {}
    client_id = str(payload.get("client_id") or "").strip() or secrets.get("client_id", "")
    client_secret = str(payload.get("client_secret") or "").strip() or secrets.get("client_secret", "")
    if not client_id or not client_secret:
        raise ValueError("Enter the Zoho Self Client's Client ID and Client Secret.")
    grant_code = str(payload.get("grant_code") or "").strip()
    refresh_token = str(payload.get("refresh_token") or "").strip()
    api_domain = str((row.config or {}).get("api_domain") or "") if row is not None else ""
    if grant_code:
        exchanged = zoho.exchange_grant_code(make_http("zoho_workdrive"), dc=dc, client_id=client_id, client_secret=client_secret, code=grant_code)
        refresh_token, api_domain = exchanged["refresh_token"], exchanged["api_domain"]
    refresh_token = refresh_token or secrets.get("refresh_token", "")
    if not refresh_token:
        raise ValueError("Paste the code generated for the Self Client (or a refresh token).")
    created = row is None
    if row is None:
        row = DriveAgentAccessConnection(tenant_id=tenant_id, provider=zoho.PROVIDER, config={}, inventory={})
        db.add(row)
    row.config = {
        "data_centre": dc,
        "team_id": team_id,
        "api_domain": api_domain or zoho.DATA_CENTRES[dc]["api"],
        "client_id_hint_source": client_id[-4:],
    }
    row.encrypted_secrets = encrypt_connector_secrets({"client_id": client_id, "client_secret": client_secret, "refresh_token": refresh_token})
    row.enabled = bool(payload.get("enabled", True))
    row.sync_interval_minutes = _interval(payload.get("sync_interval_minutes"), row.sync_interval_minutes)
    row.last_test_status = "never"
    row.last_test_detail = ""
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user",
        action="agent_access.connection.saved",
        resource_type="drive_agent_access_connection",
        resource_id=row.id,
        payload={"provider": zoho.PROVIDER, "created": created, "data_centre": dc, "code_exchanged": bool(grant_code)},
    )
    return row


def _interval(value: Any, current: int | None) -> int:
    try:
        minutes = int(value) if value not in (None, "") else int(current or 360)
    except (TypeError, ValueError):
        minutes = int(current or 360)
    return max(60, min(minutes, 7 * 24 * 60))


def delete_connection(db: Session, *, tenant_id: str, provider: str, actor_user_id: str | None) -> bool:
    row = get_connection(db, tenant_id=tenant_id, provider=provider)
    if row is None:
        return False
    token_revoked = None
    if provider == zoho.PROVIDER and row.encrypted_secrets:
        try:
            secrets = decrypt_connector_secrets(row.encrypted_secrets)
            token_revoked = zoho.revoke_refresh_token(make_http("zoho_workdrive"), dc=(row.config or {}).get("data_centre", "us"), refresh_token=secrets.get("refresh_token", ""))
        except Exception:  # noqa: BLE001 - disconnecting never fails on the provider
            token_revoked = False
    db.execute(delete(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == provider))
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user",
        action="agent_access.connection.deleted",
        resource_type="drive_agent_access_connection",
        resource_id=row.id,
        payload={"provider": provider, "provider_token_revoked": token_revoked},
    )
    db.delete(row)
    db.flush()
    return True


def build_client(row: DriveAgentAccessConnection) -> Any:
    secrets = decrypt_connector_secrets(row.encrypted_secrets)
    config = dict(row.config or {})
    if row.provider == gdrive.PROVIDER:
        if not secrets.get("service_account"):
            raise ValueError("Google Drive has no service account key.")
        return GoogleWorkspaceDirectoryClient(
            service_account=secrets["service_account"],
            admin_email=config.get("admin_email", ""),
            customer_id=config.get("customer_id", "my_customer"),
            http=make_http("google_workspace"),
        )
    if not secrets.get("refresh_token"):
        raise ValueError("Zoho WorkDrive has no refresh token.")
    return zoho.ZohoWorkDriveClient(
        dc=config.get("data_centre", "us"),
        client_id=secrets.get("client_id", ""),
        client_secret=secrets.get("client_secret", ""),
        refresh_token=secrets["refresh_token"],
        api_domain=config.get("api_domain", ""),
        http=make_http("zoho_workdrive"),
    )


def _check(name: str, fn: Any) -> dict[str, Any]:
    try:
        detail = fn()
        return {"check": name, "ok": True, "detail": str(detail or "")}
    except ProviderHttpError as exc:
        return {"check": name, "ok": False, "detail": str(exc)[:400]}
    except Exception as exc:  # noqa: BLE001 - a test reports, never raises
        return {"check": name, "ok": False, "detail": type(exc).__name__}


def check_connection(db: Session, *, row: DriveAgentAccessConnection, actor_user_id: str | None, client: Any | None = None) -> dict[str, Any]:
    client = client or build_client(row)
    checks: list[dict[str, Any]] = []
    if row.provider == gdrive.PROVIDER:
        checks.append(_check("Service account can impersonate the admin (domain-wide delegation)", lambda: (client.access_token(), "token issued")[1]))
        first: list[dict[str, Any]] = []
        if checks[-1]["ok"]:
            checks.append(_check("List users (admin.directory.user.readonly)", lambda: (first.extend(client.list_users(page_size=1, limit=1)), f"{len(first)} user read")[1]))
            if first:
                checks.append(_check("List a user's OAuth tokens (admin.directory.user.security)", lambda: f"{len(client.list_tokens(str(first[0].get('id'))))} tokens"))
            start = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            checks.append(_check("Read token audit events (admin.reports.audit.readonly)", lambda: (next(iter(client.list_token_activities(start_time=start, page_size=1, max_pages=1)), None), "reports readable")[1]))
    else:
        me: dict[str, Any] = {}
        checks.append(_check("Refresh token is valid (Zoho accounts server)", lambda: (client.access_token(), "access token issued")[1]))
        if checks[-1]["ok"]:
            checks.append(_check("Read the connected user (WorkDrive.users.READ)", lambda: (me.update(client.me()), "user read")[1]))
            team_id = str((row.config or {}).get("team_id") or "")
            if me and not team_id:
                checks.append(_check("List the user's WorkDrive teams (WorkDrive.team.READ)", lambda: f"{len(client.teams(str(me.get('id') or '')))} teams"))
            elif team_id:
                checks.append(_check("Read team members (WorkDrive.team.READ)", lambda: (next(iter(client.team_members(team_id)), None), "members readable")[1]))
    ok = bool(checks) and all(check["ok"] for check in checks)
    row.last_test_at = datetime.now(timezone.utc)
    row.last_test_status = "ok" if ok else "failed"
    row.last_test_detail = "; ".join(f"{c['check']}: {'ok' if c['ok'] else c['detail']}" for c in checks)[:2000]
    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user",
        action="agent_access.connection.tested",
        resource_type="drive_agent_access_connection",
        resource_id=row.id,
        payload={"provider": row.provider, "outcome": "success" if ok else "failed"},
    )
    db.flush()
    return {"ok": ok, "checks": checks}


def run_sync(db: Session, *, row: DriveAgentAccessConnection, actor_user_id: str | None, actor_type: str = "user", client: Any | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    try:
        client = client or build_client(row)
        if row.provider == gdrive.PROVIDER:
            summary = gdrive.sync_google_drive(db, connection=row, client=client, now=now)
            row.inventory = {**summary, "synced_at": now.isoformat()}
        else:
            summary = zoho.sync_zoho_workdrive(db, connection=row, client=client, now=now)
        row.last_sync_status = summary.get("status", "ok")
        row.last_sync_error = str(summary.get("activity_error") or "; ".join(summary.get("errors") or []))[:2000]
    except (ProviderHttpError, ValueError) as exc:
        summary = {"provider": row.provider, "status": "failed", "error": str(exc)[:400]}
        row.last_sync_status = "failed"
        row.last_sync_error = str(exc)[:2000]
    row.last_sync_at = now
    write_audit_log(
        db,
        tenant_id=row.tenant_id,
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action="agent_access.sync",
        resource_type="drive_agent_access_connection",
        resource_id=row.id,
        payload={"provider": row.provider, "outcome": summary.get("status"), **{k: v for k, v in summary.items() if isinstance(v, (int, bool))}},
    )
    db.flush()
    return summary


def due_connections(db: Session, *, now: datetime | None = None) -> list[DriveAgentAccessConnection]:
    moment = now or datetime.now(timezone.utc)
    rows = db.scalars(select(DriveAgentAccessConnection).where(DriveAgentAccessConnection.enabled.is_(True))).all()
    due = []
    for row in rows:
        last = row.last_sync_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if last is None or moment - last >= timedelta(minutes=int(row.sync_interval_minutes or 360)):
            due.append(row)
    return due


def list_actions(db: Session, *, tenant_id: str, provider: str, limit: int = 100) -> list[dict[str, Any]]:
    """Previews and executions recorded for this provider (agent_access_actions), newest first."""

    rows = db.scalars(
        select(AgentAccessAction)
        .where(AgentAccessAction.tenant_id == tenant_id, AgentAccessAction.provider == provider)
        .order_by(AgentAccessAction.created_at.desc())
        .limit(limit)
    ).all()
    return [
        {
            "id": row.id,
            "grant_id": row.grant_id,
            "action": row.action,
            "mode": row.mode,
            "status": row.status,
            "preview_id": row.preview_id,
            "target": dict(row.target or {}),
            "response": dict(row.response or {}),
            "error": row.error,
            "actor_email": row.actor_email,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]
