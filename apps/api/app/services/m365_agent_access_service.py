"""Agent access & permission controls for Microsoft 365 OneDrive / SharePoint (Pillar 3).

An admin connects their Microsoft 365 tenant with their own Entra app registration (client credentials, admin
consent). Hawk then reads, through Microsoft Graph:

- the delegated permission grants (``oauth2PermissionGrants``) and the application permission assignments
  (``appRoleAssignedTo`` of the Microsoft Graph and SharePoint Online resource service principals) whose scopes give
  access to files (``Files.*``, ``Sites.*`` and SharePoint's ``AllSites.*`` / ``MyFiles.*``);
- the client service principals holding them (name, publisher, verified publisher, enabled), and the users who
  consented to user-level grants;
- optionally, each service principal's last sign-in (beta ``reports/servicePrincipalSignInActivities``: needs
  AuditLog.Read.All and Entra ID P1/P2; skipped honestly when Microsoft refuses it).

Each grant is classified against Hawk's AI app catalogue (app/services/provider_catalog ``resolve_provider``), Copilot
and Copilot Studio principals are flagged, and a risk score is computed with its reasons.

Admins can then revoke a delegated grant, remove an application permission assignment or disable a service principal.
Every change is previewed first (a dry run that sends nothing to Microsoft), executed only with an explicit
confirmation of that preview, and recorded with who, when, what was sent and what Microsoft answered, both in
``agent_access_actions`` and in the audit log.

Graph permissions (Microsoft Graph, application type), least privileged per the Microsoft Graph API reference:

- Read the inventory: ``Application.Read.All`` (service principals, appRoleAssignedTo) and ``Directory.Read.All``
  (list oauth2PermissionGrants, resolve consenting users through directoryObjects/getByIds).
- Revoke a delegated grant: ``DelegatedPermissionGrant.ReadWrite.All``.
- Remove an application permission assignment: ``AppRoleAssignment.ReadWrite.All``.
- Disable a service principal (optional): ``Application.ReadWrite.All`` (``Application.ReadWrite.OwnedBy`` only covers
  apps the Hawk app owns, so it does not help here).
- Last sign-in (optional): ``AuditLog.Read.All``.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.agent_access import AgentAccessAction, AgentAccessGrant
from app.db.models.m365_agent_access import M365AgentAccessConnection
from app.services.audit_service import write_audit_log
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets
from app.services.m365_graph_client import GraphClient, GraphCredentials, GraphError, certificate_thumbprint, token_roles
from app.services.provider_catalog import list_catalog_entries, resolve_provider


logger = logging.getLogger(__name__)

PROVIDER = "m365"

MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
SHAREPOINT_ONLINE_APP_ID = "00000003-0000-0ff1-ce00-000000000000"
FILE_RESOURCES = {
    MICROSOFT_GRAPH_APP_ID: "Microsoft Graph",
    SHAREPOINT_ONLINE_APP_ID: "Office 365 SharePoint Online",
}
# Microsoft's own tenants: service principals whose app is owned here are Microsoft first-party apps.
MICROSOFT_FIRST_PARTY_TENANTS = frozenset({"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"})

REQUIRED_PERMISSIONS = ("Application.Read.All", "Directory.Read.All")
ACTION_PERMISSIONS = {
    "revoke_delegated_grant": "DelegatedPermissionGrant.ReadWrite.All",
    "remove_app_role_assignment": "AppRoleAssignment.ReadWrite.All",
    "disable_service_principal": "Application.ReadWrite.All",
}
OPTIONAL_PERMISSIONS = ("DelegatedPermissionGrant.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All", "AuditLog.Read.All")
# Higher-privileged permissions that also cover a need (from the same API reference pages).
_COVERED_BY = {
    "Application.Read.All": ("Application.ReadWrite.All", "Directory.Read.All", "Directory.ReadWrite.All"),
    "Directory.Read.All": ("Directory.ReadWrite.All",),
    "DelegatedPermissionGrant.ReadWrite.All": ("Directory.ReadWrite.All",),
    "AppRoleAssignment.ReadWrite.All": ("Application.ReadWrite.All",),
    "Application.ReadWrite.All": ("Directory.ReadWrite.All",),
    "AuditLog.Read.All": (),
}

ACTIONS = {
    "revoke_delegated_grant": "Revoke delegated permission grant",
    "remove_app_role_assignment": "Remove application permission",
    "disable_service_principal": "Disable service principal (blocks all its sign-ins)",
}
PREVIEW_VALID_MINUTES = 15
SYNC_INTERVAL_MINUTES_DEFAULT = 360


class AgentAccessError(Exception):
    def __init__(self, message: str, *, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _parse_dt(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return _aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def permission_held(permission: str, granted: list[str] | set[str] | tuple[str, ...]) -> bool:
    held = set(granted or ())
    return permission in held or any(other in held for other in _COVERED_BY.get(permission, ()))


# ---- scopes, classification, risk --------------------------------------------------------------------------------

def is_file_scope(scope: str) -> bool:
    token = str(scope or "").strip().lower()
    return token.startswith(("files.", "sites.", "allsites.", "myfiles."))


def file_scopes(scopes: list[str] | str) -> list[str]:
    items = scopes.split() if isinstance(scopes, str) else list(scopes or [])
    out: list[str] = []
    for item in items:
        item = str(item).strip()
        if item and is_file_scope(item) and item not in out:
            out.append(item)
    return out


def _is_write_scope(scope: str) -> bool:
    token = scope.lower()
    return any(marker in token for marker in ("readwrite", ".write", "fullcontrol", ".manage"))


def _is_tenant_wide_scope(scope: str) -> bool:
    token = scope.lower()
    return token.endswith(".all") or token.startswith("allsites.")


def _homepage_domain(sp: dict) -> str | None:
    homepage = str(sp.get("homepage") or "").strip()
    if not homepage:
        return None
    try:
        return urlsplit(homepage if "://" in homepage else f"https://{homepage}").hostname
    except ValueError:
        return None


def _whole_word_tool_match(provider_id: str, name: str) -> bool:
    """A catalogue tool name on its own counts only as a whole word ('Claude for Outlook' yes, 'McPherson' no for 'mcp')."""

    lowered = name.lower()
    for entry in list_catalog_entries():
        if entry.get("provider_id") != provider_id:
            continue
        for tool in entry.get("known_tool_names") or ():
            tool = str(tool).strip().lower()
            if tool and re.search(rf"(?<![a-z0-9]){re.escape(tool)}(?![a-z0-9])", lowered):
                return True
    return False


def classify_principal(sp: dict) -> dict[str, Any]:
    """Is this service principal an AI app or agent? Matched through Hawk's AI app catalogue (its public lookup,
    ``resolve_provider``), plus Copilot / Copilot Studio heuristics on the principal's name and tags."""

    name = str(sp.get("displayName") or sp.get("appDisplayName") or "").strip()
    tags = [str(tag) for tag in (sp.get("tags") or []) if tag]
    signal: dict[str, Any] = {"tool_name": name, "app_name": name}
    domain = _homepage_domain(sp)
    if domain:
        signal["domain"] = domain
    resolved = resolve_provider(signal) if (name or domain) else {"catalog_match": False}
    matched_on = list(resolved.get("matched_on") or [])
    matched = bool(resolved.get("catalog_match")) and (
        resolved.get("confidence_hint") in {"medium", "high"}
        or "domain_match" in matched_on
        or ("tool_match" in matched_on and _whole_word_tool_match(str(resolved.get("provider_id") or ""), name))
    )
    ai_app_id = str(resolved.get("provider_id")) if matched else None
    ai_app_name = str(resolved.get("provider_name") or "") if matched else ""
    lowered = name.lower()
    tag_text = " ".join(tags).lower()
    owner = str(sp.get("appOwnerOrganizationId") or "").lower()
    copilot_studio = ai_app_id == "microsoft_copilot_studio" or "copilot studio" in lowered or "power virtual agents" in lowered or "powervirtualagents" in tag_text
    copilot = copilot_studio or ai_app_id == "microsoft_copilot" or ("copilot" in lowered and owner in MICROSOFT_FIRST_PARTY_TENANTS) or "copilot" in tag_text
    if copilot_studio and matched and ai_app_id == "microsoft_copilot":
        ai_app_id, ai_app_name = "microsoft_copilot_studio", "Microsoft Copilot Studio"
    if copilot and not matched:
        ai_app_id = "microsoft_copilot_studio" if copilot_studio else "microsoft_copilot"
        ai_app_name = "Microsoft Copilot Studio" if copilot_studio else "Microsoft Copilot"
        matched = True
    return {
        "is_ai": matched,
        "ai_app_id": ai_app_id,
        "ai_app_name": ai_app_name,
        "is_copilot": bool(copilot),
        "copilot_kind": ("copilot_studio_agent" if copilot_studio else "copilot") if copilot else None,
        "matched_on": list(resolved.get("matched_on") or []) if matched else [],
    }


def publisher_info(sp: dict) -> tuple[str, bool]:
    verified = sp.get("verifiedPublisher") if isinstance(sp.get("verifiedPublisher"), dict) else {}
    owner = str(sp.get("appOwnerOrganizationId") or "").lower()
    first_party = owner in MICROSOFT_FIRST_PARTY_TENANTS
    name = str((verified or {}).get("displayName") or sp.get("publisherName") or ("Microsoft" if first_party else "")).strip()
    is_verified = bool((verified or {}).get("verifiedPublisherId")) or first_party
    return name, is_verified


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
    scopes: list[str],
    grant_type: str,
    consent_type: str,
    publisher_verified: bool,
    is_ai: bool,
    is_copilot: bool = False,
    last_sign_in_at: datetime | None,
    sign_in_known: bool,
    unused_days: int = 90,
    account_enabled: bool | None = True,
    now: datetime | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """A 0-100 risk score for one grant, with the reasons that make it up (code, label, points)."""

    now = now or _now()
    reasons: list[dict[str, Any]] = []

    def add(code: str, label: str, points: int) -> None:
        reasons.append({"code": code, "label": label, "points": points})

    everyone = grant_type == "application" or consent_type == "AllPrincipals"
    write = [s for s in scopes if _is_write_scope(s)]
    wide_write = [s for s in write if _is_tenant_wide_scope(s)]
    if wide_write and everyone:
        add("tenant_wide_write", f"Tenant-wide write access to files ({', '.join(wide_write)})", 40)
    elif write:
        add("write_access", f"Write access to files ({', '.join(write)})", 20)
    elif any(_is_tenant_wide_scope(s) for s in scopes) and everyone:
        add("tenant_wide_read", "Tenant-wide read access to files", 15)
    if any(s.lower() == "sites.fullcontrol.all" or s.lower() == "allsites.fullcontrol" for s in scopes):
        add("full_control", "Full control of every SharePoint site", 10)
    if grant_type == "application":
        add("app_only", "Application permission: works without any signed-in user", 5)
    if not publisher_verified:
        add("unverified_publisher", "Publisher is not verified by Microsoft", 20)
    if is_ai:
        add("ai_app", "AI app or agent (Copilot / Copilot Studio)" if is_copilot else "AI app or agent", 20)
    if sign_in_known:
        last = _aware(last_sign_in_at)
        if last is None:
            add("never_used", f"No sign-in recorded (unused for at least {unused_days} days or never)", 15)
        elif (now - last) > timedelta(days=unused_days):
            add("unused", f"Unused for {(now - last).days} days", 15)
    if account_enabled is False:
        add("principal_disabled", "Service principal is disabled (cannot sign in)", -20)
    score = max(0, min(100, sum(int(r["points"]) for r in reasons)))
    return score, reasons


# ---- connection --------------------------------------------------------------------------------------------------

def _credentials(connection: M365AgentAccessConnection) -> GraphCredentials:
    try:
        secrets = decrypt_connector_secrets(connection.encrypted_secrets)
    except ValueError as exc:
        raise AgentAccessError("The stored credential could not be decrypted; enter it again.") from exc
    return GraphCredentials(
        directory_tenant_id=connection.directory_tenant_id,
        client_id=connection.client_id,
        client_secret=secrets.get("client_secret"),
        certificate_pem=secrets.get("certificate_pem"),
        private_key_pem=secrets.get("private_key_pem"),
    )


# Tests (and only tests) swap this for a GraphClient over a mocked transport.
ClientFactory = Callable[[GraphCredentials], GraphClient]
_client_factory: ClientFactory = lambda credentials: GraphClient(credentials)  # noqa: E731


def set_client_factory(factory: ClientFactory | None) -> None:
    global _client_factory
    _client_factory = factory or (lambda credentials: GraphClient(credentials))


def _client(connection: M365AgentAccessConnection) -> GraphClient:
    return _client_factory(_credentials(connection))


def get_connection(db: Session, tenant_id: str, connection_id: str) -> M365AgentAccessConnection:
    row = db.scalar(select(M365AgentAccessConnection).where(M365AgentAccessConnection.id == connection_id, M365AgentAccessConnection.tenant_id == tenant_id))
    if row is None:
        raise AgentAccessError("Microsoft 365 connection not found", status_code=404)
    return row


def list_connections(db: Session, tenant_id: str) -> list[M365AgentAccessConnection]:
    return list(db.scalars(select(M365AgentAccessConnection).where(M365AgentAccessConnection.tenant_id == tenant_id).order_by(M365AgentAccessConnection.created_at)).all())


def save_connection(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str | None,
    directory_tenant_id: str,
    client_id: str,
    credential_type: str,
    client_secret: str | None = None,
    certificate_pem: str | None = None,
    private_key_pem: str | None = None,
    display_name: str = "",
    connection_id: str | None = None,
    sync_interval_minutes: int | None = None,
    unused_days: int | None = None,
) -> M365AgentAccessConnection:
    directory = str(directory_tenant_id or "").strip()
    client = str(client_id or "").strip()
    if not directory or not client:
        raise AgentAccessError("Directory (tenant) ID and Application (client) ID are required.")
    if len(directory) > 128 or len(client) > 64 or "/" in directory:
        raise AgentAccessError("Directory (tenant) ID or Application (client) ID is not valid.")
    kind = str(credential_type or "client_secret").strip().lower()
    if kind not in {"client_secret", "certificate"}:
        raise AgentAccessError("credential_type must be client_secret or certificate.")

    row: M365AgentAccessConnection | None = None
    if connection_id:
        row = get_connection(db, tenant_id, connection_id)
    else:
        row = db.scalar(select(M365AgentAccessConnection).where(M365AgentAccessConnection.tenant_id == tenant_id, M365AgentAccessConnection.directory_tenant_id == directory))

    secrets: dict[str, str] | None = None
    hint = ""
    if kind == "client_secret" and str(client_secret or "").strip():
        value = str(client_secret).strip()
        secrets = {"client_secret": value}
        hint = f"secret ending …{value[-4:]}" if len(value) >= 8 else "secret saved"
    elif kind == "certificate" and str(certificate_pem or "").strip() and str(private_key_pem or "").strip():
        cert = str(certificate_pem).strip()
        try:
            thumb = certificate_thumbprint(cert)
        except Exception as exc:  # noqa: BLE001
            raise AgentAccessError("The certificate is not a valid PEM certificate.") from exc
        secrets = {"certificate_pem": cert, "private_key_pem": str(private_key_pem).strip()}
        hint = f"certificate {thumb}"
    elif row is None or row.credential_type != kind or not row.encrypted_secrets:
        raise AgentAccessError("A client secret, or a certificate with its private key, is required.")

    created = row is None
    if row is None:
        row = M365AgentAccessConnection(tenant_id=tenant_id, created_by=actor_user_id, granted_permissions=[], last_test_result={}, last_sync_summary={})
        db.add(row)
    row.directory_tenant_id = directory
    row.client_id = client
    row.credential_type = kind
    row.display_name = (display_name or "").strip()[:255] or row.display_name or "Microsoft 365"
    if secrets is not None:
        row.encrypted_secrets = encrypt_connector_secrets(secrets)
        row.credential_hint = hint
        row.status = "pending"
    if sync_interval_minutes is not None:
        row.sync_interval_minutes = max(60, min(int(sync_interval_minutes), 7 * 24 * 60))
    if unused_days is not None:
        row.unused_days = max(1, min(int(unused_days), 3650))
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="integrations.m365.connection_created" if created else "integrations.m365.connection_updated",
        resource_type="m365_agent_access_connection",
        resource_id=row.id,
        payload={"directory_tenant_id": directory, "client_id": client, "credential_type": kind, "credential_changed": secrets is not None},
    )
    return row


def delete_connection(db: Session, *, tenant_id: str, connection_id: str, actor_user_id: str | None) -> None:
    row = get_connection(db, tenant_id, connection_id)
    for grant in db.scalars(select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == PROVIDER, AgentAccessGrant.connection_id == row.id)).all():
        db.delete(grant)
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="integrations.m365.connection_deleted",
        resource_type="m365_agent_access_connection",
        resource_id=row.id,
        payload={"directory_tenant_id": row.directory_tenant_id, "client_id": row.client_id},
    )
    db.delete(row)
    db.flush()


def check_connection(db: Session, *, tenant_id: str, connection_id: str, actor_user_id: str | None) -> dict[str, Any]:
    """Sign in, read the permissions Microsoft put in the token, and try one read of each inventory API."""

    row = get_connection(db, tenant_id, connection_id)
    checks: list[dict[str, Any]] = []
    granted: list[str] = []
    ok = False
    error = ""
    try:
        with _client(row) as client:
            token = client.access_token()
            granted = token_roles(token)
            checks.append({"check": "sign_in", "ok": True, "detail": "Signed in with the client-credentials grant."})
            for check, path, params in (
                ("list_service_principals", "servicePrincipals", {"$top": "1", "$select": "id"}),
                ("list_delegated_grants", "oauth2PermissionGrants", {"$top": "1"}),
            ):
                try:
                    client.get(path, params=params)
                    checks.append({"check": check, "ok": True, "detail": f"GET /{path} answered."})
                except GraphError as exc:
                    checks.append({"check": check, "ok": False, "detail": str(exc)})
        ok = all(item["ok"] for item in checks)
    except GraphError as exc:
        error = str(exc)
        checks.append({"check": "sign_in", "ok": False, "detail": error})
    missing_required = [perm for perm in REQUIRED_PERMISSIONS if not permission_held(perm, granted)]
    missing_optional = [perm for perm in OPTIONAL_PERMISSIONS if not permission_held(perm, granted)]
    result = {
        "ok": ok and not missing_required,
        "checked_at": _now().isoformat(),
        "granted_permissions": granted,
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "actions_available": {action: permission_held(perm, granted) for action, perm in ACTION_PERMISSIONS.items()},
        "checks": checks,
        "error": error,
    }
    row.last_test_at = _now()
    row.last_test_result = result
    row.granted_permissions = granted
    row.status = "connected" if result["ok"] else "error"
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human" if actor_user_id else "system",
        action="integrations.m365.connection_tested",
        resource_type="m365_agent_access_connection",
        resource_id=row.id,
        payload={"ok": result["ok"], "missing_required": missing_required, "error": error[:300]},
    )
    return result


# ---- sync --------------------------------------------------------------------------------------------------------

@dataclass
class SyncResult:
    status: str
    grants_seen: int
    file_grants: int
    ai_grants: int
    gone: int
    warnings: list[str]
    retries: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "grants_seen": self.grants_seen,
            "file_grants": self.file_grants,
            "ai_grants": self.ai_grants,
            "gone": self.gone,
            "warnings": self.warnings,
            "retries": self.retries,
        }


_SP_SELECT = "id,appId,displayName,accountEnabled,servicePrincipalType,publisherName,verifiedPublisher,appOwnerOrganizationId,tags,homepage"


def _get_by_ids(client: GraphClient, ids: list[str], types: list[str]) -> dict[str, dict]:
    found: dict[str, dict] = {}
    unique = [i for i in dict.fromkeys(ids) if i]
    for start in range(0, len(unique), 1000):
        chunk = unique[start : start + 1000]
        response = client.request("POST", "directoryObjects/getByIds", json_body={"ids": chunk, "types": types})
        for item in response.body.get("value") or []:
            if isinstance(item, dict) and item.get("id"):
                found[str(item["id"])] = item
    return found


def _sign_in_activity(client: GraphClient) -> tuple[dict[str, datetime | None], str]:
    """appId -> last sign-in, from the beta servicePrincipalSignInActivities report. ('', reason) when unavailable."""

    try:
        rows = client.get_all("reports/servicePrincipalSignInActivities", version="beta")
    except GraphError as exc:
        return {}, f"Last sign-in unavailable ({exc.status_code or 'error'}): needs AuditLog.Read.All and Entra ID P1/P2."
    out: dict[str, datetime | None] = {}
    for row in rows:
        app_id = str(row.get("appId") or "")
        if not app_id:
            continue
        last = row.get("lastSignInActivity") if isinstance(row.get("lastSignInActivity"), dict) else {}
        out[app_id] = _parse_dt((last or {}).get("lastSignInDateTime"))
    return out, ""


def sync_connection(db: Session, *, tenant_id: str, connection_id: str, actor_user_id: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    row = get_connection(db, tenant_id, connection_id)
    now = now or _now()
    warnings: list[str] = []
    try:
        with _client(row) as client:
            result = _sync(db, row, client, now=now, warnings=warnings)
    except GraphError as exc:
        row.last_sync_at = now
        row.last_sync_status = "error"
        row.last_sync_error = str(exc)[:1000]
        db.flush()
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human" if actor_user_id else "system",
            action="integrations.m365.sync_failed",
            resource_type="m365_agent_access_connection",
            resource_id=row.id,
            payload={"error": str(exc)[:300]},
        )
        raise AgentAccessError(f"Sync failed: {exc}", status_code=502) from None
    row.last_sync_at = now
    row.last_sync_status = result.status
    row.last_sync_error = "; ".join(warnings)[:1000]
    row.last_sync_summary = result.as_dict()
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human" if actor_user_id else "system",
        action="integrations.m365.synced",
        resource_type="m365_agent_access_connection",
        resource_id=row.id,
        payload=result.as_dict(),
    )
    return result.as_dict()


def _sync(db: Session, connection: M365AgentAccessConnection, client: GraphClient, *, now: datetime, warnings: list[str]) -> SyncResult:
    token = client.access_token()
    roles = token_roles(token)
    if roles:
        connection.granted_permissions = roles

    # 1. The resource service principals (Microsoft Graph, SharePoint Online) and their app roles.
    resources: dict[str, dict] = {}
    for app_id, label in FILE_RESOURCES.items():
        found = client.get_all("servicePrincipals", params={"$filter": f"appId eq '{app_id}'", "$select": "id,appId,displayName,appRoles"})
        if found:
            sp = found[0]
            sp["_label"] = label
            resources[str(sp["id"])] = sp
        else:
            warnings.append(f"{label} has no service principal in this tenant.")

    records: list[dict[str, Any]] = []
    seen = 0
    for resource_id, resource in resources.items():
        # 2. Delegated grants on this resource.
        delegated = client.get_all("oauth2PermissionGrants", params={"$filter": f"resourceId eq '{resource_id}'"})
        seen += len(delegated)
        for grant in delegated:
            scopes = file_scopes(str(grant.get("scope") or ""))
            if not scopes:
                continue
            records.append({
                "external_id": str(grant.get("id")),
                "grant_type": "delegated",
                "principal_id": str(grant.get("clientId") or ""),
                "resource": resource,
                "scopes": scopes,
                "consent_type": str(grant.get("consentType") or ""),
                "user_id": str(grant.get("principalId") or "") if grant.get("consentType") == "Principal" else "",
                "raw": {k: grant.get(k) for k in ("id", "clientId", "consentType", "principalId", "resourceId", "scope")},
            })
        # 3. Application permission assignments on this resource.
        roles_by_id = {str(role.get("id")): str(role.get("value") or "") for role in (resource.get("appRoles") or []) if isinstance(role, dict)}
        assignments = client.get_all(f"servicePrincipals/{quote(resource_id, safe='')}/appRoleAssignedTo")
        seen += len(assignments)
        for assignment in assignments:
            if str(assignment.get("principalType") or "") != "ServicePrincipal":
                continue
            value = roles_by_id.get(str(assignment.get("appRoleId") or ""), "")
            scopes = file_scopes([value]) if value else []
            if not scopes:
                continue
            records.append({
                "external_id": str(assignment.get("id")),
                "grant_type": "application",
                "principal_id": str(assignment.get("principalId") or ""),
                "principal_name": str(assignment.get("principalDisplayName") or ""),
                "resource": resource,
                "scopes": scopes,
                "consent_type": "Application",
                "user_id": "",
                "raw": {k: assignment.get(k) for k in ("id", "appRoleId", "principalId", "principalDisplayName", "principalType", "resourceId", "createdDateTime")}
                | {"appRoleValue": value},
            })

    # 4. The client service principals and the consenting users.
    principals: dict[str, dict] = {}
    users: dict[str, dict] = {}
    principal_ids = [r["principal_id"] for r in records]
    user_ids = [r["user_id"] for r in records if r["user_id"]]
    try:
        if principal_ids:
            principals = _get_by_ids(client, principal_ids, ["servicePrincipal"])
        if user_ids:
            users = _get_by_ids(client, user_ids, ["user"])
    except GraphError as exc:
        warnings.append(f"Could not resolve principals or users ({exc.status_code}); names may be missing. Directory.Read.All is required.")

    # 5. Last sign-in, when the tenant allows it.
    sign_ins, sign_in_warning = _sign_in_activity(client)
    sign_in_known = not sign_in_warning
    if sign_in_warning:
        warnings.append(sign_in_warning)

    existing = {
        g.external_id: g
        for g in db.scalars(select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == connection.tenant_id, AgentAccessGrant.provider == PROVIDER, AgentAccessGrant.connection_id == connection.id)).all()
    }
    touched: set[str] = set()
    ai_count = 0
    for record in records:
        sp = principals.get(record["principal_id"], {})
        sp_view = {**sp}
        if not sp_view.get("displayName") and record.get("principal_name"):
            sp_view["displayName"] = record["principal_name"]
        classification = classify_principal(sp_view)
        publisher, verified = publisher_info(sp)
        app_id = str(sp.get("appId") or "")
        last_sign_in = sign_ins.get(app_id) if sign_in_known else None
        account_enabled = sp.get("accountEnabled") if isinstance(sp.get("accountEnabled"), bool) else None
        score, reasons = score_grant(
            scopes=record["scopes"],
            grant_type=record["grant_type"],
            consent_type=record["consent_type"],
            publisher_verified=verified,
            is_ai=classification["is_ai"],
            is_copilot=classification["is_copilot"],
            last_sign_in_at=last_sign_in,
            sign_in_known=sign_in_known and bool(app_id),
            unused_days=connection.unused_days or 90,
            account_enabled=account_enabled,
            now=now,
        )
        if record["consent_type"] == "AllPrincipals":
            consented_by = [{"kind": "admin", "label": "All users (admin consent)"}]
        elif record["consent_type"] == "Application":
            consented_by = [{"kind": "admin", "label": "Administrator (application permission)"}]
        else:
            user = users.get(record["user_id"], {})
            consented_by = [{
                "kind": "user",
                "id": record["user_id"],
                "label": str(user.get("userPrincipalName") or user.get("mail") or user.get("displayName") or record["user_id"]),
                "display_name": str(user.get("displayName") or ""),
            }]
        resource = record["resource"]
        grant = existing.get(record["external_id"])
        if grant is None:
            grant = AgentAccessGrant(
                tenant_id=connection.tenant_id,
                provider=PROVIDER,
                connection_id=connection.id,
                external_id=record["external_id"],
                first_seen_at=now,
            )
            db.add(grant)
            existing[record["external_id"]] = grant
        grant.provider_tenant_id = connection.directory_tenant_id
        grant.grant_type = record["grant_type"]
        grant.principal_id = record["principal_id"]
        grant.principal_app_id = app_id
        grant.principal_name = str(sp_view.get("displayName") or record["principal_id"])[:512]
        grant.principal_type = str(sp.get("servicePrincipalType") or "")[:64]
        grant.resource_id = str(resource.get("id") or "")
        grant.resource_name = str(resource.get("_label") or resource.get("displayName") or "")
        grant.publisher_name = publisher[:255]
        grant.publisher_verified = verified
        grant.is_ai = classification["is_ai"]
        grant.ai_app_id = classification["ai_app_id"]
        grant.ai_app_name = classification["ai_app_name"]
        grant.is_copilot = classification["is_copilot"]
        grant.scopes = record["scopes"]
        grant.consent_type = record["consent_type"]
        grant.consented_by = consented_by
        grant.risk_score = score
        grant.risk_level = risk_level(score)
        grant.risk_reasons = reasons
        grant.account_enabled = account_enabled
        grant.last_sign_in_at = last_sign_in
        grant.last_seen_at = now
        if grant.status != "revoked" or grant.revoked_at is None:
            grant.status = "active"
        grant.raw = {
            "grant": record["raw"],
            "principal": {k: sp.get(k) for k in ("id", "appId", "displayName", "servicePrincipalType", "publisherName", "verifiedPublisher", "appOwnerOrganizationId", "tags", "homepage", "accountEnabled")},
            "classification": {"copilot_kind": classification["copilot_kind"], "matched_on": classification["matched_on"]},
            "sign_in_known": sign_in_known,
        }
        touched.add(record["external_id"])
        if classification["is_ai"]:
            ai_count += 1
    gone = 0
    for external_id, grant in existing.items():
        if external_id not in touched and grant.status == "active":
            grant.status = "gone"
            gone += 1
    db.flush()
    return SyncResult(
        status="partial" if warnings else "ok",
        grants_seen=seen,
        file_grants=len(records),
        ai_grants=ai_count,
        gone=gone,
        warnings=warnings,
        retries=client.retries_done,
    )


def due_connections(db: Session, *, now: datetime | None = None) -> list[M365AgentAccessConnection]:
    now = now or _now()
    rows = db.scalars(select(M365AgentAccessConnection).where(M365AgentAccessConnection.enabled.is_(True))).all()
    due = []
    for row in rows:
        if not row.encrypted_secrets:
            continue
        last = _aware(row.last_sync_at)
        if last is None or (now - last) >= timedelta(minutes=max(60, int(row.sync_interval_minutes or SYNC_INTERVAL_MINUTES_DEFAULT))):
            due.append(row)
    return due


# ---- inventory views ---------------------------------------------------------------------------------------------

def grant_view(grant: AgentAccessGrant) -> dict[str, Any]:
    actions = []
    if grant.status == "active":
        actions.append("revoke_delegated_grant" if grant.grant_type == "delegated" else "remove_app_role_assignment")
        if grant.account_enabled is not False:
            actions.append("disable_service_principal")
    return {
        "id": grant.id,
        "provider": grant.provider,
        "connection_id": grant.connection_id,
        "provider_tenant_id": grant.provider_tenant_id,
        "external_id": grant.external_id,
        "grant_type": grant.grant_type,
        "principal_id": grant.principal_id,
        "principal_app_id": grant.principal_app_id,
        "principal_name": grant.principal_name,
        "principal_type": grant.principal_type,
        "resource_name": grant.resource_name,
        "publisher_name": grant.publisher_name,
        "publisher_verified": grant.publisher_verified,
        "is_ai": grant.is_ai,
        "ai_app_id": grant.ai_app_id,
        "ai_app_name": grant.ai_app_name,
        "is_copilot": grant.is_copilot,
        "scopes": list(grant.scopes or []),
        "consent_type": grant.consent_type,
        "consented_by": list(grant.consented_by or []),
        "risk_score": grant.risk_score,
        "risk_level": grant.risk_level,
        "risk_reasons": list(grant.risk_reasons or []),
        "account_enabled": grant.account_enabled,
        "last_sign_in_at": grant.last_sign_in_at.isoformat() if grant.last_sign_in_at else None,
        "sign_in_known": bool((grant.raw or {}).get("sign_in_known")),
        "status": grant.status,
        "first_seen_at": grant.first_seen_at.isoformat() if grant.first_seen_at else None,
        "last_seen_at": grant.last_seen_at.isoformat() if grant.last_seen_at else None,
        "revoked_at": grant.revoked_at.isoformat() if grant.revoked_at else None,
        "available_actions": actions,
    }


def list_grants(
    db: Session,
    tenant_id: str,
    *,
    connection_id: str | None = None,
    ai_only: bool = False,
    risk: str | None = None,
    grant_type: str | None = None,
    status: str | None = "active",
    query: str | None = None,
) -> list[AgentAccessGrant]:
    stmt = select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == PROVIDER)
    if connection_id:
        stmt = stmt.where(AgentAccessGrant.connection_id == connection_id)
    if ai_only:
        stmt = stmt.where(AgentAccessGrant.is_ai.is_(True))
    if risk:
        stmt = stmt.where(AgentAccessGrant.risk_level == risk)
    if grant_type:
        stmt = stmt.where(AgentAccessGrant.grant_type == grant_type)
    if status and status != "all":
        stmt = stmt.where(AgentAccessGrant.status == status)
    rows = list(db.scalars(stmt.order_by(AgentAccessGrant.risk_score.desc(), AgentAccessGrant.principal_name)).all())
    if query:
        needle = query.strip().lower()
        rows = [r for r in rows if needle in (r.principal_name or "").lower() or needle in (r.publisher_name or "").lower() or any(needle in str(s).lower() for s in (r.scopes or []))]
    return rows


def inventory_summary(rows: list[AgentAccessGrant]) -> dict[str, Any]:
    active = [r for r in rows if r.status == "active"]
    return {
        "total": len(active),
        "ai": sum(1 for r in active if r.is_ai),
        "copilot": sum(1 for r in active if r.is_copilot),
        "by_risk": {level: sum(1 for r in active if r.risk_level == level) for level in ("critical", "high", "medium", "low")},
        "principals": len({r.principal_id for r in active}),
        "tenant_wide_write": sum(1 for r in active if any(reason.get("code") == "tenant_wide_write" for reason in (r.risk_reasons or []))),
    }


def connection_view(row: M365AgentAccessConnection) -> dict[str, Any]:
    """What the API shows of a connection: never the credential itself."""

    return {
        "id": row.id,
        "display_name": row.display_name,
        "directory_tenant_id": row.directory_tenant_id,
        "client_id": row.client_id,
        "credential_type": row.credential_type,
        "credential_hint": row.credential_hint,
        "has_credential": bool(row.encrypted_secrets),
        "enabled": row.enabled,
        "status": row.status,
        "granted_permissions": list(row.granted_permissions or []),
        "last_test_at": row.last_test_at.isoformat() if row.last_test_at else None,
        "last_test_result": dict(row.last_test_result or {}),
        "last_sync_at": row.last_sync_at.isoformat() if row.last_sync_at else None,
        "last_sync_status": row.last_sync_status,
        "last_sync_error": row.last_sync_error,
        "last_sync_summary": dict(row.last_sync_summary or {}),
        "sync_interval_minutes": row.sync_interval_minutes,
        "unused_days": row.unused_days,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


# ---- actions -----------------------------------------------------------------------------------------------------

def _grant(db: Session, tenant_id: str, grant_id: str) -> AgentAccessGrant:
    grant = db.scalar(select(AgentAccessGrant).where(AgentAccessGrant.id == grant_id, AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == PROVIDER))
    if grant is None:
        raise AgentAccessError("Grant not found", status_code=404)
    return grant


def _operation(grant: AgentAccessGrant, action: str) -> dict[str, Any]:
    if action == "revoke_delegated_grant":
        if grant.grant_type != "delegated":
            raise AgentAccessError("Only a delegated grant can be revoked; use remove_app_role_assignment for an application permission.")
        return {
            "method": "DELETE",
            "path": f"/oauth2PermissionGrants/{quote(grant.external_id, safe='')}",
            "body": None,
            "effect": (
                f"Deletes the delegated grant of {', '.join(grant.scopes or [])} to {grant.principal_name}"
                f" ({'all users' if grant.consent_type == 'AllPrincipals' else 'one user'}). New tokens will not carry these"
                " scopes; tokens already issued stay valid until they expire (about an hour)."
            ),
        }
    if action == "remove_app_role_assignment":
        if grant.grant_type != "application":
            raise AgentAccessError("Only an application permission assignment can be removed; use revoke_delegated_grant for a delegated grant.")
        return {
            "method": "DELETE",
            "path": f"/servicePrincipals/{quote(grant.resource_id, safe='')}/appRoleAssignedTo/{quote(grant.external_id, safe='')}",
            "body": None,
            "effect": (
                f"Removes the application permission {', '.join(grant.scopes or [])} from {grant.principal_name}. New app-only"
                " tokens will not carry it; tokens already issued stay valid until they expire."
            ),
        }
    if action == "disable_service_principal":
        return {
            "method": "PATCH",
            "path": f"/servicePrincipals/{quote(grant.principal_id, safe='')}",
            "body": {"accountEnabled": False},
            "effect": (
                f"Disables the service principal {grant.principal_name}: no user and no app can sign in to it any more, for"
                " every permission it holds (not only files). Its grants are kept and come back if it is enabled again."
            ),
        }
    raise AgentAccessError(f"Unknown action: {action}")


def _action_view(row: AgentAccessAction) -> dict[str, Any]:
    return {
        "id": row.id,
        "grant_id": row.grant_id,
        "connection_id": row.connection_id,
        "action": row.action,
        "action_label": ACTIONS.get(row.action, row.action),
        "mode": row.mode,
        "status": row.status,
        "preview_id": row.preview_id,
        "target": dict(row.target or {}),
        "response": dict(row.response or {}),
        "error": row.error,
        "actor_user_id": row.actor_user_id,
        "actor_email": row.actor_email,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def preview_action(db: Session, *, tenant_id: str, grant_id: str, action: str, actor_user_id: str | None, actor_email: str = "") -> dict[str, Any]:
    """The dry run: what would be sent to Microsoft and what it would change. Sends nothing."""

    grant = _grant(db, tenant_id, grant_id)
    if grant.status != "active":
        raise AgentAccessError(f"This grant is {grant.status}; refresh the inventory first.", status_code=409)
    operation = _operation(grant, action)
    connection = db.get(M365AgentAccessConnection, grant.connection_id) if grant.connection_id else None
    granted = list(connection.granted_permissions or []) if connection else []
    needed = ACTION_PERMISSIONS[action]
    warnings: list[str] = []
    if granted and not permission_held(needed, granted):
        warnings.append(f"The Hawk app registration has not been granted {needed}; Microsoft will refuse this change until an admin consents to it.")
    if action == "disable_service_principal" and grant.is_copilot and str((grant.raw or {}).get("principal", {}).get("appOwnerOrganizationId") or "").lower() in MICROSOFT_FIRST_PARTY_TENANTS:
        warnings.append("This is a Microsoft first-party Copilot service principal: disabling it can break Copilot for every user.")
    target = {
        "method": operation["method"],
        "path": operation["path"],
        "body": operation["body"],
        "grant": {
            "external_id": grant.external_id,
            "grant_type": grant.grant_type,
            "principal_id": grant.principal_id,
            "principal_name": grant.principal_name,
            "scopes": list(grant.scopes or []),
            "consent_type": grant.consent_type,
        },
        "required_permission": needed,
    }
    row = AgentAccessAction(
        tenant_id=tenant_id,
        provider=PROVIDER,
        connection_id=grant.connection_id,
        grant_id=grant.id,
        action=action,
        mode="preview",
        status="previewed",
        target=target,
        response={},
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        created_at=_now(),
    )
    db.add(row)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="integrations.m365.agent_access.action_previewed",
        resource_type="agent_access_grant",
        resource_id=grant.id,
        payload={"action": action, "preview_id": row.id, "method": operation["method"], "path": operation["path"], "principal_name": grant.principal_name},
    )
    return {
        "preview_id": row.id,
        "action": action,
        "action_label": ACTIONS[action],
        "dry_run": True,
        "request": {"method": operation["method"], "path": operation["path"], "body": operation["body"]},
        "effect": operation["effect"],
        "required_permission": needed,
        "warnings": warnings,
        "expires_at": (_now() + timedelta(minutes=PREVIEW_VALID_MINUTES)).isoformat(),
        "grant": grant_view(grant),
    }


def execute_action(
    db: Session,
    *,
    tenant_id: str,
    grant_id: str,
    action: str,
    preview_id: str,
    confirm: bool,
    actor_user_id: str | None,
    actor_email: str = "",
) -> dict[str, Any]:
    """Carry out a previewed change, only with ``confirm=True`` and a fresh preview of the same grant and action."""

    grant = _grant(db, tenant_id, grant_id)
    if not confirm:
        raise AgentAccessError("Confirm the change: confirm must be true.", status_code=400)
    preview = db.scalar(select(AgentAccessAction).where(AgentAccessAction.id == preview_id, AgentAccessAction.tenant_id == tenant_id))
    if preview is None or preview.mode != "preview" or preview.grant_id != grant.id or preview.action != action:
        raise AgentAccessError("Preview the change first: no matching dry run for this grant and action.", status_code=409)
    created = _aware(preview.created_at)
    if created is None or _now() - created > timedelta(minutes=PREVIEW_VALID_MINUTES):
        raise AgentAccessError("This preview has expired; preview the change again.", status_code=409)
    used = db.scalar(select(AgentAccessAction).where(AgentAccessAction.tenant_id == tenant_id, AgentAccessAction.preview_id == preview.id, AgentAccessAction.mode == "execute"))
    if used is not None:
        raise AgentAccessError("This preview was already used; preview the change again.", status_code=409)
    if grant.status != "active":
        raise AgentAccessError(f"This grant is {grant.status}; nothing to do.", status_code=409)
    operation = _operation(grant, action)
    connection = get_connection(db, tenant_id, grant.connection_id or "")

    response_view: dict[str, Any] = {}
    error = ""
    status = "failed"
    try:
        with _client(connection) as client:
            response = client.request(operation["method"], operation["path"], json_body=operation["body"])
        response_view = {"status_code": response.status_code, "body": response.body}
        status = "succeeded"
    except GraphError as exc:
        error = str(exc)
        response_view = {"status_code": exc.status_code, "body": exc.body, "code": exc.code}
        if exc.status_code == 404 and action != "disable_service_principal":
            # Already gone at Microsoft: the grant no longer exists, which is what the admin wanted.
            status = "succeeded"
            response_view["note"] = "Microsoft no longer has this grant (404); recorded as revoked."

    now = _now()
    if status == "succeeded":
        if action == "disable_service_principal":
            for other in db.scalars(select(AgentAccessGrant).where(AgentAccessGrant.tenant_id == tenant_id, AgentAccessGrant.provider == PROVIDER, AgentAccessGrant.principal_id == grant.principal_id)).all():
                other.account_enabled = False
        else:
            grant.status = "revoked"
            grant.revoked_at = now
    row = AgentAccessAction(
        tenant_id=tenant_id,
        provider=PROVIDER,
        connection_id=grant.connection_id,
        grant_id=grant.id,
        action=action,
        mode="execute",
        status=status,
        preview_id=preview.id,
        target=dict(preview.target or {}),
        response=response_view,
        error=error[:2000],
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        created_at=now,
    )
    db.add(row)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action=f"integrations.m365.agent_access.{action}",
        resource_type="agent_access_grant",
        resource_id=grant.id,
        payload={
            "status": status,
            "action_id": row.id,
            "preview_id": preview.id,
            "method": operation["method"],
            "path": operation["path"],
            "principal_id": grant.principal_id,
            "principal_name": grant.principal_name,
            "scopes": list(grant.scopes or []),
            "graph_status_code": response_view.get("status_code"),
            "graph_error": error[:300],
        },
    )
    if status != "succeeded":
        raise AgentAccessError(f"Microsoft refused the change: {error}", status_code=502)
    return {"action": _action_view(row), "grant": grant_view(grant)}


def list_actions(db: Session, tenant_id: str, *, grant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    stmt = select(AgentAccessAction).where(AgentAccessAction.tenant_id == tenant_id, AgentAccessAction.provider == PROVIDER)
    if grant_id:
        stmt = stmt.where(AgentAccessAction.grant_id == grant_id)
    rows = db.scalars(stmt.order_by(AgentAccessAction.created_at.desc()).limit(max(1, min(limit, 500)))).all()
    return [_action_view(row) for row in rows]


def setup_guide() -> dict[str, Any]:
    """The Entra setup steps and the exact permissions, for the console's connect form."""

    return {
        "required_permissions": [
            {"permission": "Application.Read.All", "type": "Application", "why": "List service principals and the application permissions assigned to them (appRoleAssignedTo)."},
            {"permission": "Directory.Read.All", "type": "Application", "why": "List delegated permission grants (oauth2PermissionGrants) and resolve the users who consented."},
        ],
        "action_permissions": [
            {"permission": "DelegatedPermissionGrant.ReadWrite.All", "type": "Application", "why": "Revoke a delegated grant (DELETE /oauth2PermissionGrants/{id})."},
            {"permission": "AppRoleAssignment.ReadWrite.All", "type": "Application", "why": "Remove an application permission (DELETE /servicePrincipals/{resource}/appRoleAssignedTo/{id}). Highly privileged: an app holding it can grant itself any permission, so protect this credential like a Global Administrator's."},
        ],
        "optional_permissions": [
            {"permission": "Application.ReadWrite.All", "type": "Application", "why": "Disable a service principal (PATCH accountEnabled=false). Highly privileged; leave it out if you only revoke grants."},
            {"permission": "AuditLog.Read.All", "type": "Application", "why": "Last sign-in of each app (beta servicePrincipalSignInActivities report; needs Entra ID P1 or P2). Without it the 'unused' risk factor is not scored."},
        ],
        "steps": [
            "In the Microsoft Entra admin center, go to Identity → Applications → App registrations → New registration. Name it (for example 'Hawk AI agent access'), choose 'Accounts in this organizational directory only', no redirect URI, then Register.",
            "Copy the Directory (tenant) ID and the Application (client) ID from the app's Overview page.",
            "Under API permissions → Add a permission → Microsoft Graph → Application permissions, add Application.Read.All and Directory.Read.All. To revoke from Hawk, also add DelegatedPermissionGrant.ReadWrite.All and AppRoleAssignment.ReadWrite.All. Optionally Application.ReadWrite.All (disable a service principal) and AuditLog.Read.All (last sign-in).",
            "Select 'Grant admin consent for <your organization>' (needs a Privileged Role Administrator or Global Administrator) and check every permission shows 'Granted'.",
            "Under Certificates & secrets, upload a certificate (recommended) or create a client secret. Copy the secret value now: Entra shows it only once.",
            "Enter the IDs and the credential below, save, then Test connection. Hawk stores the credential encrypted and never shows it again.",
        ],
        "notes": [
            "Hawk only reads grant and service principal metadata. It never reads file contents.",
            "Revoking stops new tokens; tokens already issued stay valid until they expire (about an hour).",
        ],
    }
