"""Zoho WorkDrive (Pillar 3 agent access): what Zoho's public APIs actually let Hawk AI see.

"WorkDrive" in the customer notes is taken to be Zoho WorkDrive.

What the API gives (Zoho WorkDrive REST API v1, JSON:API, ``Authorization: Zoho-oauthtoken``):
- the connected admin (``GET /users/me``) and their teams (``GET /users/{id}/teams``);
- team members (``GET /teams/{team_id}/users``), paged with ``page[limit]`` (at most 50) and ``page[offset]``;
- team folders (``GET /teams/{team_id}/teamfolders``) and their members (``GET /teamfolders/{id}/members``);
- every share link of a team folder, external links included (``GET /teamfolders/{id}/links``,
  scope WorkDrive.teamfolders.admin.READ, documented).

What it does NOT give: Zoho exposes no API (WorkDrive, Zoho Directory or Zoho Accounts) to list or revoke the
third-party OAuth apps users have connected to their Zoho account ("Connected Apps" under each user's Sessions page);
an app can revoke only its own token. Hawk AI therefore inventories members, team folders and external share links,
and shows a manual review checklist for app grants (``manual_review_checklist``); it never invents grant data.

Uncertainty (no Zoho tenant was available while building this; to be validated on a real tenant):
- ``/users/{id}/teams``, ``/teams/{team_id}/users``, ``/teams/{team_id}/teamfolders`` and
  ``/teamfolders/{id}/members`` follow Zoho's documented resource relationships, but their exact paths and filters were
  not all confirmed on the public reference pages; ``/teamfolders/{id}/links`` and ``/users/{id}`` were.
- The UK and UAE data centres (zoho.uk, zoho.ae) are newer; their domains are taken from Zoho's announcements. The
  token response's ``api_domain`` is always preferred over the table below.
- ``role_id`` values on links are shown as numbers with a best-effort label (Zoho does not publish the mapping on the
  link pages).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.agent_access import AgentAccessGrant
from app.db.models.drive_agent_access import DriveAgentAccessConnection
from app.services.agent_access_http import ProviderHttpError


PROVIDER = "zoho_workdrive"

# data centre -> (accounts server, API domain)
DATA_CENTRES: dict[str, dict[str, str]] = {
    "us": {"label": "United States (zoho.com)", "accounts": "https://accounts.zoho.com", "api": "https://www.zohoapis.com"},
    "eu": {"label": "Europe (zoho.eu)", "accounts": "https://accounts.zoho.eu", "api": "https://www.zohoapis.eu"},
    "in": {"label": "India (zoho.in)", "accounts": "https://accounts.zoho.in", "api": "https://www.zohoapis.in"},
    "au": {"label": "Australia (zoho.com.au)", "accounts": "https://accounts.zoho.com.au", "api": "https://www.zohoapis.com.au"},
    "jp": {"label": "Japan (zoho.jp)", "accounts": "https://accounts.zoho.jp", "api": "https://www.zohoapis.jp"},
    "ca": {"label": "Canada (zohocloud.ca)", "accounts": "https://accounts.zohocloud.ca", "api": "https://www.zohoapis.ca"},
    "sa": {"label": "Saudi Arabia (zoho.sa)", "accounts": "https://accounts.zoho.sa", "api": "https://www.zohoapis.sa"},
    "uk": {"label": "United Kingdom (zoho.uk)", "accounts": "https://accounts.zoho.uk", "api": "https://www.zohoapis.uk"},
    "ae": {"label": "United Arab Emirates (zoho.ae)", "accounts": "https://accounts.zoho.ae", "api": "https://www.zohoapis.ae"},
    "cn": {"label": "China (zoho.com.cn)", "accounts": "https://accounts.zoho.com.cn", "api": "https://www.zohoapis.com.cn"},
}

# Read-only, least privilege for the inventory above.
ZOHO_WORKDRIVE_SCOPES: tuple[str, ...] = (
    "WorkDrive.users.READ",
    "WorkDrive.team.READ",
    "WorkDrive.teamfolders.READ",
    "WorkDrive.teamfolders.sharing.READ",
    "WorkDrive.teamfolders.admin.READ",
    "WorkDrive.links.READ",
)

# Best effort (see the module docstring): Zoho's role ids as shown in WorkDrive sharing.
LINK_ROLE_LABELS: dict[str, str] = {"1": "Admin", "2": "Organizer", "3": "Editor", "4": "Commenter", "5": "Viewer", "6": "Viewer", "34": "Upload only"}

PAGE_LIMIT = 50
MAX_PAGES = 200


def data_centre(code: str) -> dict[str, str]:
    key = str(code or "").strip().lower()
    if key not in DATA_CENTRES:
        raise ValueError(f"Unknown Zoho data centre {code!r}: one of {', '.join(DATA_CENTRES)}.")
    return DATA_CENTRES[key]


def _trusted_api_domain(value: str, fallback: str) -> str:
    """The token response's api_domain, only when it is a Zoho API host."""

    text = str(value or "").strip().rstrip("/")
    if text.startswith("https://www.zohoapis.") and "/" not in text[len("https://"):]:
        return text
    return fallback


def exchange_grant_code(http: Any, *, dc: str, client_id: str, client_secret: str, code: str) -> dict[str, Any]:
    """Self Client grant code -> refresh token (Zoho OAuth 2.0). The secrets go in the form body, never the URL."""

    centre = data_centre(dc)
    body = http.json(
        "POST",
        f"{centre['accounts']}/oauth/v2/token",
        data={"grant_type": "authorization_code", "client_id": client_id, "client_secret": client_secret, "code": code},
    )
    if body.get("error"):
        # Zoho answers 200 with {"error": "invalid_code"} for a used or expired code.
        raise ProviderHttpError(f"Zoho refused the grant code: {str(body.get('error'))[:80]}", code=str(body.get("error"))[:80])
    refresh = str(body.get("refresh_token") or "")
    if not refresh:
        raise ProviderHttpError("Zoho returned no refresh token: generate the code with a Self Client and try again within its validity.")
    return {"refresh_token": refresh, "api_domain": _trusted_api_domain(body.get("api_domain"), centre["api"])}


def revoke_refresh_token(http: Any, *, dc: str, refresh_token: str) -> bool:
    """Revoke Hawk AI's own token (on disconnect). The only revocation Zoho's API allows."""

    try:
        http.request("POST", f"{data_centre(dc)['accounts']}/oauth/v2/token/revoke", data={"token": refresh_token})
        return True
    except ProviderHttpError:
        return False


class ZohoWorkDriveClient:
    def __init__(self, *, dc: str, client_id: str, client_secret: str, refresh_token: str, api_domain: str = "", http: Any | None = None) -> None:
        from app.services.agent_access_http import RetryingHttpClient

        self.centre = data_centre(dc)
        self.dc = dc
        self.client_id = client_id
        self.client_secret = client_secret
        self.refresh_token = refresh_token
        self.api_base = f"{_trusted_api_domain(api_domain, self.centre['api'])}/workdrive/api/v1"
        self.http = http or RetryingHttpClient(source="zoho_workdrive")
        self._token: str | None = None
        self._expires = 0.0

    def access_token(self) -> str:
        import time as _time

        if self._token and _time.time() < self._expires - 60:
            return self._token
        body = self.http.json(
            "POST",
            f"{self.centre['accounts']}/oauth/v2/token",
            data={
                "grant_type": "refresh_token",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": self.refresh_token,
            },
        )
        token = str(body.get("access_token") or "")
        if not token:
            raise ProviderHttpError(f"Zoho did not issue an access token ({str(body.get('error') or 'no token')[:80]}).", code=str(body.get("error") or "")[:80])
        self._token = token
        self._expires = _time.time() + float(body.get("expires_in") or 3600)
        return token

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.http.json(
            "GET",
            f"{self.api_base}{path}",
            params=params or {},
            headers={"Authorization": f"Zoho-oauthtoken {self.access_token()}", "Accept": "application/vnd.api+json"},
        )

    def _paged(self, path: str, params: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        offset = 0
        for _ in range(MAX_PAGES):
            body = self._get(path, {**(params or {}), "page[limit]": PAGE_LIMIT, "page[offset]": offset})
            data = body.get("data") or []
            if isinstance(data, dict):
                data = [data]
            for item in data:
                if isinstance(item, dict):
                    yield item
            links = body.get("links") if isinstance(body.get("links"), dict) else {}
            meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
            has_next = meta.get("has_next")
            if len(data) < PAGE_LIMIT or has_next is False or (has_next is None and "next" in links and not links.get("next")):
                return
            offset += PAGE_LIMIT

    def me(self) -> dict[str, Any]:
        return self._get("/users/me").get("data") or {}

    def teams(self, user_id: str) -> list[dict[str, Any]]:
        return list(self._paged(f"/users/{user_id}/teams"))

    def team_members(self, team_id: str) -> Iterator[dict[str, Any]]:
        return self._paged(f"/teams/{team_id}/users")

    def team_folders(self, team_id: str) -> Iterator[dict[str, Any]]:
        return self._paged(f"/teams/{team_id}/teamfolders")

    def team_folder_members(self, team_folder_id: str) -> Iterator[dict[str, Any]]:
        return self._paged(f"/teamfolders/{team_folder_id}/members")

    def team_folder_links(self, team_folder_id: str) -> Iterator[dict[str, Any]]:
        return self._paged(f"/teamfolders/{team_folder_id}/links")


def manual_review_checklist(dc: str = "us") -> dict[str, Any]:
    tld = data_centre(dc)["accounts"].removeprefix("https://accounts.")
    return {
        "api_supported": False,
        "why": (
            "Zoho does not expose the third-party OAuth apps that users have connected to their Zoho accounts through any "
            "public API (WorkDrive, Zoho Directory or Zoho Accounts), and an app can only revoke its own token. Hawk AI "
            "cannot list or revoke these grants for you; review them by hand."
        ),
        "steps": [
            f"Ask each user (start with admins and team folder admins) to open accounts.{tld} > Sessions > Connected Apps and revoke apps they do not recognise or no longer use, especially AI assistants and notetakers.",
            f"In the WorkDrive Admin Console (workdrive.{tld} > Admin Console), review Integrations: turn off the integrations (Zoho apps, Microsoft Office, Google, Slack, Zapier and others) the organisation does not need.",
            "In the WorkDrive Admin Console, review the external sharing settings: restrict who can create external share links and require passwords and expiry dates.",
            f"In Zoho Directory (directory.{tld}) or the Zoho One admin panel, review Applications for SAML/OAuth apps assigned to users and remove those not approved.",
            f"In the Zoho API Console (api-console.{tld}), have developers list the clients they registered; delete unused ones.",
            "Review the external share links Hawk AI lists below and remove links to sensitive folders, or add a password and expiry.",
            "Record the review (date, reviewer, apps removed) as evidence; repeat at least quarterly.",
        ],
        "notes": [
            "Menu names can differ between Zoho editions and data centres; the Zoho One admin panel replaces Zoho Directory for Zoho One customers.",
        ],
    }


def _attrs(item: dict[str, Any]) -> dict[str, Any]:
    attrs = item.get("attributes")
    return attrs if isinstance(attrs, dict) else {}


def score_link(attrs: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    reasons: list[dict[str, Any]] = [{"code": "external_link", "label": "Anyone with the link can open it, inside or outside the organisation", "points": 25}]
    if not attrs.get("is_password_protected"):
        reasons.append({"code": "no_password", "label": "No password on the link", "points": 20})
    if attrs.get("allow_download"):
        reasons.append({"code": "download_allowed", "label": "Files can be downloaded through the link", "points": 10})
    role = str(attrs.get("role_id") or "")
    if role in {"1", "2", "3"}:
        reasons.append({"code": "edit_link", "label": "The link lets people change content", "points": 15})
    return min(100, sum(r["points"] for r in reasons)), reasons


def sync_zoho_workdrive(db: Session, *, connection: DriveAgentAccessConnection, client: ZohoWorkDriveClient, now: datetime | None = None) -> dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    config = dict(connection.config or {})
    errors: list[str] = []

    team_id = str(config.get("team_id") or "").strip()
    me = client.me()
    if not team_id:
        teams = client.teams(str(me.get("id") or ""))
        if not teams:
            raise ProviderHttpError("The connected Zoho user belongs to no WorkDrive team.")
        team_id = str(teams[0].get("id") or "")

    members = list(client.team_members(team_id))
    roles: dict[str, int] = {}
    statuses: dict[str, int] = {}
    for member in members:
        attrs = _attrs(member)
        roles[str(attrs.get("role_id") or "unknown")] = roles.get(str(attrs.get("role_id") or "unknown"), 0) + 1
        statuses[str(attrs.get("status") or "unknown").lower()] = statuses.get(str(attrs.get("status") or "unknown").lower(), 0) + 1

    folders_summary: list[dict[str, Any]] = []
    links_seen: dict[str, dict[str, Any]] = {}
    for folder in client.team_folders(team_id):
        folder_id = str(folder.get("id") or "")
        name = str(_attrs(folder).get("name") or folder_id)
        entry: dict[str, Any] = {"id": folder_id, "name": name, "members": None, "external_links": 0}
        try:
            entry["members"] = sum(1 for _ in client.team_folder_members(folder_id))
        except ProviderHttpError as exc:
            errors.append(f"members of {name}: {exc}")
        try:
            for link in client.team_folder_links(folder_id):
                attrs = _attrs(link)
                if attrs.get("is_expired"):
                    continue
                entry["external_links"] += 1
                links_seen[str(link.get("id") or "")] = {"attrs": attrs, "folder": {"id": folder_id, "name": name}}
        except ProviderHttpError as exc:
            errors.append(f"links of {name}: {exc}")
        folders_summary.append(entry)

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
    for link_id, seen in links_seen.items():
        if not link_id:
            continue
        attrs = seen["attrs"]
        score, reasons = score_link(attrs)
        role = str(attrs.get("role_id") or "")
        row = existing.pop(link_id, None)
        if row is None:
            row = AgentAccessGrant(tenant_id=connection.tenant_id, provider=PROVIDER, connection_id=connection.id, external_id=link_id, first_seen_at=moment)
            db.add(row)
        row.provider_tenant_id = team_id
        row.grant_type = "share_link"
        row.principal_id = link_id
        row.principal_app_id = ""
        row.principal_name = f"Link: {attrs.get('file_name') or attrs.get('link_name') or link_id}"[:512]
        row.principal_type = "external_share_link"
        row.resource_id = str(seen["folder"]["id"])
        row.resource_name = str(seen["folder"]["name"])[:255]
        row.is_ai = False
        row.ai_app_id = None
        row.ai_app_name = ""
        row.scopes = [f"role:{LINK_ROLE_LABELS.get(role, role or 'unknown')}"]
        row.consent_type = "share_link"
        row.consented_by = [{"created_by": str(attrs.get("created_by") or "")}] if attrs.get("created_by") else []
        row.risk_score = score
        row.risk_level = "critical" if score >= 70 else "high" if score >= 50 else "medium" if score >= 25 else "low"
        row.risk_reasons = reasons
        row.last_seen_at = moment
        row.status = "active"
        row.revoked_at = None
        row.raw = {
            "link": str(attrs.get("link") or ""),
            "file_name": str(attrs.get("file_name") or ""),
            "team_folder": seen["folder"],
            "role": LINK_ROLE_LABELS.get(role, role),
            "is_password_protected": bool(attrs.get("is_password_protected")),
            "allow_download": bool(attrs.get("allow_download")),
            "is_expired": bool(attrs.get("is_expired")),
            "created_by": str(attrs.get("created_by") or ""),
            "created_time": str(attrs.get("created_time") or ""),
            "scope_breadth": "external_link",
        }
    # Only after a complete read: a folder whose links could not be listed proves nothing about them.
    for row in existing.values() if not errors else ():
        if row.status == "active":
            row.status = "gone"

    connection.inventory = {
        "team_id": team_id,
        "connected_as": str(_attrs(me).get("email_id") or ""),
        "members": {"total": len(members), "by_role_id": roles, "by_status": statuses},
        "team_folders": folders_summary[:500],
        "team_folder_count": len(folders_summary),
        "external_links": len(links_seen),
        "app_grants_available": False,
        "errors": errors[:20],
        "synced_at": moment.isoformat(),
    }
    db.flush()
    return {
        "provider": PROVIDER,
        "team_id": team_id,
        "members": len(members),
        "team_folders": len(folders_summary),
        "external_links": len(links_seen),
        "status": "partial" if errors else "ok",
        "errors": errors[:20],
    }
