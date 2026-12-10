"""The AI sites of the browser extension, as administrators manage them (Deployments → AI sites,
app/api/routers/extension_ai_sites.py; the table extension_ai_sites, migration 0130).

The extension inspects an AI site with a *site profile*: where the site lives (https host patterns) and how its page is
read (prompt field, send button, file inputs and attach/drop zones). The built-in profiles are a signed file shipped with
the server (app/services/extension_catalogue.py). Here an administrator

- adds a **custom site**: a name, host patterns ("chat.example.com", "*.example.ai", "intranet.example.com/assistant")
  and, if they know them, its selectors; without selectors the generic profile's are used, which catch a textarea or
  contenteditable prompt field, a send button, Enter, paste, drop and file inputs on most chat pages;
- turns a site **off** (built-in or custom) and on again: a built-in site that is off falls back to the generic
  profile (the content script still runs there), a custom site that is off is not sent to the extension at all;
- removes a custom site.

Each change is for the workspace (``scope="workspace"``) or, by an administrator who also holds ``settings.manage``,
for every workspace on this server (``scope="server"``, tenant_id NULL). Every change is written to the audit log by
the router. Everything sent to the extension is checked as the extension checks it (extension_catalogue).

The extension picks the change up at its next policy sync. A custom site the manifest does not list needs the
extension's optional host permission for that host (Options → "Allow Hawk AI on new AI sites"); the page lists the
hosts for the managed policy's runtime_allowed_hosts.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models.extension_ai_site import ExtensionAiSite
from app.services import extension_catalogue as catalogue

SCOPES = ("workspace", "server")
MAX_NAME = 60
SELECTOR_FIELDS = {
    "input_selectors": "known_input_selectors",
    "send_selectors": "submit_selectors",
    "upload_selectors": "upload_selectors",
}
# Used when the shipped catalogue is not usable: the generic profile's lists (the same as the extension's built-in one).
_GENERIC_FALLBACK = {
    "known_input_selectors": ["textarea", "[contenteditable='true']", "[contenteditable='plaintext-only']", "[role='textbox']", "input[type='text']"],
    "submit_selectors": ["button[type='submit']", "button[aria-label*='send' i]", "button[aria-label*='submit' i]", "button[data-testid*='send' i]"],
    "upload_selectors": ["input[type='file']", "button[aria-label*='upload' i]", "button[aria-label*='attach' i]"],
}


class SiteError(ValueError):
    """A request this page refuses (400), with a message for the administrator."""


class SiteNotFound(LookupError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _scope_tenant(scope: str, tenant_id: str) -> str | None:
    if scope not in SCOPES:
        raise SiteError("scope is workspace or server.")
    return None if scope == "server" else tenant_id


def _builtin_profiles() -> list[dict[str, Any]]:
    return catalogue.builtin_catalogue().profiles


def _builtin_ids() -> set[str]:
    return {profile["app_id"] for profile in _builtin_profiles()}


def _generic_lists() -> dict[str, list[str]]:
    generic = next((p for p in _builtin_profiles() if p["app_id"] == catalogue.GENERIC_APP_ID), None)
    if not generic:
        return copy.deepcopy(_GENERIC_FALLBACK)
    return {key: list(generic.get(key) or []) for key in _GENERIC_FALLBACK}


def _rows(db: Session, tenant_id: str | None) -> list[ExtensionAiSite]:
    """The server-wide rows, then the tenant's (each in the order made)."""

    query = select(ExtensionAiSite).where(
        or_(ExtensionAiSite.tenant_id.is_(None), ExtensionAiSite.tenant_id == tenant_id) if tenant_id else ExtensionAiSite.tenant_id.is_(None)
    )
    rows = list(db.execute(query).scalars())
    return sorted(rows, key=lambda row: (row.tenant_id is not None, row.created_at or _now(), row.app_id))


def catalogue_layers(db: Session, tenant_id: str | None) -> list[dict[str, Any]]:
    """For extension_catalogue.resolve_site_catalogue: server-wide rows first, then the tenant's."""

    return [{"app_id": row.app_id, "enabled": bool(row.enabled), "profile": dict(row.profile or {})} for row in _rows(db, tenant_id)]


# ---- What an administrator types ---------------------------------------------------------------------------------------


def normalize_host_pattern(value: Any) -> str:
    """"chat.example.com" -> "https://chat.example.com/*"; "*.example.ai" -> "https://*.example.ai/*";
    "example.com/assistant" -> "https://example.com/assistant*"; "https://example.com/tools/" -> "https://example.com/tools/*".
    https only; at least two labels; a path is a prefix."""

    text = str(value or "").strip().lower()
    if not text:
        raise SiteError("A host pattern is empty.")
    if text.startswith("http://"):
        raise SiteError(f"{text}: the extension inspects https sites only.")
    text = text.removeprefix("https://")
    host, _, path = text.partition("/")
    path = "/" + path if path else "/"
    if path in {"/", "/*"}:
        path = "/*"
    elif not path.endswith("*"):
        path = path + "*"
    pattern = f"https://{host}{path}"
    if not catalogue.is_valid_host_pattern(pattern):
        raise SiteError(f"{value}: not a host the extension can match (for example chat.example.com, *.example.ai or example.com/assistant).")
    return pattern


def _covers(covering: str, pattern: str) -> bool:
    """Does the built-in pattern already take every page of this one? Same host, and a path that contains it."""

    outer_host, _, outer_path = covering.removeprefix("https://").partition("/")
    inner_host, _, inner_path = pattern.removeprefix("https://").partition("/")
    if outer_host != inner_host:
        return False
    return inner_path.removesuffix("*").startswith(outer_path.removesuffix("*"))


def _selector_list(body: dict[str, Any], field: str) -> list[str] | None:
    if field not in body or body[field] is None:
        return None
    raw = body[field]
    if isinstance(raw, str):
        raw = [line.strip() for line in raw.splitlines()]
    if not isinstance(raw, list):
        raise SiteError(f"{field} is a list of CSS selectors.")
    items = [str(item).strip() for item in raw if str(item or "").strip()]
    if not catalogue.selector_list_valid(items):
        raise SiteError(f"{field}: each selector is one line of at most {catalogue.MAX_SELECTOR_LENGTH} characters, without {{ }} ; or <, and at most {catalogue.MAX_SELECTORS_PER_LIST} of them.")
    return items


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:40]
    if not slug or not slug[0].isalnum():
        slug = f"site_{slug}".strip("_")[:40]
    return slug if len(slug) >= 2 else f"site_{slug}"


def _custom_profile(body: dict[str, Any], *, app_id: str, existing: dict[str, Any] | None = None) -> dict[str, Any]:
    profile = copy.deepcopy(existing) if existing else {
        "app_id": app_id,
        "name": "",
        "host_patterns": [],
        **_generic_lists(),
        "assistant_message_selectors": [],
        "streaming_selectors": [],
        "page_hint_selectors": [],
        "contenteditable_support": True,
        "risk_level": "medium",
        "fallback_strategy": "keyword_and_dom",
    }
    if "name" in body or not existing:
        name = str(body.get("name") or "").strip()
        if not name or len(name) > MAX_NAME:
            raise SiteError(f"A name of 1 to {MAX_NAME} characters is needed.")
        profile["name"] = name
    if "host_patterns" in body or not existing:
        raw = body.get("host_patterns")
        if isinstance(raw, str):
            raw = [part for part in re.split(r"[\s,]+", raw) if part]
        if not isinstance(raw, list) or not raw:
            raise SiteError("At least one host pattern is needed.")
        if len(raw) > catalogue.MAX_HOST_PATTERNS:
            raise SiteError(f"At most {catalogue.MAX_HOST_PATTERNS} host patterns.")
        patterns = list(dict.fromkeys(normalize_host_pattern(item) for item in raw))
        for pattern in patterns:
            taken = next(
                (item["name"] for item in _builtin_profiles() for covering in item.get("host_patterns") or [] if _covers(covering, pattern)),
                None,
            )
            if taken:
                raise SiteError(f"{pattern} is {taken}, a built-in site: turn the built-in one off or on instead.")
        profile["host_patterns"] = patterns
    for field, key in SELECTOR_FIELDS.items():
        items = _selector_list(body, field)
        if items is not None:
            profile[key] = items or _generic_lists()[key]
    if "risk_level" in body:
        if body["risk_level"] not in {"low", "medium", "high"}:
            raise SiteError("risk_level is low, medium or high.")
        profile["risk_level"] = body["risk_level"]
    problems = catalogue.site_profile_problems(profile)
    if problems:
        raise SiteError(f"The extension would refuse this site: {', '.join(problems)}.")
    return profile


# ---- The page's view ---------------------------------------------------------------------------------------------------


def _row_view(row: ExtensionAiSite) -> dict[str, Any]:
    profile = dict(row.profile or {})
    return {
        "appId": row.app_id,
        "name": row.name,
        "kind": row.kind,
        "scope": "server" if row.tenant_id is None else "workspace",
        "enabled": bool(row.enabled),
        "hostPatterns": list(profile.get("host_patterns") or []),
        "inputSelectors": list(profile.get("known_input_selectors") or []),
        "sendSelectors": list(profile.get("submit_selectors") or []),
        "uploadSelectors": list(profile.get("upload_selectors") or []),
        "updatedAt": row.updated_at.isoformat() if row.updated_at else None,
        "updatedBy": row.updated_by or "",
    }


def view(db: Session, tenant_id: str, *, can_manage_server: bool = False) -> dict[str, Any]:
    """Every AI site the extension knows for this workspace: the built-in ones (with any row that turned them off) and
    the custom ones, server-wide and the workspace's; the catalogue version the extension will get; and the hosts for a
    managed policy's runtime_allowed_hosts."""

    rows = _rows(db, tenant_id)
    effective: dict[str, ExtensionAiSite] = {}
    for row in rows:
        effective[row.app_id] = row
    sites: list[dict[str, Any]] = []
    for profile in _builtin_profiles():
        if profile["app_id"] == catalogue.GENERIC_APP_ID:
            continue
        row = effective.get(profile["app_id"])
        sites.append({
            "appId": profile["app_id"],
            "name": profile["name"],
            "kind": "builtin",
            "scope": ("server" if row.tenant_id is None else "workspace") if row else None,
            "enabled": bool(row.enabled) if row else True,
            "hostPatterns": list(profile.get("host_patterns") or []),
            "inputSelectors": list(profile.get("known_input_selectors") or []),
            "sendSelectors": list(profile.get("submit_selectors") or []),
            "uploadSelectors": list(profile.get("upload_selectors") or []),
            "updatedAt": row.updated_at.isoformat() if row and row.updated_at else None,
            "updatedBy": (row.updated_by or "") if row else "",
        })
    builtin_ids = _builtin_ids()
    for row in rows:
        if row.app_id in builtin_ids:
            continue
        # A workspace row hides a server-wide row of the same site: show the one in effect.
        if effective.get(row.app_id) is not row:
            continue
        sites.append(_row_view(row))
    resolved = catalogue.resolve_site_catalogue(db, tenant_id=tenant_id)
    return {
        "sites": sites,
        "catalogueVersion": resolved["version"],
        "builtinCatalogue": {"version": catalogue.builtin_catalogue().version, "status": resolved["builtin_status"]},
        "runtimeAllowedHosts": catalogue.catalogue_hosts(db, tenant_id=tenant_id),
        "canManageServer": bool(can_manage_server),
        "limits": {"customSites": custom_site_limit()},
    }


def custom_site_limit() -> int:
    return max(0, catalogue.MAX_PROFILES - len(_builtin_profiles()))


# ---- Changes -----------------------------------------------------------------------------------------------------------


def _find(db: Session, tenant_id: str | None, app_id: str) -> ExtensionAiSite | None:
    query = select(ExtensionAiSite).where(ExtensionAiSite.app_id == app_id)
    query = query.where(ExtensionAiSite.tenant_id.is_(None) if tenant_id is None else ExtensionAiSite.tenant_id == tenant_id)
    return db.execute(query).scalars().first()


def add_site(db: Session, tenant_id: str, body: dict[str, Any], *, by: str, scope: str = "workspace") -> dict[str, Any]:
    owner = _scope_tenant(scope, tenant_id)
    name = str(body.get("name") or "").strip()
    app_id = str(body.get("app_id") or "").strip() or _slug(name)
    if not catalogue.is_valid_app_id(app_id):
        raise SiteError("The site id is 2 to 40 lowercase letters, digits and underscores.")
    if app_id in _builtin_ids():
        raise SiteError(f"{app_id} is a built-in site: turn it off or on instead.")
    visible = [row for row in _rows(db, tenant_id) if row.kind == "custom"]
    if any(row.app_id == app_id and row.tenant_id == owner for row in visible):
        raise SiteError(f"There is already a site {app_id}.")
    if len({row.app_id for row in visible}) >= custom_site_limit():
        raise SiteError(f"At most {custom_site_limit()} custom AI sites.")
    profile = _custom_profile(body, app_id=app_id)
    row = ExtensionAiSite(
        tenant_id=owner, app_id=app_id, name=profile["name"], kind="custom", profile=profile,
        enabled=body.get("enabled", True) is not False, updated_by=by[:320], created_at=_now(), updated_at=_now(),
    )
    db.add(row)
    db.flush()
    return _row_view(row)


def update_site(db: Session, tenant_id: str, app_id: str, body: dict[str, Any], *, by: str, scope: str = "workspace") -> dict[str, Any]:
    """Change a custom site, or turn a site (built-in or custom) off or on ({"enabled": false})."""

    owner = _scope_tenant(scope, tenant_id)
    if app_id == catalogue.GENERIC_APP_ID:
        raise SiteError("The generic profile is always on: it is what every AI site falls back to.")
    builtin = next((profile for profile in _builtin_profiles() if profile["app_id"] == app_id), None)
    row = _find(db, owner, app_id)
    if builtin is not None:
        if set(body) - {"enabled"} or not isinstance(body.get("enabled"), bool):
            raise SiteError("A built-in site can only be turned off or on ({\"enabled\": false}).")
        if row is None:
            row = ExtensionAiSite(tenant_id=owner, app_id=app_id, name=builtin["name"], kind="builtin", profile={}, created_at=_now())
            db.add(row)
        row.enabled = body["enabled"]
    else:
        if row is None:
            # A server-wide custom site turned off for one workspace only: a workspace row with the same profile.
            shared = _find(db, None, app_id) if owner is not None else None
            if shared is None:
                raise SiteNotFound(app_id)
            row = ExtensionAiSite(tenant_id=owner, app_id=app_id, name=shared.name, kind="custom", profile=dict(shared.profile or {}), created_at=_now())
            db.add(row)
        changes = {key: value for key, value in body.items() if key != "enabled"}
        if changes:
            row.profile = _custom_profile(changes, app_id=app_id, existing=dict(row.profile or {}))
            row.name = row.profile["name"]
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise SiteError("enabled is true or false.")
            row.enabled = body["enabled"]
    row.updated_by = by[:320]
    row.updated_at = _now()
    db.flush()
    return _row_view(row)


def remove_site(db: Session, tenant_id: str, app_id: str, *, scope: str = "workspace") -> None:
    """Remove a custom site, or a row that turned a built-in site off (it is on again)."""

    owner = _scope_tenant(scope, tenant_id)
    row = _find(db, owner, app_id)
    if row is None:
        raise SiteNotFound(app_id)
    db.delete(row)
    db.flush()
