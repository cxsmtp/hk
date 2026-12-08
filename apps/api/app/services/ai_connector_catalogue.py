"""The browser extension's AI connector catalogue: how it recognises an employee connecting a company data source (Google
Drive, Gmail, OneDrive / SharePoint, Outlook, GitHub, Slack, Dropbox, Box, Notion, ...) to an AI assistant in the
browser ("Connect Google Drive" in ChatGPT, Claude, Gemini, Copilot, ...).

Such a connection is an OAuth consent: the AI site opens the data source's authorize page on its identity provider
(accounts.google.com, login.microsoftonline.com, github.com/login/oauth, slack.com/oauth, ...) with the AI vendor's
``redirect_uri`` and ``client_id``. Once the employee consents, the AI vendor reads the data from its own servers, where
nothing on the device can see it. So the extension acts at the consent page (extension/src/ai-connector-guard.ts):

- ``providers``: the identity providers' hosts and authorize paths, and which data source a consent there is for. For
  Google and Microsoft, whose same authorize page also serves plain "Sign in with Google / Microsoft", a consent counts
  only when its ``scope`` asks for a data source (``scope_sources`` markers: Drive, Gmail, Files, Mail, ...), so a
  sign-in (openid, email, profile, User.Read) is never touched. The others have one ``source``.
- ``ai_apps``: each AI assistant's ``redirect_hosts`` (the host of the ``redirect_uri`` it registers) and, optionally,
  its OAuth ``client_ids``; a consent is the AI app's when either matches. ``site_hosts`` are the AI site's own hosts
  and ``connector_ui_selectors`` its "connect a data source" buttons and dialogs: a second, weaker signal the content
  script reports, used to name the AI app of a consent whose redirect_uri is not in the catalogue.

The policy (allow / warn / block per data source and AI app) is the tenant's (app/services/ai_connector_policy_service.py);
this catalogue is data only, the same for every tenant, sent with the policy sync and in the public catalogue, versioned
like the site profiles (app/services/extension_catalogue.py). The extension checks every field and falls back to its
built-in copy, extension/src/catalogue/connector-catalogue.default.json, which tests/test_ai_connector_policy.py keeps
the same as the defaults here. Change both (and the version) together.

No client id is listed by default: the vendors do not publish them and they change; the redirect_uri host is the
signal. An operator who has seen a vendor's client id can add it here.
"""

from __future__ import annotations

import copy
import re
from typing import Any

CONNECTOR_CATALOGUE_VERSION = "2026.12.1"

#: The data sources the policy names (fixed: the policy's keys). "other" is any catalogued provider without its own.
DATA_SOURCES: dict[str, str] = {
    "google_drive": "Google Drive",
    "gmail": "Gmail",
    "onedrive_sharepoint": "OneDrive / SharePoint",
    "outlook": "Outlook",
    "github": "GitHub",
    "slack": "Slack",
    "dropbox": "Dropbox",
    "box": "Box",
    "notion": "Notion",
    "other": "Other data sources",
}

MAX_PROVIDERS = 30
MAX_AI_APPS = 30
MAX_HOSTS = 10
MAX_PATHS = 10
MAX_MARKERS = 20
MAX_CLIENT_IDS = 50
MAX_SELECTORS = 20
MAX_SELECTOR_LENGTH = 300

_ID = re.compile(r"^[a-z0-9][a-z0-9_]{1,39}$")
_HOST = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_PATH = re.compile(r"^/[A-Za-z0-9._~*/-]{1,100}$")
_MARKER = re.compile(r"^[a-z0-9][a-z0-9._/-]{2,59}$")
_CLIENT_ID = re.compile(r"^[A-Za-z0-9._-]{4,200}$")
_SELECTOR_FORBIDDEN = re.compile(r"[{};<\n\r\x00]")
_VERSION = re.compile(r"^[A-Za-z0-9._-]{1,40}$")

_GOOGLE_DRIVE_MARKERS = ["auth/drive", "auth/documents", "auth/spreadsheets", "auth/presentations"]

CONNECTOR_CATALOGUE: dict[str, Any] = {
    "providers": [
        {
            "id": "google",
            "name": "Google",
            "hosts": ["accounts.google.com"],
            "authorize_paths": ["/o/oauth2/auth", "/o/oauth2/v2/auth", "/signin/oauth"],
            "scope_sources": [
                {"source": "gmail", "markers": ["auth/gmail", "mail.google.com"]},
                {"source": "google_drive", "markers": _GOOGLE_DRIVE_MARKERS},
            ],
        },
        {
            "id": "microsoft",
            "name": "Microsoft",
            "hosts": ["login.microsoftonline.com", "login.live.com"],
            "authorize_paths": ["/*/oauth2/v2.0/authorize", "/*/oauth2/authorize", "/oauth20_authorize.srf"],
            "scope_sources": [
                {"source": "outlook", "markers": ["mail.read", "mail.send", "calendars.read"]},
                {"source": "onedrive_sharepoint", "markers": ["files.read", "sites.read", "myfiles.read", "allsites.read", "onedrive.read"]},
            ],
        },
        {"id": "github", "name": "GitHub", "hosts": ["github.com"], "authorize_paths": ["/login/oauth/authorize"], "source": "github"},
        {"id": "slack", "name": "Slack", "hosts": ["slack.com", "*.slack.com"], "authorize_paths": ["/oauth/v2/authorize", "/oauth/authorize"], "source": "slack"},
        {"id": "dropbox", "name": "Dropbox", "hosts": ["www.dropbox.com", "dropbox.com"], "authorize_paths": ["/oauth2/authorize"], "source": "dropbox"},
        {"id": "box", "name": "Box", "hosts": ["account.box.com"], "authorize_paths": ["/api/oauth2/authorize"], "source": "box"},
        {"id": "notion", "name": "Notion", "hosts": ["api.notion.com"], "authorize_paths": ["/v1/oauth/authorize"], "source": "notion"},
        {"id": "atlassian", "name": "Atlassian (Jira, Confluence)", "hosts": ["auth.atlassian.com"], "authorize_paths": ["/authorize"], "source": "other"},
    ],
    "ai_apps": [
        {
            "id": "chatgpt",
            "name": "ChatGPT",
            "redirect_hosts": ["chatgpt.com", "chat.openai.com"],
            "client_ids": [],
            "site_hosts": ["chatgpt.com", "chat.openai.com"],
            "connector_ui_selectors": [
                "[data-testid*='connector' i]",
                "a[href*='#settings/Connectors']",
                "[role='dialog'] button[aria-label*='connect' i]",
            ],
        },
        {
            "id": "claude",
            "name": "Claude",
            "redirect_hosts": ["claude.ai"],
            "client_ids": [],
            "site_hosts": ["claude.ai"],
            "connector_ui_selectors": [
                "a[href*='/settings/connectors']",
                "[data-testid*='connector' i]",
                "[data-testid*='integration' i]",
            ],
        },
        {
            "id": "gemini",
            "name": "Gemini",
            "redirect_hosts": ["gemini.google.com", "aistudio.google.com", "notebooklm.google.com"],
            "client_ids": [],
            "site_hosts": ["gemini.google.com", "aistudio.google.com", "notebooklm.google.com"],
            "connector_ui_selectors": ["a[href*='/extensions']", "a[href*='/apps']"],
        },
        {
            "id": "microsoft_copilot",
            "name": "Microsoft Copilot",
            "redirect_hosts": ["copilot.microsoft.com", "copilot.cloud.microsoft", "m365.cloud.microsoft"],
            "client_ids": [],
            "site_hosts": ["copilot.microsoft.com", "copilot.cloud.microsoft", "m365.cloud.microsoft"],
            "connector_ui_selectors": ["[data-testid*='connector' i]"],
        },
        {
            "id": "perplexity",
            "name": "Perplexity",
            "redirect_hosts": ["www.perplexity.ai", "perplexity.ai"],
            "client_ids": [],
            "site_hosts": ["www.perplexity.ai", "perplexity.ai"],
            "connector_ui_selectors": ["a[href*='/account/connectors']", "[data-testid*='connector' i]"],
        },
        {
            "id": "mistral",
            "name": "Mistral Le Chat",
            "redirect_hosts": ["chat.mistral.ai"],
            "client_ids": [],
            "site_hosts": ["chat.mistral.ai"],
            "connector_ui_selectors": ["a[href*='/connections']"],
        },
        {
            "id": "grok",
            "name": "Grok",
            "redirect_hosts": ["grok.com"],
            "client_ids": [],
            "site_hosts": ["grok.com"],
            "connector_ui_selectors": [],
        },
    ],
}


# ---- Checks (the extension's, in short) ---------------------------------------------------------------------------


def _list_of(value: Any, pattern: re.Pattern[str], maximum: int, *, allow_empty: bool = False) -> bool:
    return (
        isinstance(value, list)
        and (allow_empty or bool(value))
        and len(value) <= maximum
        and all(isinstance(item, str) and pattern.match(item) for item in value)
    )


def _selectors_valid(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= MAX_SELECTORS
        and all(
            isinstance(item, str) and item and item == item.strip() and len(item) <= MAX_SELECTOR_LENGTH and not _SELECTOR_FORBIDDEN.search(item)
            for item in value
        )
    )


def provider_problems(provider: Any) -> list[str]:
    if not isinstance(provider, dict):
        return ["not an object"]
    problems: list[str] = []
    if not isinstance(provider.get("id"), str) or not _ID.match(provider["id"]):
        problems.append("id")
    name = provider.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        problems.append("name")
    if not _list_of(provider.get("hosts"), _HOST, MAX_HOSTS):
        problems.append("hosts")
    if not _list_of(provider.get("authorize_paths"), _PATH, MAX_PATHS):
        problems.append("authorize_paths")
    has_source = "source" in provider
    has_scopes = "scope_sources" in provider
    if has_source == has_scopes:
        problems.append("source")  # exactly one of source / scope_sources
    elif has_source and provider.get("source") not in DATA_SOURCES:
        problems.append("source")
    elif has_scopes:
        scopes = provider.get("scope_sources")
        if not isinstance(scopes, list) or not scopes or len(scopes) > len(DATA_SOURCES):
            problems.append("scope_sources")
        else:
            for item in scopes:
                if (
                    not isinstance(item, dict)
                    or item.get("source") not in DATA_SOURCES
                    or not _list_of(item.get("markers"), _MARKER, MAX_MARKERS)
                ):
                    problems.append("scope_sources")
                    break
    return problems


def ai_app_problems(app: Any) -> list[str]:
    if not isinstance(app, dict):
        return ["not an object"]
    problems: list[str] = []
    if not isinstance(app.get("id"), str) or not _ID.match(app["id"]):
        problems.append("id")
    name = app.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        problems.append("name")
    if not _list_of(app.get("redirect_hosts", []), _HOST, MAX_HOSTS, allow_empty=True):
        problems.append("redirect_hosts")
    if not _list_of(app.get("client_ids", []), _CLIENT_ID, MAX_CLIENT_IDS, allow_empty=True):
        problems.append("client_ids")
    if not app.get("redirect_hosts") and not app.get("client_ids"):
        problems.append("redirect_hosts")
    if not _list_of(app.get("site_hosts", []), _HOST, MAX_HOSTS, allow_empty=True):
        problems.append("site_hosts")
    if not _selectors_valid(app.get("connector_ui_selectors", [])):
        problems.append("connector_ui_selectors")
    return problems


def catalogue_problems(catalogue: Any) -> list[str]:
    if not isinstance(catalogue, dict):
        return ["not an object"]
    problems: list[str] = []
    providers = catalogue.get("providers")
    apps = catalogue.get("ai_apps")
    if not isinstance(providers, list) or not providers or len(providers) > MAX_PROVIDERS:
        problems.append("providers")
    else:
        for item in providers:
            problems.extend(f"provider {item.get('id') if isinstance(item, dict) else '?'}: {p}" for p in provider_problems(item))
    if not isinstance(apps, list) or not apps or len(apps) > MAX_AI_APPS:
        problems.append("ai_apps")
    else:
        for item in apps:
            problems.extend(f"ai_app {item.get('id') if isinstance(item, dict) else '?'}: {p}" for p in ai_app_problems(item))
    return problems


def ai_app_names() -> dict[str, str]:
    return {app["id"]: app["name"] for app in CONNECTOR_CATALOGUE["ai_apps"]}


def catalogue_payload() -> dict[str, Any]:
    """The policy-sync (and public catalogue) keys: ``connector_catalogue_version`` and ``connector_catalogue``."""

    assert _VERSION.match(CONNECTOR_CATALOGUE_VERSION)
    return {
        "connector_catalogue_version": CONNECTOR_CATALOGUE_VERSION,
        "connector_catalogue": copy.deepcopy(CONNECTOR_CATALOGUE),
    }
