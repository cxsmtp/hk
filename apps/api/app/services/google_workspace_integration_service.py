from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import quote



_GOOGLE_MEET_NOTETAKER_ACTIONS: dict[str, dict[str, Any]] = {
    "remove_calendar_notetaker_invitee": {
        "label": "Remove AI notetaker from Google Calendar invite",
        "side_effect": "meeting_calendar_invitee_removal",
        "requires": ("meeting_id", "notetaker_email"),
    },
    "remove_meeting_participant": {
        "label": "Remove AI notetaker from Google Meet",
        "side_effect": "meeting_participant_removal",
        "requires": ("meeting_id",),
    },
    "disable_meeting_transcription": {
        "label": "Disable Google Meet transcription",
        "side_effect": "meeting_transcription_disable",
        "requires": ("meeting_id",),
    },
    "disable_meeting_recording": {
        "label": "Disable Google Meet recording",
        "side_effect": "meeting_recording_disable",
        "requires": ("meeting_id",),
    },
    "harden_meeting_admission": {
        "label": "Harden Google Meet admission controls",
        "side_effect": "meeting_admission_hardening",
        "requires": ("meeting_id",),
    },
}


def google_meet_notetaker_action_catalog() -> list[dict[str, Any]]:
    return [
        {
            "action": action,
            "provider_control_path": "google_workspace",
            "label": str(payload["label"]),
            "side_effect": str(payload["side_effect"]),
            "required_fields": list(payload["requires"]),
        }
        for action, payload in _GOOGLE_MEET_NOTETAKER_ACTIONS.items()
    ]


def _env_flag(name: str) -> bool:
    return str(os.getenv(name) or "").strip().lower() in {"1", "true", "yes", "on"}


def _env_action_key(action: str, suffix: str) -> str:
    token = str(action or "").strip().upper().replace("-", "_")
    return f"HAWK_GOOGLE_MEET_{token}_{suffix}"


def _path_value(value: Any) -> str:
    """One URL path segment from request data; "." and ".." would let a value climb to another API path."""
    text = str(value or "")
    if text.strip() in {".", ".."}:
        raise ValueError("path value is a dot segment")
    return quote(text, safe="")


def _format_google_path(template: str, payload: dict[str, Any]) -> str:
    values = {
        "calendar_id": _path_value(str(payload.get("calendar_id") or "primary")),
        "meeting_id": _path_value(str(payload.get("meeting_id") or "")),
        "participant_id": _path_value(str(payload.get("participant_id") or "")),
        "notetaker_email": _path_value(str(payload.get("notetaker_email") or "")),
        "organizer_user_id": _path_value(str(payload.get("organizer_user_id") or "")),
    }
    return template.format(**values)


def build_google_meet_notetaker_operation(
    *,
    action: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Build a server-configured Google Workspace operation for meeting controls.

    Google Meet and Calendar enforcement depends on Workspace edition, admin
    permissions, and API availability. Hawk therefore requires explicit
    action-specific templates instead of pretending one universal endpoint works
    for every tenant.
    """
    action_token = str(action or "").strip().lower()
    catalog_entry = _GOOGLE_MEET_NOTETAKER_ACTIONS.get(action_token)
    if catalog_entry is None:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "configured": False,
            "reason": "unsupported_google_workspace_action",
        }

    missing = [
        field
        for field in catalog_entry["requires"]
        if not str(payload.get(field) or "").strip()
    ]
    if missing:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "configured": False,
            "reason": "missing_required_google_workspace_fields",
            "missing_fields": missing,
        }

    method = str(os.getenv(_env_action_key(action_token, "METHOD")) or "").strip().upper()
    path_template = str(os.getenv(_env_action_key(action_token, "PATH_TEMPLATE")) or "").strip()
    if not method or not path_template:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "configured": False,
            "reason": "google_workspace_action_not_configured",
            "required_env": [
                _env_action_key(action_token, "METHOD"),
                _env_action_key(action_token, "PATH_TEMPLATE"),
            ],
        }

    body_template = str(os.getenv(_env_action_key(action_token, "BODY_JSON")) or "").strip()
    body: dict[str, Any] | None = None
    if body_template:
        try:
            loaded_body = json.loads(body_template)
        except Exception:
            try:
                loaded_body = json.loads(body_template.format(**{k: str(v or "") for k, v in payload.items()}))
            except Exception:
                return {
                    "provider_control_path": "google_workspace",
                    "action": action_token,
                    "configured": False,
                    "reason": "google_workspace_body_template_invalid",
                }
        if not isinstance(loaded_body, dict):
            return {
                "provider_control_path": "google_workspace",
                "action": action_token,
                "configured": False,
                "reason": "google_workspace_body_template_invalid",
            }
        body = loaded_body

    try:
        path = _format_google_path(path_template, payload)
    except Exception:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "configured": False,
            "reason": "google_workspace_path_template_invalid",
        }

    return {
        "provider_control_path": "google_workspace",
        "action": action_token,
        "configured": True,
        "method": method,
        "path": path,
        "body": body,
        "side_effect": catalog_entry["side_effect"],
    }


def _organizer_confirmed(token: str, organizer: str, payload: dict[str, Any], http_client: Any | None) -> bool:
    """Google's own answer: is ``organizer`` the organizer of this event on their primary calendar?"""
    try:
        url = f"https://www.googleapis.com/calendar/v3/calendars/primary/events/{_path_value(payload.get('meeting_id'))}"
    except ValueError:
        return False
    headers = {"Authorization": f"Bearer {token}"}
    try:
        if http_client is not None:
            response = http_client.request("GET", url, headers=headers, timeout=10)
        else:
            from app.services.integration_connector_service import meeting_control_request

            response = meeting_control_request("google_workspace", "GET", url, headers=headers)
        if int(getattr(response, "status_code", 0)) != 200:
            return False
        event = response.json()
    except Exception:  # noqa: BLE001 - any failure means "not confirmed"
        return False
    found = event.get("organizer") if isinstance(event, dict) else None
    if not isinstance(found, dict):
        return False
    return bool(found.get("self")) or str(found.get("email") or "").strip().lower() == organizer


def execute_google_meet_notetaker_action(
    *,
    action: str,
    payload: dict[str, Any],
    access_token: str | None = None,
    http_client: Any | None = None,
    connector: tuple[dict[str, Any], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a Google Meet/Calendar notetaker control when configured."""
    action_token = str(action or "").strip().lower()
    if not _env_flag("HAWK_GOOGLE_MEET_EXECUTION_ENABLED"):
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "control_mode": "external_required",
            "performed": False,
            "reason": "google_workspace_execution_not_configured",
        }

    # HK-00.03.74: the tenant's own Google Workspace connector (service account, domain-wide delegation), acting as
    # the meeting's organizer with the Calendar scope; not one token for the whole server.
    token, token_problem = str(access_token or "").strip(), ""
    if not token and connector is not None:
        from app.services.integration_connector_service import meeting_control_token

        # The organizer is named by the device, so it is never trusted on its own: it must be in the Workspace's own
        # domain, and Google must confirm (below) that this user organizes the event before Hawk changes anything.
        organizer = str(payload.get("organizer_email") or "").strip().lower()
        admin_domain = str((connector[0] or {}).get("admin_email") or "").strip().lower().rpartition("@")[2]
        if "@" not in organizer or (admin_domain and organizer.rpartition("@")[2] != admin_domain):
            return {
                "provider_control_path": "google_workspace",
                "action": action_token,
                "control_mode": "external_required",
                "performed": False,
                "reason": "meeting_organizer_unknown",
            }
        scope = str(os.getenv("HAWK_GOOGLE_MEET_SCOPES") or "https://www.googleapis.com/auth/calendar").strip()
        token, token_problem = meeting_control_token("google_workspace", connector[0], connector[1], subject=organizer, scope=scope)
        if token and not _organizer_confirmed(token, organizer, payload, http_client):
            return {
                "provider_control_path": "google_workspace",
                "action": action_token,
                "control_mode": "external_required",
                "performed": False,
                "reason": "meeting_organizer_not_confirmed",
            }
    if not token:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "control_mode": "external_required",
            "performed": False,
            "reason": "google_workspace_credentials_not_configured",
            "credential_problem": token_problem[:300],
        }

    operation = build_google_meet_notetaker_operation(action=action_token, payload=payload)
    if not operation.get("configured"):
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "control_mode": "external_required",
            "performed": False,
            "reason": operation.get("reason") or "google_workspace_action_not_configured",
            "google_operation": {k: v for k, v in operation.items() if k not in {"body"}},
        }

    base_url = "https://www.googleapis.com"
    url = f"{base_url}/{str(operation['path']).lstrip('/')}"
    body = operation.get("body")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    try:
        if http_client is not None:
            response = http_client.request(
                operation["method"],
                url,
                headers=headers,
                json=body,
                timeout=10,
            )
            status_code = int(getattr(response, "status_code", 0))
        else:
            # Through the connector HTTP layer and the monitoring destination policy (HK-00.03.74).
            from app.services.integration_connector_service import meeting_control_request

            response = meeting_control_request("google_workspace", operation["method"], url, headers=headers, json_body=body)
            status_code = int(getattr(response, "status_code", 0))
    except Exception as exc:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "control_mode": "incomplete",
            "performed": False,
            "reason": "google_workspace_action_failed",
            "error": type(exc).__name__,
            "google_operation": {
                "method": operation["method"],
                "path": operation["path"],
                "side_effect": operation.get("side_effect"),
            },
        }

    google_operation = {
        "method": operation["method"],
        "path": operation["path"],
        "side_effect": operation.get("side_effect"),
    }
    if 200 <= status_code < 300:
        return {
            "provider_control_path": "google_workspace",
            "action": action_token,
            "control_mode": "external_action_triggered",
            "performed": True,
            "reason": "google_workspace_action_succeeded",
            "status_code": status_code,
            "google_operation": google_operation,
        }
    return {
        "provider_control_path": "google_workspace",
        "action": action_token,
        "control_mode": "incomplete",
        "performed": False,
        "reason": "google_workspace_action_rejected",
        "status_code": status_code,
        "google_operation": google_operation,
    }


# --- Domain-wide delegation: Drive agent access (Pillar 3) ----------------------------------------------------------
#
# Hawk AI reads which third-party apps hold Google Drive access through a service account with domain-wide
# delegation, impersonating a Workspace admin (app/services/google_drive_agent_access_service.py). The service account
# key is stored encrypted on the tenant's drive connection (app/services/drive_agent_access_connections.py, the same
# Fernet encryption as monitoring connectors), never in the environment, and never returned or logged.

GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
GOOGLE_ADMIN_API_BASE = "https://admin.googleapis.com"

# Least privilege for the inventory and revocation (Google Admin SDK reference):
# - users.list                       -> admin.directory.user.readonly
# - tokens.list / tokens.delete      -> admin.directory.user.security (there is no read-only token scope: listing
#                                       tokens already needs it, and it is also what lets Hawk revoke)
# - activities.list (token reports)  -> admin.reports.audit.readonly
GOOGLE_DRIVE_AGENT_ACCESS_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",
)


def parse_service_account_key(raw: Any) -> dict[str, Any]:
    """The service account key JSON (as downloaded from Google Cloud), checked. Errors never quote the key."""

    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except ValueError:
            raise ValueError("The service account key is not valid JSON.") from None
    elif isinstance(raw, dict):
        data = dict(raw)
    else:
        raise ValueError("The service account key is missing.")
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise ValueError('The key is not a service account key (its "type" must be "service_account").')
    missing = [field for field in ("client_email", "private_key", "client_id") if not str(data.get(field) or "").strip()]
    if missing:
        raise ValueError(f"The service account key has no {', '.join(missing)}.")
    if "PRIVATE KEY" not in str(data.get("private_key")):
        raise ValueError("The service account key's private_key is not a PEM private key.")
    token_uri = str(data.get("token_uri") or GOOGLE_TOKEN_URI)
    if not (token_uri.startswith("https://oauth2.googleapis.com/") or token_uri.startswith("https://accounts.google.com/")):
        raise ValueError("The service account key's token_uri is not a Google token endpoint.")
    return {
        "type": "service_account",
        "client_email": str(data["client_email"]).strip(),
        "client_id": str(data["client_id"]).strip(),
        "private_key": str(data["private_key"]),
        "private_key_id": str(data.get("private_key_id") or ""),
        "project_id": str(data.get("project_id") or ""),
        "token_uri": token_uri,
    }


def build_delegated_assertion(
    service_account: dict[str, Any],
    *,
    subject: str,
    scopes: tuple[str, ...] | list[str] = GOOGLE_DRIVE_AGENT_ACCESS_SCOPES,
    now: int | None = None,
) -> str:
    """The signed JWT (RS256) a service account exchanges for an access token impersonating ``subject``."""

    import time as _time

    import jwt  # PyJWT[crypto], already a dependency

    issued = int(now if now is not None else _time.time())
    claims = {
        "iss": service_account["client_email"],
        "sub": subject,
        "scope": " ".join(scopes),
        "aud": service_account.get("token_uri") or GOOGLE_TOKEN_URI,
        "iat": issued,
        "exp": issued + 3600,
    }
    headers = {"kid": service_account["private_key_id"]} if service_account.get("private_key_id") else None
    return jwt.encode(claims, service_account["private_key"], algorithm="RS256", headers=headers)


class GoogleWorkspaceDirectoryClient:
    """Admin SDK Directory (users, tokens) and Reports (token activity) through domain-wide delegation."""

    def __init__(
        self,
        *,
        service_account: dict[str, Any],
        admin_email: str,
        customer_id: str = "my_customer",
        http: Any | None = None,
        api_base: str = GOOGLE_ADMIN_API_BASE,
    ) -> None:
        from app.services.agent_access_http import RetryingHttpClient

        self.service_account = service_account
        self.admin_email = admin_email
        self.customer_id = customer_id or "my_customer"
        self.api_base = api_base.rstrip("/")
        self.http = http or RetryingHttpClient(source="google_workspace")
        self._token: str | None = None
        self._token_expires = 0.0

    def access_token(self) -> str:
        import time as _time

        from app.services.agent_access_http import ProviderHttpError

        if self._token and _time.time() < self._token_expires - 60:
            return self._token
        assertion = build_delegated_assertion(self.service_account, subject=self.admin_email)
        body = self.http.json(
            "POST",
            self.service_account.get("token_uri") or GOOGLE_TOKEN_URI,
            data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion},
        )
        token = str(body.get("access_token") or "")
        if not token:
            raise ProviderHttpError("Google did not return an access token for the delegated service account.")
        self._token = token
        self._token_expires = _time.time() + float(body.get("expires_in") or 3600)
        return token

    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token()}"}

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.http.json("GET", f"{self.api_base}{path}", params=params or {}, headers=self._auth())

    def list_users(self, *, page_size: int = 500, limit: int | None = None):
        """Every user of the customer (paged by pageToken)."""

        page_token: str | None = None
        seen = 0
        while True:
            params: dict[str, Any] = {
                "customer": self.customer_id,
                "maxResults": page_size,
                "projection": "basic",
                "orderBy": "email",
                "fields": "nextPageToken,users(id,primaryEmail,name/fullName,suspended,isAdmin)",
            }
            if page_token:
                params["pageToken"] = page_token
            body = self._get("/admin/directory/v1/users", params)
            for user in body.get("users") or []:
                yield user
                seen += 1
                if limit is not None and seen >= limit:
                    return
            page_token = body.get("nextPageToken")
            if not page_token:
                return

    def list_tokens(self, user_key: str) -> list[dict[str, Any]]:
        """The OAuth tokens a user has granted to third-party apps (tokens.list is not paged)."""

        body = self._get(f"/admin/directory/v1/users/{quote(user_key, safe='')}/tokens")
        return [item for item in body.get("items") or [] if isinstance(item, dict)]

    def delete_token(self, user_key: str, client_id: str) -> None:
        self.http.request(
            "DELETE",
            f"{self.api_base}/admin/directory/v1/users/{quote(user_key, safe='')}/tokens/{quote(client_id, safe='')}",
            headers=self._auth(),
        )

    def list_token_activities(self, *, start_time: str, page_size: int = 1000, max_pages: int = 50):
        """Reports API "token" application events (authorize, revoke, activity...) for all users since ``start_time``.

        Google keeps token audit events for about 6 months; ``max_pages`` bounds a very busy domain."""

        page_token: str | None = None
        for _ in range(max_pages):
            params: dict[str, Any] = {"maxResults": page_size, "startTime": start_time}
            if page_token:
                params["pageToken"] = page_token
            body = self._get("/admin/reports/v1/activity/users/all/applications/token", params)
            for item in body.get("items") or []:
                yield item
            page_token = body.get("nextPageToken")
            if not page_token:
                return
