"""The HK-00.03.44 connectors end to end against local HTTP servers that answer as the vendors' APIs are documented
(December 2026): Okta, ChatGPT Enterprise (Compliance API), GitHub Copilot, Microsoft Sentinel and Splunk as sources,
and Google Vertex AI.

Same approach as tests/test_connector_vendor_e2e.py: real sockets on 127.0.0.1, Hawk AI's outbound path unchanged
(destination policy, sign-in, paging, retries), only the last hop sent to the local server. Each connector is driven
through the console's routes (create, Pull now, Test connection, the card, Fetched items) and covers: a refused sign-in,
a missing permission, pages, a rate limit and its retry, a second pull resuming from its cursor without duplicates, and
an answer that is not what the API documents.

- Okta: /api/v1/logs (since/until, filter, Link rel="next" with after, X-Rate-Limit-Remaining/Reset, 429), /api/v1/apps,
  /oauth2/v1/token (client credentials with a private_key_jwt client assertion), errorCode/errorSummary bodies.
- ChatGPT Enterprise: /v1/compliance/workspaces/{id}/users|gpts|conversations|logs with limit/after and has_more/last_id.
- GitHub: /orgs/{org}/copilot/billing/seats, /copilot/metrics, /audit-log (Link paging, X-GitHub-Api-Version, 403 with
  X-RateLimit-Remaining 0), GitHub App JWT → /orgs/{org}/installation → /app/installations/{id}/access_tokens.
- Log Analytics: POST /v1/workspaces/{id}/query {query, timespan}, tables/columns/rows, InsufficientAccessError,
  BadArgumentError → SyntaxError. Entra client credentials for https://api.loganalytics.io/.default.
- Splunk: POST /services/search/jobs/export (output_mode=json, earliest_time/latest_time), JSON lines, XML 401.
- Google: RFC 7523 service-account JWT (no subject) at oauth2.googleapis.com, the metadata server for workload identity,
  {region}-aiplatform.googleapis.com/v1 endpoints and models (nextPageToken), logging.googleapis.com/v2/entries:list.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import settings
from app.services import connector_http, outbound_destination_policy
from tests.test_connector_vendor_e2e import _REAL_CLIENT, _ToLocalServer, _create, _items, _pull, env  # noqa: F401

MS_TENANT = "11111111-2222-3333-4444-555555555555"
MS_CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
LA_WORKSPACE = "99999999-8888-7777-6666-555555555555"
MS_SECRET = "la-secret-value"
WORKSPACE = "ws-acme01"
GCP_PROJECT = "acme-ai-prod"


def _rsa() -> tuple[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return pem, key.public_key()


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _just_now() -> datetime:
    """A record that appears between two pulls: before the second pull's window ends (now)."""

    return datetime.now(timezone.utc) - timedelta(seconds=2)


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class State:
    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self.now = now
        self.requests: list[tuple[str, str, str]] = []
        self.request_headers: list[dict[str, str]] = []
        # Okta
        self.okta_private_pem, self.okta_public = _rsa()
        self.okta_granted = {"okta.logs.read", "okta.apps.read"}
        self.okta_logs_allowed = True
        self.okta_throttle = 0
        self.okta_malformed = False
        self.okta_budget_header = True
        self.okta_token_forms: list[dict[str, str]] = []
        self.okta_sso = [
            _okta_event("e-1", now - timedelta(hours=30), "user.authentication.sso", "ChatGPT Enterprise"),
            _okta_event("e-2", now - timedelta(hours=20), "user.authentication.sso", "Salesforce"),
            _okta_event("e-3", now - timedelta(hours=10), "user.authentication.sso", "Claude for Work"),
            _okta_event("e-4", now - timedelta(hours=5), "user.authentication.sso", "Workday"),
        ]
        self.okta_admin = [
            _okta_event("a-1", now - timedelta(hours=26), "application.lifecycle.create", "ChatGPT Enterprise"),
            _okta_event("a-2", now - timedelta(hours=14), "policy.lifecycle.update", "Default Policy"),
            _okta_event("a-3", now - timedelta(hours=3), "user.account.privilege.grant", "Super Administrator"),
        ]
        self.okta_apps = [
            {"id": "0oa1", "name": "chatgpt_enterprise", "label": "ChatGPT Enterprise", "status": "ACTIVE", "signOnMode": "SAML_2_0", "created": "2026-01-01T00:00:00.000Z"},
            {"id": "0oa2", "name": "salesforce", "label": "Salesforce", "status": "ACTIVE", "signOnMode": "SAML_2_0"},
            {"id": "0oa3", "name": "oidc_client", "label": "Claude", "status": "ACTIVE", "signOnMode": "OPENID_CONNECT"},
        ]
        # ChatGPT Enterprise
        self.chatgpt_logs_exist = True
        self.chatgpt_conversations = [
            _conversation("conv-1", now - timedelta(hours=40), "Board pack summary", "Here is card 4111 1111 1111 1111 exp 12/29 for the vendor"),
            _conversation("conv-2", now - timedelta(hours=12), "Recipe ideas", "Suggest a pasta recipe"),
            _conversation("conv-3", now - timedelta(hours=2), "Rotate key", "my key is AKIAIOSFODNN7EXAMPLE and secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ]
        # GitHub
        self.gh_app_pem, self.gh_app_public = _rsa()
        self.gh_throttle = 0
        self.gh_enterprise = True
        self.gh_installation_requests = 0
        self.gh_seats = [_seat(f"dev{i}", now - timedelta(days=i)) for i in range(5)]
        self.gh_audit = [
            {"@timestamp": int((now - timedelta(hours=h)).timestamp() * 1000), "_document_id": f"doc-{h}", "action": action, "actor": "owner1", "org": "acme"}
            for h, action in ((30, "copilot.cfb_seat_assignment_created"), (6, "copilot.cfb_seat_assignment_refreshed"))
        ]
        # Sentinel
        self.la_reader = True
        self.la_queries: list[dict[str, Any]] = []
        self.la_rows = [
            [_iso(now - timedelta(hours=30)), "SigninLogs", "ann@acme.example", "ChatGPT", "203.0.113.5", "0"],
            [_iso(now - timedelta(hours=4)), "OfficeActivity", "bob@acme.example", "CopilotInteraction", "203.0.113.6", "Succeeded"],
        ]
        # Splunk
        self.splunk_searches: list[dict[str, str]] = []
        self.splunk_events = [
            {"_time": _iso(now - timedelta(hours=h)), "_cd": f"12:{h}", "_bkt": "proxy~12~ABC", "sourcetype": "proxy", "dest": dest, "user": "ann", "_raw": "GET https://chatgpt.com/ secret=xyz"}
            for h, dest in ((3, "chatgpt.com"), (9, "claude.ai"), (27, "gemini.google.com"))
        ]
        # Google
        self.google_pem, self.google_public = _rsa()
        self.gcp_roles = {"aiplatform", "logging"}
        self.gcp_assertions: list[dict[str, Any]] = []
        self.gcp_entries = [
            {"insertId": f"ins-{h}", "timestamp": _iso(now - timedelta(hours=h)), "severity": "NOTICE", "logName": f"projects/{GCP_PROJECT}/logs/cloudaudit.googleapis.com%2Factivity",
             "protoPayload": {"serviceName": "aiplatform.googleapis.com", "methodName": method, "authenticationInfo": {"principalEmail": "ml@acme.example"}, "resourceName": f"projects/{GCP_PROJECT}/locations/us-central1/endpoints/1"}}
            for h, method in ((50, "google.cloud.aiplatform.v1.EndpointService.CreateEndpoint"), (20, "google.cloud.aiplatform.v1.EndpointService.DeployModel"), (2, "google.cloud.aiplatform.v1.ModelService.UploadModel"))
        ]
        self.gcp_logging_malformed = False
        self.sleeps: list[float] = []


def _okta_event(uuid: str, when: datetime, event_type: str, target: str) -> dict[str, Any]:
    return {
        "uuid": uuid,
        "published": _iso(when),
        "eventType": event_type,
        "displayMessage": "User single sign on to app" if event_type == "user.authentication.sso" else "Admin change",
        "severity": "INFO",
        "actor": {"id": "00u1", "type": "User", "alternateId": "ann@acme.example", "displayName": "Ann"},
        "client": {"ipAddress": "203.0.113.5"},
        "outcome": {"result": "SUCCESS"},
        "target": [{"id": "0oaX", "type": "AppInstance", "alternateId": target, "displayName": target}],
    }


def _conversation(cid: str, when: datetime, title: str, text: str) -> dict[str, Any]:
    stamp = int(when.timestamp())
    return {
        "object": "compliance.workspace.conversation",
        "id": cid,
        "workspace_id": WORKSPACE,
        "user_id": "user-1",
        "user_email": "ann@acme.example",
        "title": title,
        "created_at": stamp - 60,
        "last_active_at": stamp,
        "messages": {"object": "list", "data": [{"id": f"{cid}-m1", "author": {"role": "user"}, "content": {"content_type": "text", "parts": [text]}, "created_at": stamp}], "has_more": False},
    }


def _seat(login: str, last: datetime) -> dict[str, Any]:
    return {
        "created_at": "2026-06-01T00:00:00Z",
        "updated_at": "2026-06-01T00:00:00Z",
        "pending_cancellation_date": None,
        "last_activity_at": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_activity_editor": "vscode/1.95.0/copilot/1.250.0",
        "plan_type": "business",
        "assignee": {"login": login, "id": hash(login) % 100000, "type": "User"},
    }


def _handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _send(self, status: int, body: Any, content_type: str = "application/json", headers: dict[str, str] | None = None) -> None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _route(self, method: str) -> None:
            host = str(self.headers.get("Host") or "").split(":")[0].lower()
            parts = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if method == "POST" else b""
            state.requests.append((method, host, self.path))
            state.request_headers.append({k.lower(): v for k, v in self.headers.items()})
            auth = str(self.headers.get("Authorization") or "")
            if host == "acme.okta.com":
                return self._okta(method, parts.path, query, body, auth)
            if host == "api.chatgpt.com":
                return self._chatgpt(parts.path, query, auth)
            if host == "api.github.com":
                return self._github(method, parts.path, query, auth)
            if host == "login.microsoftonline.com":
                form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                if parts.path.strip("/").split("/")[0] != MS_TENANT:
                    return self._send(400, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
                if form.get("client_secret") != MS_SECRET:
                    return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
                if form.get("scope") != "https://api.loganalytics.io/.default":
                    return self._send(400, {"error": "invalid_scope", "error_description": "AADSTS70011: invalid scope"})
                return self._send(200, {"access_token": "la-token", "token_type": "Bearer", "expires_in": 3599})
            if host == "api.loganalytics.io":
                return self._loganalytics(parts.path, body, auth)
            if host == "splunk.acme.example":
                return self._splunk(parts.path, body, auth)
            if host == "oauth2.googleapis.com":
                return self._google_token(body)
            if host == "metadata.google.internal":
                if self.headers.get("Metadata-Flavor") != "Google":
                    return self._send(403, {"error": "missing Metadata-Flavor"})
                return self._send(200, {"access_token": "gcp-token", "expires_in": 3599, "token_type": "Bearer"})
            if host.endswith("aiplatform.googleapis.com"):
                return self._vertex(host, parts.path, query, auth)
            if host == "logging.googleapis.com":
                return self._logging(body, auth)
            return self._send(404, {"error": "not found"})

        do_GET = lambda self: self._route("GET")  # noqa: E731
        do_POST = lambda self: self._route("POST")  # noqa: E731

        # ── Okta ──
        def _okta(self, method: str, path: str, query: dict[str, str], body: bytes, auth: str) -> None:
            if path == "/oauth2/v1/token" and method == "POST":
                form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                state.okta_token_forms.append(form)
                try:
                    claims = jwt.decode(form.get("client_assertion", ""), state.okta_public, algorithms=["RS256"], audience="https://acme.okta.com/oauth2/v1/token")
                except jwt.PyJWTError:
                    return self._send(401, {"error": "invalid_client", "error_description": "The client_assertion signature is invalid."})
                if claims.get("iss") != claims.get("sub") or form.get("grant_type") != "client_credentials":
                    return self._send(400, {"error": "invalid_client", "error_description": "bad assertion"})
                missing = set(form.get("scope", "").split()) - state.okta_granted
                if missing:
                    return self._send(400, {"error": "invalid_scope", "error_description": f"The following scopes are not allowed: {', '.join(sorted(missing))}"})
                return self._send(200, {"access_token": "okta-oauth", "token_type": "Bearer", "expires_in": 3600, "scope": form.get("scope")})
            if auth not in {"SSWS okta-token", "Bearer okta-oauth"}:
                return self._send(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided", "errorId": "x"})
            reset = str(int(time.time()) + 2)
            if path == "/api/v1/logs":
                if state.okta_throttle > 0:
                    state.okta_throttle -= 1
                    return self._send(429, {"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit due to too many requests."}, headers={"X-Rate-Limit-Limit": "60", "X-Rate-Limit-Remaining": "0", "X-Rate-Limit-Reset": reset})
                if not state.okta_logs_allowed:
                    return self._send(403, {"errorCode": "E0000006", "errorSummary": "You do not have permission to perform the requested action"})
                if state.okta_malformed:
                    return self._send(200, "<html>Okta is down for maintenance</html>", content_type="text/html")
                events = state.okta_sso if "user.authentication.sso" in query.get("filter", "") else state.okta_admin
                assert query.get("sortOrder") == "ASCENDING"
                since, until = _parse(query["since"]), _parse(query["until"])
                rows = sorted((e for e in events if since <= _parse(e["published"]) < until), key=lambda e: e["published"])
                after = int(query.get("after") or 0)
                size = min(int(query.get("limit") or 100), 2)
                page = rows[after : after + size]
                nxt = urlencode({**query, "after": str(after + len(page))})
                links = f'<https://acme.okta.com/api/v1/logs?{urlencode(query)}>; rel="self", <https://acme.okta.com/api/v1/logs?{nxt}>; rel="next"'
                headers = {"Link": links, "X-Rate-Limit-Limit": "60", "X-Rate-Limit-Remaining": "59", "X-Rate-Limit-Reset": reset}
                if state.okta_budget_header and after == 0 and page:
                    headers["X-Rate-Limit-Remaining"] = "0"  # the budget is spent: the next request waits for the reset
                return self._send(200, page, headers=headers)
            if path == "/api/v1/apps":
                after = int(query.get("after") or 0)
                page = state.okta_apps[after : after + 2]
                headers = {}
                if after + 2 < len(state.okta_apps):
                    headers["Link"] = f'<https://acme.okta.com/api/v1/apps?limit=200>; rel="self", <https://acme.okta.com/api/v1/apps?limit=200&after={after + 2}>; rel="next"'
                return self._send(200, page, headers=headers)
            return self._send(404, {"errorCode": "E0000007", "errorSummary": "Not found: Resource not found"})

        # ── ChatGPT Enterprise ──
        def _chatgpt(self, path: str, query: dict[str, str], auth: str) -> None:
            if auth != "Bearer cmp-key":
                return self._send(401, {"error": {"message": "Incorrect API key provided.", "type": "invalid_request_error", "code": "invalid_api_key"}})
            prefix = f"/v1/compliance/workspaces/{WORKSPACE}/"
            if not path.startswith(prefix):
                return self._send(404, {"error": {"message": "Workspace not found.", "type": "invalid_request_error"}})
            kind = path.removeprefix(prefix)
            after = query.get("after")

            def page(rows: list[dict[str, Any]], size: int = 2) -> None:
                start = next((i + 1 for i, row in enumerate(rows) if row["id"] == after), 0) if after else 0
                chunk = rows[start : start + size]
                more = start + size < len(rows)
                return self._send(200, {"object": "list", "data": chunk, "has_more": more, "last_id": chunk[-1]["id"] if chunk else None})

            if kind == "users":
                return page([{"id": f"user-{i}", "email": f"user{i}@acme.example", "name": f"User {i}", "role": "standard-user", "status": "active", "created_at": 1760000000} for i in range(3)])
            if kind == "gpts":
                return page([{"id": "g-1", "name": "Contract reviewer", "owner_email": "legal@acme.example", "created_at": 1760000000, "sharing": "workspace"}])
            if kind == "conversations":
                since = int(query.get("since_timestamp") or 0)
                rows = sorted((c for c in state.chatgpt_conversations if c["last_active_at"] >= since), key=lambda c: c["last_active_at"])
                return page(rows)
            if kind == "logs":
                if not state.chatgpt_logs_exist:
                    return self._send(404, {"error": {"message": "Not found", "type": "invalid_request_error"}})
                return page([{"id": "log-1", "type": "user.added", "actor_email": "owner@acme.example", "created_at": int((state.now - timedelta(hours=8)).timestamp())}])
            return self._send(404, {"error": {"message": "Unknown path"}})

        # ── GitHub ──
        def _github(self, method: str, path: str, query: dict[str, str], auth: str) -> None:
            if self.headers.get("X-GitHub-Api-Version") != "2022-11-28" or "application/vnd.github+json" not in str(self.headers.get("Accept")):
                return self._send(400, {"message": "Missing API version"})
            token = auth.removeprefix("Bearer ")
            if path == "/orgs/acme/installation" or path.startswith("/app/installations/"):
                try:
                    claims = jwt.decode(token, state.gh_app_public, algorithms=["RS256"], options={"verify_iat": False})
                except jwt.PyJWTError:
                    return self._send(401, {"message": "A JSON web token could not be decoded"})
                assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] <= 600
                if path == "/orgs/acme/installation":
                    state.gh_installation_requests += 1
                    return self._send(200, {"id": 678, "account": {"login": "acme"}})
                if path == "/app/installations/678/access_tokens" and method == "POST":
                    return self._send(201, {"token": "ghs_installation", "expires_at": "2026-12-11T12:00:00Z"})
                return self._send(404, {"message": "Not Found"})
            if token not in {"github_pat_ok", "github_pat_noperm", "ghs_installation"}:
                return self._send(401, {"message": "Bad credentials", "documentation_url": "https://docs.github.com/rest"})
            if state.gh_throttle > 0:
                state.gh_throttle -= 1
                return self._send(403, {"message": "API rate limit exceeded for installation."}, headers={"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(time.time()) + 1)})
            if not path.startswith("/orgs/acme/"):
                return self._send(404, {"message": "Not Found"})
            if token == "github_pat_noperm":
                return self._send(403, {"message": "Resource not accessible by personal access token", "documentation_url": "https://docs.github.com/rest"})
            page_no = int(query.get("page") or 1)
            if path == "/orgs/acme/copilot/billing/seats":
                size = 2
                chunk = state.gh_seats[(page_no - 1) * size : page_no * size]
                headers = {}
                if page_no * size < len(state.gh_seats):
                    headers["Link"] = f'<https://api.github.com/orgs/acme/copilot/billing/seats?per_page=100&page={page_no + 1}>; rel="next", <https://api.github.com/orgs/acme/copilot/billing/seats?per_page=100&page=3>; rel="last"'
                return self._send(200, {"total_seats": len(state.gh_seats), "seats": chunk}, headers=headers)
            if path == "/orgs/acme/copilot/metrics":
                since = _parse(query["since"])
                days = [state.now - timedelta(days=d) for d in (3, 2, 1)]
                return self._send(200, [{"date": d.strftime("%Y-%m-%d"), "total_active_users": 4, "total_engaged_users": 3} for d in days if d.date() >= since.date()])
            if path == "/orgs/acme/audit-log":
                if not state.gh_enterprise:
                    return self._send(404, {"message": "Not Found", "documentation_url": "https://docs.github.com/rest/orgs/orgs#get-the-audit-log-for-an-organization"})
                phrase = query.get("phrase", "")
                assert phrase.startswith("action:copilot created:>=")
                since = _parse(phrase.split("created:>=")[1])
                rows = [e for e in state.gh_audit if e["@timestamp"] >= since.timestamp() * 1000]
                return self._send(200, sorted(rows, key=lambda e: e["@timestamp"]))
            return self._send(404, {"message": "Not Found"})

        # ── Log Analytics ──
        def _loganalytics(self, path: str, body: bytes, auth: str) -> None:
            if auth != "Bearer la-token":
                return self._send(401, {"error": {"code": "InvalidTokenError", "message": "The provided authentication is not valid for this resource"}})
            if path != f"/v1/workspaces/{LA_WORKSPACE}/query":
                return self._send(404, {"error": {"code": "WorkspaceNotFoundError", "message": "The workspace could not be found"}})
            if not state.la_reader:
                return self._send(403, {"error": {"code": "InsufficientAccessError", "message": "The provided credentials have insufficient access to perform the requested operation"}})
            request = json.loads(body.decode())
            state.la_queries.append(request)
            if "syntaxerror" in request["query"]:
                return self._send(400, {"error": {"code": "BadArgumentError", "message": "The request had some invalid properties", "innererror": {"code": "SyntaxError", "message": "A recognition error occurred in the query.", "innererror": {"code": "SYN0002", "message": "Query could not be parsed at 'syntaxerror' on line [1,0]"}}}})
            start, end = (_parse(part) for part in request["timespan"].split("/"))
            take = int(request["query"].rsplit("| take ", 1)[1])
            rows = [row for row in state.la_rows if start <= _parse(row[0]) < end][:take]
            columns = [{"name": n, "type": t} for n, t in (("TimeGenerated", "datetime"), ("Table", "string"), ("User", "string"), ("App", "string"), ("IPAddress", "string"), ("Result", "string"))]
            return self._send(200, {"tables": [{"name": "PrimaryResult", "columns": columns, "rows": rows}]})

        # ── Splunk ──
        def _splunk(self, path: str, body: bytes, auth: str) -> None:
            if auth != "Bearer splunk-token":
                return self._send(401, '<?xml version="1.0" encoding="UTF-8"?><response><messages><msg type="WARN">call not properly authenticated</msg></messages></response>', content_type="text/xml; charset=UTF-8")
            if path != "/services/search/jobs/export":
                return self._send(404, "<response><messages><msg type=\"ERROR\">Not Found</msg></messages></response>", content_type="text/xml")
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            state.splunk_searches.append(form)
            assert form["output_mode"] == "json"
            earliest, latest = int(form["earliest_time"]), int(form["latest_time"])
            head = int(form["search"].rsplit("| head ", 1)[1])
            rows = [e for e in state.splunk_events if earliest <= _parse(e["_time"]).timestamp() < latest]
            rows.sort(key=lambda e: e["_time"], reverse=True)
            lines = [json.dumps({"preview": True, "offset": 0, "result": {"_time": "x"}})]
            lines += [json.dumps({"preview": False, "offset": i, "lastrow": i == len(rows[:head]) - 1 or None, "result": row}) for i, row in enumerate(rows[:head])]
            return self._send(200, "\n".join(lines) + "\n")

        # ── Google ──
        def _google_token(self, body: bytes) -> None:
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            try:
                claims = jwt.decode(form.get("assertion", ""), state.google_public, algorithms=["RS256"], audience="https://oauth2.googleapis.com/token")
            except jwt.PyJWTError:
                return self._send(400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
            state.gcp_assertions.append(claims)
            assert "sub" not in claims  # a service account's own token: no domain-wide delegation
            return self._send(200, {"access_token": "gcp-token", "expires_in": 3599, "token_type": "Bearer"})

        def _vertex(self, host: str, path: str, query: dict[str, str], auth: str) -> None:
            if auth != "Bearer gcp-token":
                return self._send(401, {"error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"}})
            base = f"/v1/projects/{GCP_PROJECT}/locations/us-central1/"
            if host != "us-central1-aiplatform.googleapis.com" or not path.startswith(base):
                return self._send(404, {"error": {"code": 404, "message": "Not found", "status": "NOT_FOUND"}})
            kind = path.removeprefix(base)
            if "aiplatform" not in state.gcp_roles:
                return self._send(403, {"error": {"code": 403, "message": f"Permission 'aiplatform.{kind}.list' denied on resource '//aiplatform.googleapis.com/projects/{GCP_PROJECT}/locations/us-central1' (or it may not exist).", "status": "PERMISSION_DENIED"}})
            if kind == "endpoints":
                if query.get("pageToken") == "p2":
                    return self._send(200, {"endpoints": [{"name": f"projects/1/locations/us-central1/endpoints/3", "displayName": "fraud-scorer", "createTime": "2026-11-01T00:00:00Z"}]})
                return self._send(200, {"endpoints": [{"name": f"projects/1/locations/us-central1/endpoints/{i}", "displayName": f"chat-{i}", "deployedModels": [{"id": "m"}]} for i in (1, 2)], "nextPageToken": "p2"})
            if kind == "models":
                return self._send(200, {"models": [{"name": "projects/1/locations/us-central1/models/9", "displayName": "gemma-tuned", "versionId": "1"}]})
            return self._send(404, {"error": {"code": 404, "message": "Not found"}})

        def _logging(self, body: bytes, auth: str) -> None:
            if auth != "Bearer gcp-token":
                return self._send(401, {"error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"}})
            if "logging" not in state.gcp_roles:
                return self._send(403, {"error": {"code": 403, "message": "Permission 'logging.logEntries.list' denied on resource (or it may not exist).", "status": "PERMISSION_DENIED"}})
            if state.gcp_logging_malformed:
                return self._send(200, {"entries": "not-a-list"})
            request = json.loads(body.decode())
            assert request["resourceNames"] == [f"projects/{GCP_PROJECT}"] and request["orderBy"] == "timestamp asc"
            text = request["filter"]
            assert 'protoPayload.serviceName="aiplatform.googleapis.com"' in text
            since = _parse(text.split('timestamp>="')[1].split('"')[0])
            until = _parse(text.split('timestamp<"')[1].split('"')[0])
            rows = [e for e in state.gcp_entries if since <= _parse(e["timestamp"]) < until]
            start = int(request.get("pageToken") or 0)
            chunk = rows[start : start + 2]
            answer: dict[str, Any] = {"entries": chunk}
            if start + 2 < len(rows):
                answer["nextPageToken"] = str(start + 2)
            return self._send(200, answer)

    return Handler


@pytest.fixture()
def vendors(monkeypatch: pytest.MonkeyPatch):
    state = State()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def client_factory(*args: Any, transport: Any = None, timeout: Any = None, **kwargs: Any) -> httpx.Client:
        del args, transport, kwargs
        return _REAL_CLIENT(transport=_ToLocalServer(port), timeout=timeout)

    monkeypatch.setattr(httpx, "Client", client_factory)
    monkeypatch.setattr(connector_http, "_sleep", lambda seconds: state.sleeps.append(seconds))
    monkeypatch.setattr(outbound_destination_policy, "_system_resolver", lambda _h, _p: ("93.184.216.34",))
    monkeypatch.setattr(settings, "outbound_destination_allowlist", json.dumps({"monitoring:splunk": ["https://splunk.acme.example:8089"]}))
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


def _test(env: dict, connector_id: str) -> dict:
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"])
    assert response.status_code == 200, response.text
    return response.json()


def _connector(env: dict, connector_id: str) -> dict:
    rows = env["client"].get("/monitoring/connectors", headers=env["headers"]).json()["items"]
    return next(row for row in rows if row["id"] == connector_id)


def _paths(state: State, host: str) -> list[str]:
    return [path for _m, h, path in state.requests if h == host]


def _all_items(env: dict, connector_id: str) -> list[dict]:
    return _items(env, connector_id, limit=200)["items"]


# ── Okta ────────────────────────────────────────────────────────────────────────────────────────────────────────


def _okta(env: dict, secrets: dict | None = None) -> str:
    return _create(env, "okta", {"okta_domain": "acme-admin.okta.com", "auth_choice": "api_token"}, secrets or {"api_token": "okta-token"}, name="Okta")


def test_okta_reads_ai_signins_admin_events_and_ai_apps_page_by_page(env, vendors) -> None:
    connector_id = _okta(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Sign-ins to AI apps only (ChatGPT, Claude: not Salesforce or Workday); every admin event; AI apps of the catalogue.
    assert card["item_counts"] == {"ai_signins": 2, "admin_events": 3, "ai_apps": 2}
    signins = _items(env, connector_id, item_type="ai_signins")["items"]
    assert sorted(row["title"] for row in signins) == ["User single sign on to app: ChatGPT Enterprise", "User single sign on to app: Claude for Work"]
    assert all(row["details"]["actor_email"] == "ann@acme.example" for row in signins)
    assert sorted(row["title"] for row in _items(env, connector_id, item_type="ai_apps")["items"]) == ["ChatGPT Enterprise", "Claude"]
    # The System Log was followed through its Link rel="next" pages (after=), and stopped at the first empty page.
    log_paths = [p for p in _paths(vendors, "acme.okta.com") if p.startswith("/api/v1/logs")]
    assert any("after=2" in p for p in log_paths)
    assert all("SSWS okta-token" == h.get("authorization") for h in vendors.request_headers if h.get("host", "").startswith("acme.okta.com"))
    # X-Rate-Limit-Remaining 0 on a page: the next request waited for X-Rate-Limit-Reset.
    assert vendors.sleeps and all(0 < s <= 30 for s in vendors.sleeps)
    assert "okta-token" not in json.dumps(card)
    result = _test(env, connector_id)
    assert result["ok"] is True, result


def test_okta_service_app_signs_in_with_a_private_key_jwt(env, vendors) -> None:
    connector_id = _create(
        env, "okta", {"okta_domain": "acme.okta.com", "auth_choice": "service_app"},
        {"client_id": "0oaserviceapp123456", "private_key": vendors.okta_private_pem}, name="Okta app",
    )
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    form = vendors.okta_token_forms[0]
    assert form["scope"] == "okta.logs.read okta.apps.read"
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert "PRIVATE KEY" not in json.dumps(_connector(env, connector_id))

    vendors.okta_granted = {"okta.apps.read"}
    refused = _create(env, "okta", {"okta_domain": "acme.okta.com"}, {"client_id": "0oaserviceapp123456", "private_key": vendors.okta_private_pem}, name="Okta app 2")
    error = _pull(env, refused)["last_pull_error"]
    assert "Okta API Scopes" in error and "okta.logs.read" in error
    test = _test(env, refused)
    assert test["ok"] is False and test["steps"][0]["step"] == "Sign-in"


def test_okta_wrong_token_missing_permission_and_bad_domain_are_said_plainly(env, vendors) -> None:
    wrong = _okta(env, {"api_token": "nope"})
    card = _pull(env, wrong)
    assert card["last_pull_status"] == "error"
    assert "401" in card["last_pull_error"] and "Invalid token provided" in card["last_pull_error"]

    vendors.okta_logs_allowed = False
    limited = _okta(env)
    card = _pull(env, limited)
    # The apps still arrive; the System Log reads name what to grant.
    assert card["last_pull_status"] == "partial"
    assert card["item_counts"] == {"ai_apps": 2}
    assert "403" in card["last_pull_error"] and "okta.logs.read" in card["last_pull_error"] and "Read-only Administrator" in card["last_pull_error"]
    steps = {step["step"]: step for step in _test(env, limited)["steps"]}
    assert steps["/api/v1/logs"]["ok"] is False and steps["/api/v1/apps"]["ok"] is True

    bad = _create(env, "okta", {"okta_domain": "not a domain"}, {"api_token": "okta-token"}, name="Okta bad")
    assert "enter your Okta domain" in _pull(env, bad)["last_pull_error"]


def test_okta_rate_limit_is_waited_out_and_retried(env, vendors) -> None:
    vendors.okta_throttle = 2
    vendors.okta_budget_header = False
    card = _pull(env, _okta(env))
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"]["ai_signins"] == 2
    # Two 429s, each waited out for X-Rate-Limit-Reset (an epoch time), never longer than 30 seconds.
    assert len(vendors.sleeps) == 2 and all(0 < s <= 30 for s in vendors.sleeps)


def test_okta_second_pull_resumes_from_its_cursor_without_duplicates(env, vendors) -> None:
    connector_id = _okta(env)
    _pull(env, connector_id)
    first = {row["external_id"] for row in _all_items(env, connector_id)}
    state = _connector(env, connector_id)["metadata_json"]["pull_state"]["reads"]
    assert len(state) == 2  # one cursor per System Log read
    vendors.okta_sso.append(_okta_event("e-5", _just_now(), "user.authentication.sso", "ChatGPT Enterprise"))
    vendors.requests.clear()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success"
    second = _all_items(env, connector_id)
    assert {row["external_id"] for row in second} == first | {"e-5"}
    assert len(second) == len(first) + 1
    # The second pull asked only from its cursor (the newest record less five minutes), not the 7-day lookback again.
    sso = [p for p in _paths(vendors, "acme.okta.com") if "user.authentication.sso" in p][0]
    since = _parse(parse_qs(urlsplit(sso).query)["since"][0])
    assert since > vendors.now - timedelta(hours=1)


def test_okta_answer_that_is_not_json_is_named_and_keeps_the_cursor(env, vendors) -> None:
    vendors.okta_malformed = True
    connector_id = _okta(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "cannot read (not JSON)" in card["last_pull_error"]
    assert _connector(env, connector_id)["metadata_json"]["pull_state"]["reads"] == {}


# ── ChatGPT Enterprise ──────────────────────────────────────────────────────────────────────────────────────────


def _chatgpt(env: dict, scan: str = "off", key: str = "cmp-key", workspace: str = WORKSPACE) -> str:
    return _create(env, "chatgpt_enterprise", {"workspace_id": workspace, "scan_message_content": scan}, {"api_key": key}, name="ChatGPT")


def test_chatgpt_enterprise_reads_users_gpts_conversations_and_audit_log(env, vendors) -> None:
    connector_id = _chatgpt(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"] == {"users": 3, "gpts": 1, "conversations": 3, "audit_logs": 1}
    paths = _paths(vendors, "api.chatgpt.com")
    assert any("/users?" in p and "after=user-1" in p for p in paths)  # has_more + last_id followed with after=
    conversation = _items(env, connector_id, item_type="conversations")["items"][0]
    # Metadata only: the message text is never stored.
    assert "4111" not in json.dumps(_all_items(env, connector_id)) and "pasta" not in json.dumps(_all_items(env, connector_id))
    assert conversation["details"]["user_email"] == "ann@acme.example"
    result = _test(env, connector_id)
    assert result["ok"] is True
    assert any(step.get("skipped") and "message scanning" in step["message"] for step in result["steps"])


def test_chatgpt_enterprise_message_text_goes_through_dlp_only_when_turned_on(env, vendors) -> None:
    connector_id = _chatgpt(env, scan="on")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    found = _items(env, connector_id, item_type="sensitive_conversations")["items"]
    assert {row["details"]["conversation_id"] for row in found} >= {"conv-1"}
    assert "conv-2" not in {row["details"]["conversation_id"] for row in found}
    assert all(row["severity"] == "high" and row["details"]["entity_types"] for row in found)
    stored = json.dumps(_all_items(env, connector_id))
    assert "4111 1111" not in stored and "AKIAIOSFODNN7EXAMPLE" not in stored


def test_chatgpt_enterprise_failures_are_said_plainly(env, vendors) -> None:
    assert "401" in _pull(env, _chatgpt(env, key="sk-wrong"))["last_pull_error"]
    wrong_workspace = _pull(env, _chatgpt(env, workspace="ws-other99"))
    assert wrong_workspace["last_pull_status"] == "error" and "workspace ID" in wrong_workspace["last_pull_error"]
    vendors.chatgpt_logs_exist = False
    partial = _pull(env, _chatgpt(env))
    assert partial["last_pull_status"] == "partial" and partial["item_counts"]["conversations"] == 3
    assert "audit log is not offered" in partial["last_pull_error"]


def test_chatgpt_enterprise_conversations_resume_from_their_cursor(env, vendors) -> None:
    connector_id = _chatgpt(env)
    _pull(env, connector_id)
    vendors.requests.clear()
    vendors.chatgpt_conversations.append(_conversation("conv-4", _just_now(), "New", "hello"))
    _pull(env, connector_id)
    conv = [p for p in _paths(vendors, "api.chatgpt.com") if "/conversations?" in p][0]
    since = int(parse_qs(urlsplit(conv).query)["since_timestamp"][0])
    assert since >= int((vendors.now - timedelta(hours=3)).timestamp())
    ids = [row["external_id"] for row in _items(env, connector_id, item_type="conversations")["items"]]
    assert sorted(ids) == ["conv-1", "conv-2", "conv-3", "conv-4"]


# ── GitHub Copilot ──────────────────────────────────────────────────────────────────────────────────────────────


def _github(env: dict, token: str = "github_pat_ok", org: str = "acme") -> str:
    return _create(env, "github_copilot", {"org": org, "auth_choice": "token"}, {"access_token": token}, name="Copilot")


def test_github_copilot_reads_seats_metrics_and_audit_log(env, vendors) -> None:
    connector_id = _github(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"] == {"seats": 5, "metrics": 3, "audit_events": 2}
    seats = _items(env, connector_id, item_type="seats")["items"]
    assert sorted(row["external_id"] for row in seats) == [f"dev{i}" for i in range(5)]
    assert any("page=3" in p for p in _paths(vendors, "api.github.com"))  # Link rel="next" followed
    audit = _items(env, connector_id, item_type="audit_events")["items"]
    assert {row["title"] for row in audit} == {"copilot.cfb_seat_assignment_created", "copilot.cfb_seat_assignment_refreshed"}
    assert _test(env, connector_id)["ok"] is True
    # Pulled again: the same seats are updated in place, not added again.
    _pull(env, connector_id)
    assert len(_items(env, connector_id, item_type="seats")["items"]) == 5
    assert len(_items(env, connector_id, item_type="metrics")["items"]) == 3


def test_github_copilot_signs_in_as_a_github_app_installation(env, vendors) -> None:
    connector_id = _create(env, "github_copilot", {"org": "acme", "auth_choice": "github_app", "app_id": "12345"}, {"private_key": vendors.gh_app_pem}, name="Copilot app")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert vendors.gh_installation_requests == 1
    assert ("POST", "api.github.com", "/app/installations/678/access_tokens") in vendors.requests


def test_github_copilot_rate_limit_403_is_retried_not_called_a_permission(env, vendors) -> None:
    vendors.gh_throttle = 1
    card = _pull(env, _github(env))
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert vendors.sleeps and vendors.sleeps[0] <= 30


def test_github_copilot_failures_are_said_plainly(env, vendors) -> None:
    assert "Bad credentials" in _pull(env, _github(env, token="github_pat_bad"))["last_pull_error"]
    noperm = _pull(env, _github(env, token="github_pat_noperm"))
    assert noperm["last_pull_status"] == "error" and "GitHub Copilot Business (read)" in noperm["last_pull_error"]
    vendors.gh_enterprise = False
    partial = _pull(env, _github(env))
    assert partial["last_pull_status"] == "partial" and "GitHub Enterprise Cloud" in partial["last_pull_error"]
    assert partial["item_counts"]["seats"] == 5
    assert "organization's name" in _pull(env, _github(env, org="acme/../x"))["last_pull_error"]


# ── Microsoft Sentinel (source) ─────────────────────────────────────────────────────────────────────────────────


def _sentinel(env: dict, kql: str = "", secret: str = MS_SECRET) -> str:
    config = {"workspace_id": LA_WORKSPACE, "tenant_id": MS_TENANT, "client_id": MS_CLIENT}
    if kql:
        config["kql_query"] = kql
    return _create(env, "sentinel", config, {"client_secret": secret}, name="Sentinel")


def test_sentinel_runs_the_saved_kql_over_the_cursor_window(env, vendors) -> None:
    connector_id = _sentinel(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"] == {"ai_events": 2}
    rows = _items(env, connector_id, item_type="ai_events")["items"]
    assert {row["title"] for row in rows} == {"ChatGPT", "CopilotInteraction"}
    first = vendors.la_queries[0]
    assert "union isfuzzy=true" in first["query"] and first["query"].endswith("| take 5000")
    # Second pull: from the newest row less the overlap; the same rows are not added twice.
    vendors.la_rows.append([_iso(_just_now()), "SigninLogs", "cy@acme.example", "Claude", "203.0.113.7", "0"])
    _pull(env, connector_id)
    since = _parse(vendors.la_queries[-1]["timespan"].split("/")[0])
    assert since > vendors.now - timedelta(hours=5)
    assert len(_items(env, connector_id, item_type="ai_events")["items"]) == 3
    assert _test(env, connector_id)["ok"] is True


def test_sentinel_failures_name_the_role_and_the_query_error(env, vendors) -> None:
    assert "AADSTS7000215" in _pull(env, _sentinel(env, secret="wrong"))["last_pull_error"]
    syntax = _pull(env, _sentinel(env, kql="SigninLogs | syntaxerror"))
    assert syntax["last_pull_status"] == "error" and "Query could not be parsed" in syntax["last_pull_error"]
    vendors.la_reader = False
    denied = _sentinel(env)
    card = _pull(env, denied)
    assert "403" in card["last_pull_error"] and "Log Analytics Reader" in card["last_pull_error"]
    test = _test(env, denied)
    assert test["ok"] is False and "Log Analytics Reader" in test["message"]
    bad = _create(env, "sentinel", {"workspace_id": "my-workspace", "tenant_id": MS_TENANT, "client_id": MS_CLIENT}, {"client_secret": MS_SECRET})
    assert "Workspace ID, a GUID" in _pull(env, bad)["last_pull_error"]


# ── Splunk (source) ─────────────────────────────────────────────────────────────────────────────────────────────


def _splunk(env: dict, token: str = "splunk-token", spl: str = "") -> str:
    config = {"base_url": "https://splunk.acme.example:8089"}
    if spl:
        config["spl_query"] = spl
    return _create(env, "splunk", config, {"token": token}, name="Splunk")


def test_splunk_exports_the_saved_search_over_the_cursor_window(env, vendors) -> None:
    connector_id = _splunk(env)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"] == {"ai_events": 3}
    rows = _items(env, connector_id, item_type="ai_events")["items"]
    assert {row["title"] for row in rows} == {"proxy: chatgpt.com", "proxy: claude.ai", "proxy: gemini.google.com"}
    assert "secret=xyz" not in json.dumps(rows)  # _raw is never kept
    search = vendors.splunk_searches[0]
    assert search["search"].startswith('search index=* ("chatgpt.com"') and search["search"].endswith("| head 5000")
    vendors.splunk_events.append({"_time": _iso(_just_now()), "_cd": "12:99", "_bkt": "proxy~12~ABC", "sourcetype": "proxy", "dest": "perplexity.ai"})
    _pull(env, connector_id)
    assert int(vendors.splunk_searches[-1]["earliest_time"]) > int((vendors.now - timedelta(hours=4)).timestamp())
    assert len(_items(env, connector_id, item_type="ai_events")["items"]) == 4
    assert _test(env, connector_id)["ok"] is True


def test_splunk_refuses_writing_searches_and_says_why_sign_in_failed(env, vendors) -> None:
    refused = _pull(env, _splunk(env, spl="index=proxy | outputlookup leak.csv"))
    assert refused["last_pull_status"] == "error" and "outputlookup" in refused["last_pull_error"]
    assert not vendors.splunk_searches
    denied = _pull(env, _splunk(env, token="nope"))
    assert "401" in denied["last_pull_error"] and "call not properly authenticated" in denied["last_pull_error"]
    other = _create(env, "splunk", {"base_url": "https://other.example:8089"}, {"token": "splunk-token"}, name="Splunk 2")
    assert "OUTBOUND_DESTINATION_ALLOWLIST" in _pull(env, other)["last_pull_error"]


# ── Google Vertex AI ────────────────────────────────────────────────────────────────────────────────────────────


def _service_account(state: State) -> str:
    return json.dumps({"type": "service_account", "project_id": GCP_PROJECT, "private_key_id": "k1", "private_key": state.google_pem, "client_email": "hawk@acme-ai-prod.iam.gserviceaccount.com", "client_id": "1"})


def _vertex(env: dict, state: State, region: str = "us-central1") -> str:
    return _create(env, "vertex_ai", {"project_id": GCP_PROJECT, "region": region, "auth_method": "service_account_key"}, {"service_account_json": _service_account(state)}, name="Vertex")


def test_vertex_ai_lists_endpoints_models_and_audit_logs(env, vendors) -> None:
    connector_id = _vertex(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert card["item_counts"] == {"endpoints": 3, "models": 1, "audit_logs": 3}
    assert vendors.gcp_assertions[0]["scope"] == "https://www.googleapis.com/auth/cloud-platform"
    audit = _items(env, connector_id, item_type="audit_logs")["items"]
    assert {row["details"]["actor_email"] for row in audit} == {"ml@acme.example"}
    assert sum(1 for m, h, _p in vendors.requests if h == "logging.googleapis.com") == 2  # pageToken followed
    assert "PRIVATE KEY" not in json.dumps(_connector(env, connector_id))
    assert _test(env, connector_id)["ok"] is True
    vendors.gcp_entries.append({**vendors.gcp_entries[-1], "insertId": "ins-new", "timestamp": _iso(_just_now())})
    _pull(env, connector_id)
    assert len(_items(env, connector_id, item_type="audit_logs")["items"]) == 4


def test_vertex_ai_workload_identity_uses_the_metadata_server(env, vendors) -> None:
    connector_id = _create(env, "vertex_ai", {"project_id": GCP_PROJECT, "region": "us-central1", "auth_method": "workload_identity"}, {}, name="Vertex WI")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card.get("last_pull_error")
    assert any(h == "metadata.google.internal" for _m, h, _p in vendors.requests)


def test_vertex_ai_missing_roles_bad_settings_and_malformed_logs(env, vendors) -> None:
    vendors.gcp_roles = {"logging"}
    card = _pull(env, _vertex(env, vendors))
    assert card["last_pull_status"] == "partial"
    assert "Vertex AI Viewer" in card["last_pull_error"] and "aiplatform.endpoints.list" in card["last_pull_error"]
    vendors.gcp_roles = {"aiplatform"}
    assert "Logs Viewer" in _pull(env, _vertex(env, vendors))["last_pull_error"]
    vendors.gcp_roles = {"aiplatform", "logging"}
    vendors.gcp_logging_malformed = True
    assert "cannot read" in _pull(env, _vertex(env, vendors))["last_pull_error"]
    assert "region" in _pull(env, _vertex(env, vendors, region="moon-base"))["last_pull_error"]
    not_json = _create(env, "vertex_ai", {"project_id": GCP_PROJECT, "region": "us-central1"}, {"service_account_json": "{nope"}, name="Vertex bad")
    assert "not valid JSON" in _pull(env, not_json)["last_pull_error"]


# ── The catalogue ───────────────────────────────────────────────────────────────────────────────────────────────


def test_new_connectors_are_in_the_catalogue_with_their_forms_and_guide(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    by_key = {row["provider_key"]: row for row in catalog}
    expected = {
        "okta": "#okta",
        "chatgpt_enterprise": "#chatgpt-enterprise",
        "github_copilot": "#github-copilot",
        "sentinel": "#sentinel-and-splunk",
        "splunk": "#sentinel-and-splunk",
        "vertex_ai": "#vertex-ai",
    }
    for key, anchor in expected.items():
        row = by_key[key]
        assert row["supports_live_pull"] is True and not row["is_stub"], key
        assert row["setup_guide_href"] == f"https://docs.cyquake.com/t/integrations{anchor}", key
        assert row["setup_fields"] and all(field["help"] for field in row["setup_fields"]), key
        assert all(field["target"] == "secrets" for field in row["setup_fields"] if field["kind"].startswith("secret")), key
        assert all(sig["modules"] for sig in row["signals"]), key
    okta_fields = {f["key"]: f for f in by_key["okta"]["setup_fields"]}
    assert okta_fields["client_id"]["show_when"] == {"auth_choice": "service_app"} and okta_fields["okta_domain"]["pattern"]


# ── The engine's new pieces, on their own ──────────────────────────────────────────────────────────────────────


def test_rate_limit_headers_link_paging_and_search_guard() -> None:
    from app.services import connector_query_reads as reads
    from app.services import integration_connector_service as ics

    class Answer:
        def __init__(self, status: int, headers: dict[str, str]) -> None:
            self.status_code = status
            self.headers = headers

    now = 1_800_000_000.0
    assert connector_http.retry_wait(Answer(429, {"X-Rate-Limit-Reset": str(int(now) + 7)}), 0, now=now) == 7.0
    assert connector_http.rate_limited_403(Answer(403, {"X-RateLimit-Remaining": "0"}))
    assert connector_http.rate_limited_403(Answer(403, {"Retry-After": "60"}))
    assert not connector_http.rate_limited_403(Answer(403, {"X-RateLimit-Remaining": "12"}))
    assert connector_http.budget_wait(Answer(200, {"X-Rate-Limit-Remaining": "0", "X-Rate-Limit-Reset": str(int(now) + 3)}), now=now) == 3.0
    assert connector_http.budget_wait(Answer(200, {"X-Rate-Limit-Remaining": "5", "X-Rate-Limit-Reset": str(int(now) + 3)}), now=now) == 0.0

    link = '<https://acme.okta.com/api/v1/logs?after=1>; rel="self", <https://acme.okta.com/api/v1/logs?after=2>; rel="next"'
    assert ics._link_next(link) == "https://acme.okta.com/api/v1/logs?after=2"
    mapping = ics.PROVIDERS["okta"].signal_mappings[0]
    # Another origin, or an empty page, ends the read.
    assert ics._next_page_url(mapping, "https://acme.okta.com/api/v1/logs", [], 1, '<https://evil.example/x>; rel="next"') is None
    assert ics._next_page_url(mapping, "https://acme.okta.com/api/v1/logs", [], 0, link) is None

    for search in ("index=x | collect index=y", "search * | sendemail to=a@b.c", "| delete"):
        with pytest.raises(reads.QueryRefusedError):
            reads.saved_spl({"spl_query": search})
    assert reads.saved_spl({"spl_query": "index=proxy dest=chatgpt.com"}) == "search index=proxy dest=chatgpt.com"
    assert ics.okta_host({"okta_domain": "https://acme-admin.okta.com/admin/dashboard"}) == "acme.okta.com"
    assert ics.vertex_region({"region": "europe-west4"}) == "europe-west4" and ics.vertex_region({"region": "eu/../x"}) == ""
