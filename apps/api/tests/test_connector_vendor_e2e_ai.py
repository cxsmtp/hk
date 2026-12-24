"""The AI-governance connectors end to end against local HTTP servers that answer as the vendors' APIs do (HK-00.03.31).

Same approach as tests/test_connector_vendor_e2e.py: real sockets on 127.0.0.1, Hawk AI's outbound path unchanged
(destination policy, sign-in, paging), only the last hop sent to the local server. The servers follow the vendors'
documentation as of December 2026:

- Microsoft Entra token endpoint (client credentials, scope https://graph.microsoft.com/.default or
  https://management.azure.com/.default) and Microsoft Graph v1.0: auditLogs/signIns (no contains() on appDisplayName:
  400), directoryAudits, provisioning, servicePrincipals, oauth2PermissionGrants, sites, teams, appCatalogs/teamsApps,
  security/auditLog/queries (+ /records); 403 "Missing application roles" naming the permission.
- Azure Resource Manager: Microsoft.CognitiveServices/accounts (nextLink paging), deployments, raiPolicies, projects;
  403 AuthorizationFailed without Reader.
- Google OAuth (RFC 7523 JWT bearer, RS256, domain-wide delegation) and the Admin SDK Reports API (nextPageToken).
- OpenAI Admin API: usage/costs need start_time, buckets with results, next_page paging; audit_logs/users with after.
- Anthropic Admin API: /v1/organizations/usage_report/messages (starting_at), workspaces/api_keys/users (after_id).
- AWS: CloudTrail LookupEvents (JSON 1.1), IAM ListRoles (XML), Bedrock logging and guardrails, all checked for a
  valid Signature Version 4.
- Slack Audit Logs API (api.slack.com/audit/v1/logs, cursor paging, {"ok": false, "error": "missing_scope"}).
- Jira Cloud audit records (offset paging), CrowdStrike alerts v2 (query ids → entities, per cloud), Netskope REST v2
  data export (Netskope-Api-Token), Zscaler OneAPI (ZIdentity token with audience, ZIA rules).
"""

from __future__ import annotations

import base64
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import settings
from app.services import outbound_destination_policy
from tests.test_connector_vendor_e2e import _REAL_CLIENT, _ToLocalServer, _create, _items, _pull, env  # noqa: F401

MS_TENANT = "11111111-2222-3333-4444-555555555555"
MS_SECRET = "graph-secret-value"
SUBSCRIPTION = "aaaaaaaa-0000-1111-2222-333333333333"
AWS_KEY, AWS_SECRET = "AKIAHAWKTEST", "aws-secret-value"


def _rsa_key() -> tuple[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return pem, key.public_key()


class State:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, str]] = []
        self.graph_roles = {"AuditLog.Read.All", "Directory.Read.All", "Application.Read.All", "Sites.Read.All", "Team.ReadBasic.All", "AppCatalog.Read.All", "AuditLogsQuery.Read.All"}
        self.arm_reader = True
        self.audit_queries: list[dict[str, Any]] = []
        self.google_private_pem, self.google_public = _rsa_key()
        self.google_delegated = {"https://www.googleapis.com/auth/admin.reports.audit.readonly", "https://www.googleapis.com/auth/gmail.readonly"}
        self.google_users = {"admin@acme.example", "ceo@acme.example"}
        self.slack_scopes = {"auditlogs:read"}
        self.jira_admin = True
        self.cs_scopes = {"alerts", "incidents", "hosts"}
        self.netskope_allowed = {"application", "alert", "audit"}
        self.aws_denied: set[str] = set()


def _service_account(state: State, client_email: str = "hawk@acme-project.iam.gserviceaccount.com") -> str:
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "acme-project",
            "private_key_id": "k1",
            "private_key": state.google_private_pem,
            "client_email": client_email,
            "client_id": "109876543210",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )


def _signin(n: int, app: str) -> dict[str, Any]:
    return {"id": f"si-{n}", "createdDateTime": "2026-12-09T08:00:00Z", "userPrincipalName": f"user{n}@acme.example", "appDisplayName": app, "resourceDisplayName": app, "ipAddress": "203.0.113.9", "status": {"errorCode": 0}}


def _handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _send(self, status: int, body: Any, content_type: str = "application/json") -> None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> bytes:
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def _route(self, method: str) -> None:
            host = str(self.headers.get("Host") or "").split(":")[0].lower()
            parts = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            multi = parse_qs(parts.query, keep_blank_values=True)
            body = self._body() if method == "POST" else b""
            state.requests.append((method, host, self.path))
            auth = str(self.headers.get("Authorization") or "")
            if host == "login.microsoftonline.com":
                form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                if parts.path.strip("/").split("/")[0] != MS_TENANT:
                    return self._send(400, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
                if form.get("client_secret") != MS_SECRET:
                    return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
                audience = form.get("scope", "").split("/.default")[0]
                return self._send(200, {"access_token": f"ms|{audience}", "token_type": "Bearer", "expires_in": 3599})
            if host == "graph.microsoft.com":
                return self._graph(method, parts.path, query, body, auth)
            if host == "management.azure.com":
                return self._arm(parts.path, query, auth)
            if host == "oauth2.googleapis.com":
                return self._google_token(body)
            if host in {"admin.googleapis.com", "gmail.googleapis.com"}:
                return self._google(host, parts.path, query, auth)
            if host == "api.openai.com":
                return self._openai(parts.path, query, auth)
            if host == "api.anthropic.com":
                return self._anthropic(parts.path, query)
            if host.endswith(".amazonaws.com"):
                return self._aws(method, host, parts, body)
            if host == "api.slack.com":
                return self._slack(parts.path, query, auth)
            if host == "acme.atlassian.net":
                return self._jira(parts.path, query, auth)
            if host == "api.eu-1.crowdstrike.com":
                return self._crowdstrike(method, parts.path, query, body, auth)
            if host == "acme.goskope.com":
                return self._netskope(parts.path, query)
            if host == "acme.zslogin.net":
                form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                if form.get("audience") != "https://api.zscaler.com":
                    return self._send(400, {"error": "invalid_request", "error_description": "audience is required"})
                if (form.get("client_id"), form.get("client_secret")) != ("zs-client", "zs-secret"):
                    return self._send(401, {"error": "invalid_client", "error_description": "Client authentication failed"})
                return self._send(200, {"access_token": "zs-token", "token_type": "Bearer", "expires_in": 3600})
            if host == "api.zsapi.net":
                if auth != "Bearer zs-token":
                    return self._send(401, {"code": "UNAUTHORIZED", "message": "Invalid token"})
                if parts.path == "/zia/api/v1/urlFilteringRules":
                    return self._send(200, [{"id": 11, "name": "Block unsanctioned GenAI", "action": "BLOCK", "state": "ENABLED", "urlCategories": ["AI_ML_APPS"]}])
                if parts.path == "/zia/api/v1/firewallFilteringRules":
                    return self._send(200, [{"id": 21, "name": "Default", "action": "ALLOW", "state": "ENABLED"}])
                if parts.path == "/zia/api/v1/urlCategories":
                    return self._send(200, [{"id": "CUSTOM_01", "configuredName": "Approved AI", "customCategory": True}])
            return self._send(404, {"error": "not found"})

        do_GET = lambda self: self._route("GET")  # noqa: E731
        do_POST = lambda self: self._route("POST")  # noqa: E731

        # ── Microsoft Graph ──
        def _graph(self, method: str, path: str, query: dict[str, str], body: bytes, auth: str) -> None:
            if auth != "Bearer ms|https://graph.microsoft.com":
                return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Access token validation failure."}})
            need = {
                "/v1.0/auditLogs/signIns": "AuditLog.Read.All",
                "/v1.0/auditLogs/directoryAudits": "AuditLog.Read.All",
                "/v1.0/auditLogs/provisioning": "AuditLog.Read.All",
                "/v1.0/servicePrincipals": "Application.Read.All",
                "/v1.0/oauth2PermissionGrants": "Directory.Read.All",
                "/v1.0/sites": "Sites.Read.All",
                "/v1.0/teams": "Team.ReadBasic.All",
                "/v1.0/appCatalogs/teamsApps": "AppCatalog.Read.All",
            }
            key = "/v1.0/security/auditLog/queries" if path.startswith("/v1.0/security/auditLog/queries") else path
            role = need.get(key, "AuditLogsQuery.Read.All" if key.startswith("/v1.0/security/auditLog") else "")
            if role and role not in state.graph_roles:
                return self._send(403, {"error": {"code": "Authorization_RequestDenied", "message": f"Missing application roles. API required roles: {role}."}})
            if path == "/v1.0/chats":
                return self._send(403, {"error": {"code": "Forbidden", "message": "Requested API is not supported in application-only context"}})
            if "contains(" in query.get("$filter", ""):
                return self._send(400, {"error": {"code": "Request_UnsupportedQuery", "message": "Unsupported Query."}})
            if path == "/v1.0/auditLogs/signIns":
                if query.get("$skiptoken") == "2":
                    return self._send(200, {"value": [_signin(3, "ChatGPT"), _signin(4, "Office 365 Exchange Online")]})
                assert "createdDateTime ge" in query.get("$filter", "")
                return self._send(200, {"@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=500&$skiptoken=2", "value": [_signin(1, "Microsoft 365 Copilot"), _signin(2, "Azure Portal")]})
            if path == "/v1.0/auditLogs/directoryAudits":
                return self._send(200, {"value": [{"id": "da-1", "activityDisplayName": "Consent to application", "activityDateTime": "2026-12-09T09:00:00Z", "category": "ApplicationManagement", "result": "success"}]})
            if path == "/v1.0/auditLogs/provisioning":
                return self._send(200, {"value": []})
            if path == "/v1.0/servicePrincipals":
                return self._send(200, {"value": [
                    {"id": "sp-1", "appId": "app-1", "displayName": "ChatGPT Enterprise", "publisherName": "OpenAI", "servicePrincipalType": "Application", "accountEnabled": True},
                    {"id": "sp-2", "appId": "app-2", "displayName": "Payroll", "publisherName": "Contoso"},
                    {"id": "sp-3", "appId": "app-3", "displayName": "Claude", "publisherName": "Anthropic"},
                ]})
            if path == "/v1.0/oauth2PermissionGrants":
                return self._send(200, {"value": [{"id": "g-1", "clientId": "sp-3", "consentType": "AllPrincipals", "scope": "Files.Read.All Mail.Read", "resourceId": "graph"}]})
            if path == "/v1.0/sites":
                return self._send(200, {"value": [{"id": "site-1", "name": "Finance", "displayName": "Finance", "webUrl": "https://acme.sharepoint.com/sites/finance"}]})
            if path == "/v1.0/teams":
                return self._send(200, {"value": [{"id": "team-1", "displayName": "Engineering"}]})
            if path == "/v1.0/appCatalogs/teamsApps":
                return self._send(200, {"value": [{"id": "ta-1", "displayName": "Internal GPT bot", "distributionMethod": "organization", "externalId": "x"}]})
            if path == "/v1.0/security/auditLog/queries" and method == "POST":
                payload = json.loads(body)
                assert payload["operationFilters"] == ["CopilotInteraction", "AIAppInteraction", "ConnectedAIAppInteraction"]
                row = {"id": f"q-{len(state.audit_queries) + 1}", "displayName": payload["displayName"], "status": "running"}
                state.audit_queries.append(row)
                return self._send(201, row)
            if path == "/v1.0/security/auditLog/queries":
                return self._send(200, {"value": list(state.audit_queries)})
            if path.startswith("/v1.0/security/auditLog/queries/") and path.endswith("/records"):
                return self._send(200, {"value": [{"id": "rec-1", "createdDateTime": "2026-12-09T10:00:00Z", "auditLogRecordType": "copilotInteraction", "operation": "CopilotInteraction", "service": "Copilot", "userPrincipalName": "user1@acme.example", "auditData": {"CopilotEventData": {"Messages": [{"content": "secret plan"}]}}}]})
            return self._send(400, {"error": {"code": "BadRequest", "message": "Resource not found for the segment."}})

        # ── Azure Resource Manager ──
        def _arm(self, path: str, query: dict[str, str], auth: str) -> None:
            if auth != "Bearer ms|https://management.azure.com":
                return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "The access token is invalid."}})
            if not state.arm_reader:
                return self._send(403, {"error": {"code": "AuthorizationFailed", "message": f"The client 'hawk' does not have authorization to perform action 'Microsoft.CognitiveServices/accounts/read' over scope '/subscriptions/{SUBSCRIPTION}'."}})
            base = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.CognitiveServices/accounts"
            acct = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/ai/providers/Microsoft.CognitiveServices/accounts"
            if path == base:
                if query.get("$skipToken") == "2":
                    return self._send(200, {"value": [{"id": f"{acct}/foundry-hub", "name": "foundry-hub", "kind": "AIServices", "location": "swedencentral", "properties": {"publicNetworkAccess": "Disabled", "endpoint": "https://foundry-hub.services.ai.azure.com/"}}]})
                return self._send(200, {
                    "value": [
                        {"id": f"{acct}/acme-openai", "name": "acme-openai", "kind": "OpenAI", "location": "eastus", "sku": {"name": "S0"}, "properties": {"publicNetworkAccess": "Enabled", "endpoint": "https://acme-openai.openai.azure.com/"}},
                        {"id": f"{acct}/translator", "name": "translator", "kind": "TextTranslation", "location": "eastus"},
                    ],
                    "nextLink": f"https://management.azure.com{base}?api-version=2024-10-01&$skipToken=2",
                })
            name = path.split("/accounts/")[-1].split("/")[0] if "/accounts/" in path else ""
            if path.endswith("/deployments"):
                return self._send(200, {"value": [{"id": f"{acct}/{name}/deployments/gpt-4o", "name": f"{name}-gpt-4o", "properties": {"model": {"format": "OpenAI", "name": "gpt-4o", "version": "2024-11-20"}, "raiPolicyName": "Microsoft.DefaultV2", "provisioningState": "Succeeded"}, "sku": {"name": "GlobalStandard", "capacity": 50}}]})
            if path.endswith("/raiPolicies"):
                return self._send(200, {"value": [{"id": f"{acct}/{name}/raiPolicies/strict", "name": "strict", "properties": {"mode": "Blocking", "basePolicyName": "Microsoft.DefaultV2"}}]})
            if path.endswith("/projects"):
                return self._send(200, {"value": [{"id": f"{acct}/{name}/projects/claims-agent", "name": f"{name}/claims-agent", "properties": {"displayName": "Claims agent", "provisioningState": "Succeeded"}}]})
            return self._send(404, {"error": {"code": "ResourceNotFound", "message": "not found"}})

        # ── Google ──
        def _google_token(self, body: bytes) -> None:
            form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            if form.get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer":
                return self._send(400, {"error": "unsupported_grant_type"})
            try:
                claims = jwt.decode(form.get("assertion", ""), state.google_public, algorithms=["RS256"], audience="https://oauth2.googleapis.com/token")
            except jwt.PyJWTError:
                return self._send(400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
            if not set(claims["scope"].split()) <= state.google_delegated:
                return self._send(401, {"error": "unauthorized_client", "error_description": "Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested."})
            if claims.get("sub") not in state.google_users:
                return self._send(400, {"error": "invalid_grant", "error_description": "Invalid email or User ID"})
            return self._send(200, {"access_token": f"g|{claims['sub']}|{claims['scope']}", "token_type": "Bearer", "expires_in": 3599})

        def _google(self, host: str, path: str, query: dict[str, str], auth: str) -> None:
            if not auth.startswith("Bearer g|"):
                return self._send(401, {"error": {"code": 401, "message": "Request had invalid authentication credentials."}})
            if host == "gmail.googleapis.com":
                if path.endswith("/labels"):
                    return self._send(200, {"labels": [{"id": "INBOX", "name": "INBOX", "type": "system"}]})
                if path.endswith("/messages"):
                    # messages.list answers ids only, newest first; an empty answer has no "messages" key.
                    if "after:" not in query.get("q", ""):
                        return self._send(400, {"error": {"code": 400, "message": "Invalid query"}})
                    return self._send(200, {"messages": [{"id": "m1", "threadId": "t1"}], "resultSizeEstimate": 1})
                if "/messages/" in path:
                    if query.get("format") != "metadata":
                        return self._send(403, {"error": {"code": 403, "message": "Metadata scope does not allow format FULL"}})
                    return self._send(200, {"id": path.rsplit("/", 1)[-1], "threadId": "t1", "labelIds": ["INBOX"], "snippet": "secret body text", "internalDate": "1765300000000", "payload": {"headers": [{"name": "Subject", "value": "Try ChatGPT for the board pack"}, {"name": "From", "value": "cfo@acme.example"}, {"name": "To", "value": "ceo@acme.example"}, {"name": "Date", "value": "Tue, 9 Dec 2026 17:06:40 +0000"}]}})
            app = path.rsplit("/", 1)[-1]
            assert query.get("startTime", "").endswith("Z") and query.get("endTime", "").endswith("Z")
            if app == "drive" and query.get("pageToken") != "p2":
                return self._send(200, {"kind": "admin#reports#activities", "nextPageToken": "p2", "items": [_gact("drive", 1, "change_user_access", {"doc_title": "Budget", "visibility": "people_with_link"})]})
            if app == "drive":
                return self._send(200, {"kind": "admin#reports#activities", "items": [_gact("drive", 2, "download", {"doc_title": "Roadmap"})]})
            if app == "gemini_in_workspace_apps":
                return self._send(200, {"kind": "admin#reports#activities", "items": [_gact("gemini_in_workspace_apps", 3, "feature_utilization", {"app_name": "docs", "action": "summarize", "event_category": "active"})]})
            if app == "gemini_notebook":  # NotebookLM (a documented applicationName)
                return self._send(200, {"kind": "admin#reports#activities"})
            if app == "token":
                return self._send(200, {"kind": "admin#reports#activities", "items": [_gact("token", 4, "authorize", {"app_name": "Otter.ai", "client_id": "otter-123", "scope": "https://www.googleapis.com/auth/calendar"})]})
            if app == "meet":  # Google Meet activity (HK-00.03.74): a notetaker bot joining a call
                return self._send(200, {"kind": "admin#reports#activities", "items": [_gact("meet", 5, "call_ended", {"display_name": "Otter.ai Notetaker", "is_external": "true"})]})
            if app in {"admin", "login"}:
                return self._send(200, {"kind": "admin#reports#activities"})  # nothing in the window: no items key
            return self._send(400, {"error": {"code": 400, "message": f"Invalid value '{app}'. Values must match the following regular expression."}})

        # ── OpenAI ──
        def _openai(self, path: str, query: dict[str, str], auth: str) -> None:
            if not auth.startswith("Bearer sk-"):
                return self._send(401, {"error": {"message": "Incorrect API key provided", "type": "invalid_request_error"}})
            if not auth.startswith("Bearer sk-admin-"):
                return self._send(403, {"error": {"message": "You have insufficient permissions for this operation. Missing scopes: api.usage.read.", "type": "invalid_request_error"}})
            if path.startswith("/v1/organization/usage/") or path == "/v1/organization/costs":
                if not query.get("start_time"):
                    return self._send(400, {"error": {"message": "Missing query parameter 'start_time'", "type": "invalid_request_error"}})
                if query.get("page") == "page_2":
                    return self._send(200, {"object": "page", "has_more": False, "next_page": None, "data": [{"object": "bucket", "start_time": 1765152000, "end_time": 1765238400, "results": [{"object": "organization.usage.completions.result", "model": "gpt-4o-mini", "project_id": "proj_b", "input_tokens": 500, "output_tokens": 50, "num_model_requests": 7}]}]})
                if path == "/v1/organization/costs":
                    return self._send(200, {"object": "page", "has_more": False, "data": [{"object": "bucket", "start_time": 1765065600, "end_time": 1765152000, "results": [{"object": "organization.costs.result", "amount": {"value": 12.5, "currency": "usd"}, "line_item": None, "project_id": "proj_a"}]}]})
                return self._send(200, {"object": "page", "has_more": True, "next_page": "page_2", "data": [{"object": "bucket", "start_time": 1765065600, "end_time": 1765152000, "results": [{"object": "organization.usage.completions.result", "model": "gpt-4o", "project_id": "proj_a", "input_tokens": 1200, "output_tokens": 300, "num_model_requests": 12}]}]})
            if path == "/v1/organization/audit_logs":
                if query.get("after") == "audit_2":
                    return self._send(200, {"object": "list", "data": [{"id": "audit_3", "type": "project.created", "effective_at": 1765100000, "actor": {"type": "session", "session": {"user": {"id": "u1", "email": "owner@acme.example"}}}}], "has_more": False, "last_id": "audit_3"})
                return self._send(200, {"object": "list", "data": [{"id": "audit_1", "type": "api_key.created", "effective_at": 1765090000, "actor": {"type": "session", "session": {"user": {"id": "u1", "email": "owner@acme.example"}}}}, {"id": "audit_2", "type": "login.succeeded", "effective_at": 1765095000, "actor": {"type": "session", "session": {"user": {"id": "u2", "email": "dev@acme.example"}}}}], "first_id": "audit_1", "last_id": "audit_2", "has_more": True})
            if path == "/v1/organization/users":
                return self._send(200, {"object": "list", "data": [{"object": "organization.user", "id": "user-1", "name": "Owner", "email": "owner@acme.example", "role": "owner", "added_at": 1700000000}], "has_more": False})
            if path == "/v1/organization/projects":
                return self._send(200, {"object": "list", "data": [{"id": "proj_a", "object": "organization.project", "name": "Support bot", "status": "active", "created_at": 1700000000}], "has_more": False})
            return self._send(404, {"error": {"message": f"Invalid URL (GET {path})", "type": "invalid_request_error"}})

        # ── Anthropic ──
        def _anthropic(self, path: str, query: dict[str, str]) -> None:
            key = str(self.headers.get("x-api-key") or "")
            if not self.headers.get("anthropic-version"):
                return self._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "anthropic-version header is required"}})
            if not key.startswith("sk-ant-"):
                return self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
            if not key.startswith("sk-ant-admin01-"):
                return self._send(403, {"type": "error", "error": {"type": "permission_error", "message": "This endpoint requires an Admin API key."}})
            if path == "/v1/organizations/usage_report/messages":
                if not query.get("starting_at"):
                    return self._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "starting_at: Field required"}})
                return self._send(200, {"data": [{"starting_at": "2026-12-08T00:00:00Z", "ending_at": "2026-12-09T00:00:00Z", "results": [{"model": "claude-opus-5-5", "workspace_id": "wrkspc_1", "api_key_id": "apikey_1", "uncached_input_tokens": 9000, "output_tokens": 1200}]}], "has_more": False, "next_page": None})
            if path == "/v1/organizations/cost_report":
                return self._send(200, {"data": [{"starting_at": "2026-12-08T00:00:00Z", "ending_at": "2026-12-09T00:00:00Z", "results": [{"currency": "USD", "amount": "1234.5", "workspace_id": "wrkspc_1", "description": "Claude Opus 5.5 Usage - Input Tokens"}]}], "has_more": False})
            if path == "/v1/organizations/workspaces":
                return self._send(200, {"data": [{"id": "wrkspc_1", "type": "workspace", "name": "Support", "created_at": "2026-01-01T00:00:00Z", "archived_at": None}], "has_more": False, "first_id": "wrkspc_1", "last_id": "wrkspc_1"})
            if path.startswith("/v1/organizations/workspaces/") and path.endswith("/members"):
                workspace = path.split("/")[4]
                return self._send(200, {"data": [{"type": "workspace_member", "user_id": "user_1", "workspace_id": workspace, "workspace_role": "workspace_admin"}], "has_more": False, "first_id": "user_1", "last_id": "user_1"})
            if path == "/v1/organizations/api_keys":
                if query.get("after_id") == "apikey_1":
                    return self._send(200, {"data": [{"id": "apikey_2", "type": "api_key", "name": "old ci key", "status": "active", "created_at": "2025-01-01T00:00:00Z", "workspace_id": None, "partial_key_hint": "sk-ant-api03-R2D...igAA"}], "has_more": False, "last_id": "apikey_2"})
                return self._send(200, {"data": [{"id": "apikey_1", "type": "api_key", "name": "support bot", "status": "active", "created_at": "2026-06-01T00:00:00Z", "workspace_id": "wrkspc_1", "created_by": {"id": "user_1", "type": "user"}}], "has_more": True, "first_id": "apikey_1", "last_id": "apikey_1"})
            if path == "/v1/organizations/users":
                return self._send(200, {"data": [{"id": "user_1", "type": "user", "email": "owner@acme.example", "name": "Owner", "role": "admin", "added_at": "2026-01-01T00:00:00Z"}], "has_more": False, "last_id": "user_1"})
            return self._send(404, {"type": "error", "error": {"type": "not_found_error", "message": "Not found"}})

        # ── AWS ──
        def _aws(self, method: str, host: str, parts: Any, body: bytes) -> None:
            from app.services.aws_connector_service import signed_headers

            service = host.split(".")[0]
            region = "us-east-1" if service == "iam" else host.split(".")[1]
            amz_date = str(self.headers.get("x-amz-date") or "")
            moment = datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc) if amz_date else datetime.now(timezone.utc)
            sent = {k: v for k, v in self.headers.items() if k.lower() in {"content-type", "x-amz-target"}}
            expected = signed_headers(method=method, url=f"https://{host}{parts.path}{'?' + parts.query if parts.query else ''}", region=region, service=service, access_key=AWS_KEY, secret_key=AWS_SECRET, body=body, headers=sent, now=moment)
            if str(self.headers.get("Authorization") or "") != expected["authorization"]:
                if service == "iam":
                    return self._send(403, "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match.</Message></Error></ErrorResponse>", "text/xml")
                return self._send(403, {"__type": "UnrecognizedClientException", "message": "The security token included in the request is invalid."})
            if service == "cloudtrail":
                request = json.loads(body)
                if "cloudtrail" in state.aws_denied:
                    return self._send(400, {"__type": "AccessDeniedException", "message": "User: arn:aws:iam::123:user/hawk is not authorized to perform: cloudtrail:LookupEvents"})
                bedrock = bool(request.get("LookupAttributes"))
                event = {"eventVersion": "1.09", "userIdentity": {"arn": "arn:aws:iam::123:role/app"}, "sourceIPAddress": "198.51.100.1", "awsRegion": region, "requestParameters": {"modelId": "anthropic.claude-opus-5-5"} if bedrock else {}}
                if bedrock:
                    return self._send(200, {"Events": [{"EventId": "e-b1", "EventName": "InvokeModel", "EventTime": 1765100000.0, "EventSource": "bedrock.amazonaws.com", "Username": "app", "CloudTrailEvent": json.dumps(event)}]})
                if not request.get("NextToken"):
                    return self._send(200, {"Events": [{"EventId": "e-1", "EventName": "CreateUser", "EventTime": 1765090000.0, "EventSource": "iam.amazonaws.com", "Username": "admin", "CloudTrailEvent": json.dumps(event)}], "NextToken": "t2"})
                return self._send(200, {"Events": [{"EventId": "e-2", "EventName": "PutBucketPolicy", "EventTime": 1765095000.0, "EventSource": "s3.amazonaws.com", "Username": "admin", "CloudTrailEvent": json.dumps(event)}]})
            if service == "iam":
                return self._send(200, """<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles><member><Path>/</Path><Arn>arn:aws:iam::123:role/BedrockAgentRole</Arn><RoleName>BedrockAgentRole</RoleName><CreateDate>2026-01-01T00:00:00Z</CreateDate><RoleId>AROA1</RoleId></member></Roles></ListRolesResult></ListRolesResponse>""", "text/xml")
            if service == "bedrock":
                if "bedrock" in state.aws_denied:
                    return self._send(403, {"message": "User: arn:aws:iam::123:user/hawk is not authorized to perform: bedrock:ListGuardrails"})
                if parts.path == "/logging/modelinvocations":
                    return self._send(200, {"loggingConfig": {"s3Config": {"bucketName": "ai-logs"}, "textDataDeliveryEnabled": True}})
                if parts.path == "/guardrails":
                    return self._send(200, {"guardrails": [{"id": "gr-1", "arn": "arn:aws:bedrock:us-east-1:123:guardrail/gr-1", "name": "pii-filter", "status": "READY", "version": "DRAFT", "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-02-01T00:00:00Z"}]})
            return self._send(404, {"message": "not found"})

        # ── Slack ──
        def _slack(self, path: str, query: dict[str, str], auth: str) -> None:
            if auth != "Bearer xoxp-org-owner":
                return self._send(200, {"ok": False, "error": "invalid_auth"})
            if "auditlogs:read" not in state.slack_scopes:
                return self._send(200, {"ok": False, "error": "missing_scope", "needed": "auditlogs:read", "provided": "admin"})
            assert path == "/audit/v1/logs" and query.get("oldest")
            if query.get("cursor") == "c2":
                return self._send(200, {"entries": [{"id": "ev-3", "date_create": 1765100000, "action": "user_login", "actor": {"type": "user", "user": {"id": "W1", "email": "a@acme.example"}}, "entity": {"type": "user", "user": {"id": "W1", "name": "a"}}}], "response_metadata": {"next_cursor": ""}})
            return self._send(200, {"entries": [
                {"id": "ev-1", "date_create": 1765090000, "action": "app_installed", "actor": {"type": "user", "user": {"id": "W2", "email": "dev@acme.example"}}, "entity": {"type": "app", "app": {"id": "A1", "name": "ChatGPT", "is_distributed": True, "scopes": ["channels:history", "chat:write"]}}},
                {"id": "ev-2", "date_create": 1765095000, "action": "file_downloaded", "actor": {"type": "user", "user": {"id": "W3", "email": "x@acme.example"}}, "entity": {"type": "file", "file": {"id": "F1", "name": "plan.pdf"}}},
            ], "response_metadata": {"next_cursor": "c2"}})

        # ── Jira ──
        def _jira(self, path: str, query: dict[str, str], auth: str) -> None:
            if auth != "Basic " + base64.b64encode(b"admin@acme.example:jira-token").decode():
                return self._send(401, {"errorMessages": ["Client must be authenticated to access this resource."]})
            if path in {"/rest/api/3/auditing/record", "/rest/api/3/permissionscheme"} and not state.jira_admin:
                return self._send(403, {"errorMessages": ["You do not have permission to view the audit log."], "message": "Forbidden"})
            if path == "/rest/api/3/auditing/record":
                offset = int(query.get("offset", 0))
                rows = [{"id": i, "summary": f"User added to group {i}", "created": "2026-12-09T08:00:00.000+0000", "category": "group management", "authorKey": "admin"} for i in range(1, 4)]
                page = rows[offset : offset + 2]
                return self._send(200, {"offset": offset, "limit": 2, "total": len(rows), "records": page})
            if path == "/rest/api/3/permissionscheme":
                return self._send(200, {"permissionSchemes": [{"id": 10000, "name": "Default Permission Scheme"}]})
            if path == "/rest/api/3/project/search":
                return self._send(200, {"startAt": 0, "maxResults": 100, "total": 1, "isLast": True, "values": [{"id": "10001", "key": "AI", "name": "AI platform"}]})
            return self._send(404, {"errorMessages": ["not found"]})

        # ── CrowdStrike ──
        def _crowdstrike(self, method: str, path: str, query: dict[str, str], body: bytes, auth: str) -> None:
            if path == "/oauth2/token":
                form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                if (form.get("client_id"), form.get("client_secret")) != ("cs-client", "cs-secret"):
                    return self._send(401, {"errors": [{"code": 401, "message": "access denied, invalid client credentials"}], "resources": []})
                return self._send(201, {"access_token": "cs-token", "token_type": "bearer", "expires_in": 1799})
            if auth != "Bearer cs-token":
                return self._send(401, {"errors": [{"code": 401, "message": "access denied, authorization failed"}]})
            scope = path.strip("/").split("/")[0]
            if scope in {"alerts", "incidents", "devices"} and {"devices": "hosts"}.get(scope, scope) not in state.cs_scopes:
                return self._send(403, {"meta": {}, "errors": [{"code": 403, "message": "access denied, authorization failed"}], "resources": []})
            if path == "/detects/queries/detects/v1":
                return self._send(404, {"errors": [{"code": 404, "message": "Endpoint has been decommissioned"}]})
            if path == "/alerts/queries/alerts/v2":
                assert "created_timestamp" in query.get("filter", "")
                offset = int(query.get("offset", 0))
                ids = ["cid:a1", "cid:a2", "cid:a3"]
                return self._send(200, {"meta": {"pagination": {"offset": offset, "limit": 2, "total": 3}}, "resources": ids[offset : offset + 2]})
            if path == "/alerts/entities/alerts/v2" and method == "POST":
                ids = json.loads(body)["composite_ids"]
                return self._send(200, {"resources": [{"id": i.split(":")[1], "composite_id": i, "display_name": f"Suspicious prompt tool {i}", "severity": 70, "severity_name": "High", "status": "new", "created_timestamp": "2026-12-09T08:00:00Z", "falcon_host_link": f"https://falcon.eu-1.crowdstrike.com/activity-v2/detections/{i}"} for i in ids]})
            if path == "/incidents/queries/incidents/v1":
                return self._send(200, {"meta": {"pagination": {"offset": 0, "limit": 500, "total": 1}}, "resources": ["inc:1"]})
            if path == "/incidents/entities/incidents/GET/v1" and method == "POST":
                return self._send(200, {"resources": [{"incident_id": i, "id": i, "name": "Incident on host-1", "fine_score": 60, "status": 20, "start": "2026-12-09T08:00:00Z"} for i in json.loads(body)["ids"]]})
            if path == "/devices/queries/devices/v1":
                return self._send(200, {"meta": {"pagination": {"offset": 0, "limit": 500, "total": 1}}, "resources": ["dev1"]})
            if path == "/devices/entities/devices/v2" and method == "POST":
                return self._send(200, {"resources": [{"device_id": i, "id": i, "hostname": "host-1", "platform_name": "Windows", "last_seen": "2026-12-09T08:00:00Z"} for i in json.loads(body)["ids"]]})
            return self._send(404, {"errors": [{"code": 404, "message": "not found"}]})

        # ── Netskope ──
        def _netskope(self, path: str, query: dict[str, str]) -> None:
            if self.headers.get("Netskope-Api-Token") != "ns-token":
                return self._send(401, {"Status": 401, "Message": "Unauthorized", "status": "error"})
            kind = path.rsplit("/", 1)[-1]
            if not path.startswith("/api/v2/events/dataexport/events/") or not query.get("index"):
                return self._send(404, {"status": "error", "Message": "Not found"})
            if kind not in state.netskope_allowed:
                return self._send(403, {"Status": 403, "Message": f"Token is not authorized for /api/v2/events/dataexport/events/{kind}"})
            rows = {
                "application": [{"_id": "ne-1", "app": "ChatGPT", "appcategory": "Generative AI", "activity": "Upload", "user": "dev@acme.example", "timestamp": 1765090000}],
                "alert": [{"_id": "na-1", "alert_name": "DLP - source code to GenAI", "alert_type": "DLP", "app": "ChatGPT", "severity": "high", "timestamp": 1765091000}],
                "audit": [{"_id": "nu-1", "audit_log_event": "Edit Policy", "user": "admin@acme.example", "timestamp": 1765092000}],
            }[kind]
            return self._send(200, {"ok": 1, "result": rows, "wait_time": 0, "timestamp_hwm": 1765093000})

    return Handler


def _gact(app: str, n: int, name: str, params: dict[str, str]) -> dict[str, Any]:
    return {
        "kind": "admin#reports#activity",
        "id": {"time": f"2026-12-09T08:0{n}:00.000Z", "uniqueQualifier": f"-{n}", "applicationName": app, "customerId": "C01"},
        "actor": {"email": "user@acme.example", "profileId": "1"},
        "events": [{"type": "access", "name": name, "parameters": [{"name": k, "value": v} for k, v in params.items()]}],
    }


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
    monkeypatch.setattr(outbound_destination_policy, "_system_resolver", lambda _h, _p: ("93.184.216.34",))
    monkeypatch.setattr(settings, "outbound_destination_allowlist", "{}")
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


def _test(env: dict, connector_id: str) -> dict:
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"])
    assert response.status_code == 200, response.text
    return response.json()


def _graph(env: dict, provider_key: str) -> str:
    return _create(env, provider_key, {"tenant_id": MS_TENANT, "client_id": "app-client"}, {"client_secret": MS_SECRET}, name=provider_key)


def _paths(state: State, host: str) -> list[str]:
    return [path for _m, h, path in state.requests if h == host]


# ── Microsoft Entra ID / Microsoft 365 ──────────────────────────────────────────────────────────────────────────


def test_entra_id_reads_signins_audits_and_ai_apps_with_app_only_permissions(env, vendors) -> None:
    connector_id = _graph(env, "entra_id")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Sign-ins followed to their second page; AI apps among the enterprise applications only.
    assert card["item_counts"] == {"signins": 4, "directory_audit": 1, "ai_apps": 2, "oauth_grants": 1}
    ai_apps = _items(env, connector_id, item_type="ai_apps")
    assert sorted(row["title"] for row in ai_apps["items"]) == ["ChatGPT Enterprise", "Claude"]
    assert not any("contains(" in path for path in _paths(vendors, "graph.microsoft.com"))

    test = _test(env, connector_id)
    assert test["ok"] is True, test


def test_entra_id_missing_permission_is_named(env, vendors) -> None:
    vendors.graph_roles -= {"Application.Read.All"}
    connector_id = _graph(env, "entra_id")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "Application.Read.All" in card["last_pull_message"] and "Grant admin consent" in card["last_pull_message"]
    step = next(s for s in _test(env, connector_id)["steps"] if s["step"] == "/servicePrincipals")
    assert step["ok"] is False and "Application.Read.All" in step["message"]


def test_microsoft_365_reads_copilot_signins_and_purview_ai_interactions(env, vendors) -> None:
    connector_id = _graph(env, "microsoft_365")
    first = _pull(env, connector_id)
    assert first["last_pull_status"] == "success", first
    # AI sign-ins (Copilot, ChatGPT) among the four; the Purview query is started, its records come next pull.
    assert first["item_counts"]["ai_usage"] == 2 and "purview_audit" not in first["item_counts"]
    assert len(vendors.audit_queries) == 1
    vendors.audit_queries[0]["status"] = "succeeded"
    second = _pull(env, connector_id)
    assert second["item_counts"]["purview_audit"] == 1
    record = _items(env, connector_id, item_type="purview_audit")["items"][0]
    assert record["details"]["operation"] == "CopilotInteraction"
    assert "auditData" not in record["details"] and "secret plan" not in json.dumps(record)
    assert len(vendors.audit_queries) == 2  # the next query asked for

    vendors.graph_roles -= {"AuditLogsQuery.Read.All"}
    third = _pull(env, connector_id)
    assert third["last_pull_status"] == "partial" and "AuditLogsQuery.Read.All" in third["last_pull_message"]


def test_teams_no_longer_asks_for_chats_which_app_only_tokens_cannot_read(env, vendors) -> None:
    connector_id = _graph(env, "teams")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"teams_apps": 1, "teams_inventory": 1, "ai_usage": 2}
    assert "/v1.0/chats" not in " ".join(_paths(vendors, "graph.microsoft.com"))


# ── Azure OpenAI / Foundry ──────────────────────────────────────────────────────────────────────────────────────


def _azure(env: dict, provider_key: str) -> str:
    return _create(env, provider_key, {"tenant_id": MS_TENANT, "client_id": "app-client", "subscription_id": SUBSCRIPTION}, {"client_secret": MS_SECRET}, name=provider_key)


def test_azure_openai_lists_accounts_deployments_and_content_filters_through_resource_manager(env, vendors) -> None:
    connector_id = _azure(env, "azure_openai")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # acme-openai (OpenAI) and foundry-hub (AIServices, second page); the translator is not an AI model account.
    assert card["item_counts"] == {"api_usage": 2, "prompt_activity": 2, "gateway_routing": 2}
    deployments = _items(env, connector_id, item_type="prompt_activity")["items"]
    assert {row["details"]["model"] for row in deployments} == {"gpt-4o/2024-11-20"}
    accounts = _items(env, connector_id, item_type="api_usage")["items"]
    assert {row["details"]["publicNetworkAccess"] for row in accounts} == {"Enabled", "Disabled"}
    assert _test(env, connector_id)["ok"] is True

    vendors.arm_reader = False
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error" and "Reader" in card["last_pull_error"]


def test_azure_openai_saved_with_an_api_key_says_what_to_enter(env, vendors) -> None:
    # Saved by HK-00.03.30's form (an endpoint and an API key): the API now refuses such a connector (no app
    # registration), so the old row is written as that release left it.
    response = env["client"].post(
        "/monitoring/connectors",
        headers=env["headers"],
        json={"name": "Old", "provider_key": "azure_openai", "connector_type": "azure_openai", "config": {"base_url": "https://acme-openai.openai.azure.com"}, "secrets": {"api_key": "azure-key"}},
    )
    assert response.status_code == 422 and "client secret" in response.json()["detail"]
    from app.db.models.monitoring import Connector
    from app.services.connector_secret_service import encrypt_connector_secrets

    with env["SessionLocal"]() as db:
        row = Connector(tenant_id=env["tenant_id"], name="Old", connector_type="azure_openai", provider_key="azure_openai", auth_type="bearer", enabled=True, polling_interval_minutes=15, config={"base_url": "https://acme-openai.openai.azure.com"}, encrypted_secrets=encrypt_connector_secrets({"api_key": "azure-key"}), status="active", metadata_json={})
        db.add(row)
        db.commit()
        connector_id = row.id
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "Azure Resource Manager" in card["last_pull_error"] and "subscription ID" in card["last_pull_error"]


def test_foundry_lists_resources_projects_and_deployments(env, vendors) -> None:
    connector_id = _azure(env, "microsoft_foundry")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"accounts": 1, "projects": 1, "deployments": 1}


# ── Google Workspace / Gmail ────────────────────────────────────────────────────────────────────────────────────


def test_google_workspace_signs_in_with_domain_wide_delegation_and_reads_gemini_and_app_grants(env, vendors) -> None:
    connector_id = _create(env, "google_workspace", {"admin_email": "admin@acme.example"}, {"service_account_json": _service_account(vendors)})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Drive followed to its second page; admin and login answered no items (not one empty record each).
    assert card["item_counts"] == {"drive_activity": 2, "meet_activity": 1, "ai_usage": 1, "oauth_tokens": 1}
    gemini = _items(env, connector_id, item_type="ai_usage")["items"][0]
    assert gemini["title"] == "feature_utilization: docs" and gemini["details"]["action"] == "summarize"
    grant = _items(env, connector_id, item_type="oauth_tokens")["items"][0]
    assert grant["title"] == "authorize: Otter.ai" and grant["details"]["actor_email"] == "user@acme.example"
    assert "PRIVATE KEY" not in json.dumps(card)
    assert _test(env, connector_id)["ok"] is True


def test_google_workspace_without_delegation_or_with_a_wrong_admin_says_so(env, vendors) -> None:
    vendors.google_delegated = set()
    connector_id = _create(env, "google_workspace", {"admin_email": "admin@acme.example"}, {"service_account_json": _service_account(vendors)})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "Domain Wide Delegation" in card["last_pull_error"] and "109876543210" in card["last_pull_error"]
    assert "admin.reports.audit.readonly" in card["last_pull_error"]

    vendors.google_delegated = {"https://www.googleapis.com/auth/admin.reports.audit.readonly"}
    wrong_admin = _create(env, "google_workspace", {"admin_email": "nobody@acme.example"}, {"service_account_json": _service_account(vendors)})
    assert "no Workspace user nobody@acme.example" in _pull(env, wrong_admin)["last_pull_error"]

    not_json = _create(env, "google_workspace", {"admin_email": "admin@acme.example"}, {"service_account_json": "{not json"})
    assert "not valid JSON" in _pull(env, not_json)["last_pull_error"]


def test_gmail_reads_the_chosen_mailbox_as_the_service_account(env, vendors) -> None:
    connector_id = _create(env, "gmail", {"mailbox": "ceo@acme.example"}, {"service_account_json": _service_account(vendors)})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"messages": 1, "labels": 1, "ai_usage": 1}
    assert any(p.startswith("/gmail/v1/users/me/messages?") for p in _paths(vendors, "gmail.googleapis.com"))
    # messages.list answers ids only: each message's headers come from messages.get (format=metadata), no body.
    message = _items(env, connector_id, item_type="messages")["items"][0]
    assert message["title"] == "Try ChatGPT for the board pack" and message["details"]["from"] == "cfo@acme.example"
    assert "secret body text" not in json.dumps(message)


# ── OpenAI / Anthropic ──────────────────────────────────────────────────────────────────────────────────────────


def test_openai_admin_key_reads_usage_costs_audit_log_users_and_projects(env, vendors) -> None:
    connector_id = _create(env, "openai", {}, {"api_key": "sk-admin-hawk"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Usage buckets flattened to their results and followed to next_page; audit log followed with after=.
    assert card["item_counts"] == {"usage_completions": 2, "usage_embeddings": 2, "costs": 1, "audit_logs": 3, "users": 1, "projects": 1}
    usage_paths = [p for p in _paths(vendors, "api.openai.com") if "/usage/" in p]
    assert usage_paths and all("start_time=" in p for p in usage_paths)
    audit = _items(env, connector_id, item_type="audit_logs")["items"]
    assert {row["title"] for row in audit} == {"api_key.created", "login.succeeded", "project.created"}
    assert any(row["details"].get("actor_email") == "owner@acme.example" for row in audit)
    assert _test(env, connector_id)["ok"] is True


def test_openai_project_key_is_refused_with_what_to_create(env, vendors) -> None:
    connector_id = _create(env, "openai", {}, {"api_key": "sk-proj-abc"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "403" in card["last_pull_error"] and "Admin API key (sk-admin-" in card["last_pull_error"]


def test_anthropic_admin_key_reads_usage_report_workspaces_keys_users_and_costs(env, vendors) -> None:
    connector_id = _create(env, "anthropic", {}, {"api_key": "sk-ant-admin01-hawk"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Workspaces, then each workspace's members (/v1/organizations/workspaces/{id}/members).
    assert card["item_counts"] == {"usage": 1, "workspaces": 1, "workspace_membership": 1, "api_keys": 2, "users": 1, "costs": 1}
    member = _items(env, connector_id, item_type="workspace_membership")["items"][0]
    assert member["details"]["workspace_role"] == "workspace_admin" and member["details"]["workspace_id"] == "wrkspc_1"
    paths = _paths(vendors, "api.anthropic.com")
    assert any(p.startswith("/v1/organizations/usage_report/messages?") and "starting_at=" in p for p in paths)
    assert not any(p.startswith("/v1/organizations/usage?") for p in paths)
    usage = _items(env, connector_id, item_type="usage")["items"][0]
    assert usage["details"]["model"] == "claude-opus-5-5" and usage["details"]["workspace_id"] == "wrkspc_1"

    regular = _create(env, "anthropic", {}, {"api_key": "sk-ant-api03-regular"})
    card = _pull(env, regular)
    assert card["last_pull_status"] == "error" and "Admin API key (sk-ant-admin01-" in card["last_pull_error"]


# ── AWS ─────────────────────────────────────────────────────────────────────────────────────────────────────────


def test_aws_signs_requests_and_reads_cloudtrail_bedrock_and_iam_without_boto3(env, vendors) -> None:
    connector_id = _create(env, "aws", {"region": "eu-west-1"}, {"access_key_id": AWS_KEY, "secret_access_key": AWS_SECRET})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"cloudtrail_events": 2, "bedrock_events": 1, "iam_roles": 1, "bedrock_logging": 1, "bedrock_guardrails": 1}
    bedrock = _items(env, connector_id, item_type="bedrock_events")["items"][0]
    assert bedrock["details"]["modelId"] == "anthropic.claude-opus-5-5" and bedrock["title"] == "InvokeModel by app"
    assert ("POST", "cloudtrail.eu-west-1.amazonaws.com", "/") in vendors.requests
    assert _test(env, connector_id)["ok"] is True

    vendors.aws_denied = {"bedrock"}
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and "bedrock:ListGuardrails" in card["last_pull_message"]


def test_aws_wrong_secret_is_said_plainly(env, vendors) -> None:
    connector_id = _create(env, "aws", {"region": "us-east-1"}, {"access_key_id": AWS_KEY, "secret_access_key": "wrong"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error" and "access key ID or secret is wrong" in card["last_pull_error"]


# ── Slack ───────────────────────────────────────────────────────────────────────────────────────────────────────


def test_slack_reads_the_enterprise_audit_log_and_finds_ai_app_installs(env, vendors) -> None:
    connector_id = _create(env, "slack", {}, {"access_token": "xoxp-org-owner"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"audit_events": 3, "message_search": 1, "ai_usage": 1}
    app = _items(env, connector_id, item_type="ai_usage")["items"][0]
    assert app["details"]["app_name"] == "ChatGPT" and app["title"] == "ChatGPT"
    assert not any("search.messages" in p for p in _paths(vendors, "api.slack.com"))

    vendors.slack_scopes = set()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error" and "missing_scope" in card["last_pull_error"] and "auditlogs:read" in card["last_pull_error"]

    bot = _create(env, "slack", {}, {"access_token": "xoxb-bot"})
    assert "bot token" in _pull(env, bot)["last_pull_error"]


# ── Jira / CrowdStrike / Netskope / Zscaler ─────────────────────────────────────────────────────────────────────


def test_jira_cloud_site_needs_no_allowlist_entry_and_pages_audit_records(env, vendors) -> None:
    connector_id = _create(env, "jira", {"base_url": "https://acme.atlassian.net"}, {"email": "admin@acme.example", "api_token": "jira-token"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"audit_records": 3, "permission_schemes": 1, "project_roles": 1}
    vendors.jira_admin = False
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and "Administer Jira" in card["last_pull_message"]


def test_crowdstrike_reads_alerts_v2_records_at_the_chosen_cloud(env, vendors) -> None:
    connector_id = _create(env, "crowdstrike", {"cloud": "eu-1"}, {"client_id": "cs-client", "client_secret": "cs-secret"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    # Three alert ids over two query pages, then their records; not the ids themselves.
    assert card["item_counts"] == {"detects": 3, "incidents": 1, "hosts": 1}
    alerts = _items(env, connector_id, item_type="detects")["items"]
    assert {row["severity"] for row in alerts} == {"high"} and alerts[0]["url"].startswith("https://falcon.eu-1.crowdstrike.com/")
    assert not any(p.startswith("/detects/") for p in _paths(vendors, "api.eu-1.crowdstrike.com"))
    vendors.cs_scopes = {"alerts", "hosts"}
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and "Incidents: Read" in card["last_pull_message"]


def test_netskope_uses_its_token_header_and_the_data_export_iterator(env, vendors) -> None:
    connector_id = _create(env, "netskope", {"tenant": "acme.goskope.com"}, {"api_token": "ns-token"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"events": 1, "alerts": 1, "tenant": 1}
    event = _items(env, connector_id, item_type="events")["items"][0]
    assert event["category"] == "Generative AI"
    test = _test(env, connector_id)
    assert test["ok"] is True
    # Test connection reads its own iterator index, so it does not skip events of the next pull.
    assert any("index=hawkaitest_application" in p for p in _paths(vendors, "acme.goskope.com"))
    vendors.netskope_allowed = {"application", "audit"}
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and "/api/v2/events/dataexport/events/alert" in card["last_pull_message"]


def test_zscaler_oneapi_signs_in_at_zidentity_with_the_audience(env, vendors) -> None:
    connector_id = _create(env, "zscaler", {"vanity_domain": "acme"}, {"client_id": "zs-client", "client_secret": "zs-secret"})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", (card["last_pull_message"], card.get("last_pull_error"))
    assert card["item_counts"] == {"url_filtering_rules": 1, "firewall_rules": 1, "url_categories": 1}
    bad = _create(env, "zscaler", {"vanity_domain": "acme"}, {"client_id": "zs-client", "client_secret": "nope"})
    assert "refused" in _pull(env, bad)["last_pull_error"]


def test_every_provider_has_a_setup_guide_and_the_form_fields_it_needs(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    by_key = {row["provider_key"]: row for row in catalog}
    for key in ("google_workspace", "openai", "anthropic", "azure_openai", "aws", "slack", "jira", "crowdstrike", "netskope", "zscaler"):
        assert by_key[key]["setup_fields"], key
        assert by_key[key]["setup_guide_href"].startswith("https://docs.cyquake.com/t/integrations#"), key
    assert [f["key"] for f in by_key["google_workspace"]["setup_fields"]] == ["admin_email", "service_account_json"]
    assert by_key["google_workspace"]["setup_fields"][1]["kind"] == "secret_multiline"
    assert by_key["entra_id"]["setup_guide_href"].endswith("#microsoft-365")
    # Entra ID asks for what its reads need, not mail, files or chats.
    assert set(by_key["entra_id"]["connector_spec"]["scopes"]) == {"AuditLog.Read.All", "Directory.Read.All", "Application.Read.All"}


def test_aws_xml_with_a_document_type_or_entity_is_refused() -> None:
    import xml.etree.ElementTree as ET

    import pytest

    from app.services import aws_connector_service as aws

    bomb = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x"><!ENTITY b "&a;&a;">]><r>&b;</r>'
    with pytest.raises(ET.ParseError):
        aws._parse_xml(bomb)
    with pytest.raises(ET.ParseError):
        aws._parse_xml("<r>" + "x" * (aws.MAX_XML_BYTES + 1) + "</r>")
    assert aws._parse_xml("<ListRolesResponse><Code>ok</Code></ListRolesResponse>").tag == "ListRolesResponse"
