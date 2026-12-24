"""Checkmarx One and Microsoft Defender connectors end to end, against local HTTP servers that answer as the real
vendor APIs do (HK-00.03.30).

The servers are real sockets on 127.0.0.1: Hawk AI's own outbound path runs unchanged (destination policy, the
connector's sign-in, paging), and only the last hop is sent to the local server instead of the vendor's address. They
mimic, as documented by the vendors in 2026:

- Checkmarx One IAM (Keycloak): POST https://<region>.iam.checkmarx.net/auth/realms/<tenant>/protocol/openid-connect/token
  with grant_type=refresh_token, client_id=ast-app (API key) or client_credentials; 404 for an unknown realm, 400
  invalid_grant for a bad key, 401 invalid_client for a bad OAuth client.
- Checkmarx One API: /api/projects, /api/scans (project-id, statuses, sort), /api/results (scan-id required, else 400),
  limit/offset paging with totalCount / filteredTotalCount, and its own page limit below what is asked.
- Microsoft Entra: POST https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token (client credentials, scope
  https://graph.microsoft.com/.default), AADSTS errors.
- Microsoft Graph security: /v1.0/security/alerts_v2 (paged with @odata.nextLink) and /v1.0/security/incidents, 403
  "Missing application roles" without SecurityAlert.Read.All / SecurityIncident.Read.All; the legacy /security/alerts
  retired; POST /v1.0/security/runHuntingQuery with ThreatHunting.Read.All.
- Microsoft Defender for Endpoint (learn.microsoft.com/defender-endpoint/api, December 2026): a token for the scope
  https://api.securitycenter.microsoft.com/.default whose roles claim carries the WindowsDefenderATP application
  permissions (AADSTS500011 when the tenant has no Defender for Endpoint); api.security.microsoft.com and the regional
  hosts; /api/machines (paged with @odata.nextLink, 404 with no recent machines), the per-device software inventory
  exports (with and without a CPE) and browser extensions, /api/vulnerabilities/machinesVulnerabilities ($filter on
  productVendor/productName), /api/alerts ($filter=lastUpdateTime ge …), POST /api/advancedqueries/run; 403 per
  endpoint without its permission; 429 with Retry-After.

They drive the console's routes (create, Pull now, Test connection, the card, Fetched items, update) and the
scheduled task the worker runs (run_all_connectors).
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.config import settings
from app.db.models.monitoring import Connector, ConnectorItem
from app.db.session import Base, get_db
from app.main import app
from app.services import outbound_destination_policy

PASSWORD = "Password123!"
_REAL_CLIENT = httpx.Client


def _jwt(claims: dict[str, Any]) -> str:
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.c2lnbmF0dXJl"


#: A Checkmarx One API key as Checkmarx issues it: an offline refresh token of the tenant's realm in its region.
CX_KEY_EU = _jwt({"iss": "https://eu.iam.checkmarx.net/auth/realms/acme", "typ": "Offline", "azp": "ast-app", "sub": "u-1"})
CX_KEY_EU_NO_ROLES = _jwt({"iss": "https://eu.iam.checkmarx.net/auth/realms/acme", "typ": "Offline", "azp": "ast-app", "sub": "u-2"})
CX_KEY_REVOKED = _jwt({"iss": "https://eu.iam.checkmarx.net/auth/realms/acme", "typ": "Offline", "azp": "ast-app", "sub": "u-3"})


class Vendors:
    """The state of the fake vendors, and what they were asked."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, str]] = []
        self.cx_tenants = {"eu.iam.checkmarx.net": {"acme"}}
        self.cx_keys = {CX_KEY_EU: "full", CX_KEY_EU_NO_ROLES: "no_results"}
        self.cx_clients = {("hawk-client", "hawk-secret"): "full"}
        self.cx_page_limit = 2  # Checkmarx One answering fewer rows than asked
        self.projects = [{"id": f"p-{i}", "name": f"service-{i}", "groups": [], "tags": {"team": "core"}} for i in range(3)]
        self.findings_per_scan = 5
        self.ms_tenant = "11111111-2222-3333-4444-555555555555"
        self.ms_secret = "graph-secret-value"
        self.ms_roles = {"SecurityAlert.Read.All", "SecurityIncident.Read.All"}
        # Microsoft Defender for Endpoint (WindowsDefenderATP).
        self.mde_enabled = True  # False: the tenant has no Defender for Endpoint (AADSTS500011 at sign-in)
        self.mde_roles = {"Machine.Read.All", "Software.Read.All", "Vulnerability.Read.All", "Alert.Read.All", "AdvancedQuery.Read.All"}
        self.mde_opaque_token = False  # a token whose roles cannot be read: the connector tries every read
        self.mde_no_devices = False
        self.mde_throttle: dict[str, tuple[int, str]] = {}  # path -> (times to answer 429, Retry-After)
        self.mde_token_requests = 0
        now = datetime.now(timezone.utc)
        self.mde_alerts = [
            _mde_alert("da-mde-1", now - timedelta(days=2), "High"),
            _mde_alert("da-mde-2", now - timedelta(hours=3), "Medium"),
        ]
        self.hunting_queries: list[str] = []
        # HK-00.03.71: more Graph alerts on the first page, certificate sign-in, a token revoked early, paging.
        self.extra_graph_alerts: list[dict[str, Any]] = []
        self.ms_assertions: list[str] = []  # client assertions received (certificate sign-in)
        self.mde_revoke_once = False  # the next Defender for Endpoint read answers 401 to the token it was sent
        self.mde_machines_next: str | None = None  # where /api/machines' first page says the next page is
        # HK-00.03.72: custom indicators (POST /api/indicators/import, BatchDelete, DELETE /api/indicators/{id}).
        self.mde_indicators: dict[str, dict[str, Any]] = {}  # Defender id -> indicator as submitted
        self.mde_import_batches: list[list[dict[str, Any]]] = []
        self.mde_refuse_values: dict[str, str] = {}  # indicatorValue -> failureReason Defender answers for it
        self.mde_batch_deletes: list[list[str]] = []
        self.mde_single_deletes: list[str] = []
        self.mde_next_indicator_id = 1000


VENDORS: Vendors


def _handler_factory(vendors: Vendors):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:  # quiet
            return

        def _send(self, status: int, body: Any) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _host(self) -> str:
            return str(self.headers.get("Host") or "").split(":")[0].lower()

        _raw = ""

        def _form(self) -> dict[str, str]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode()
            self._raw = raw
            return {k: v[0] for k, v in parse_qs(raw).items()}

        def _send_429(self, retry_after: str) -> None:
            data = json.dumps({"error": {"code": "TooManyRequests", "message": "Rate limit is exceeded. Try again later."}}).encode()
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", retry_after)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802
            host, parts = self._host(), urlsplit(self.path)
            vendors.requests.append(("POST", host, parts.path))
            form = self._form()
            if host.endswith(".iam.checkmarx.net") or host == "iam.checkmarx.net":
                realm = parts.path.split("/auth/realms/", 1)[-1].split("/", 1)[0]
                if realm not in vendors.cx_tenants.get(host, set()):
                    return self._send(404, {"error": "Realm does not exist"})
                if form.get("grant_type") == "refresh_token":
                    key = form.get("refresh_token", "")
                    if form.get("client_id") != "ast-app" or key not in vendors.cx_keys:
                        return self._send(400, {"error": "invalid_grant", "error_description": "Invalid refresh token"})
                    return self._send(200, {"access_token": f"cx-{vendors.cx_keys[key]}", "expires_in": 1800, "token_type": "Bearer"})
                grant = vendors.cx_clients.get((form.get("client_id", ""), form.get("client_secret", "")))
                if form.get("grant_type") != "client_credentials" or grant is None:
                    return self._send(401, {"error": "unauthorized_client", "error_description": "Invalid client or Invalid client credentials"})
                return self._send(200, {"access_token": f"cx-{grant}", "expires_in": 1800, "token_type": "Bearer"})
            if host in {"login.microsoftonline.com", "login.microsoftonline.us"}:
                tenant = parts.path.strip("/").split("/")[0]
                if tenant != vendors.ms_tenant:
                    return self._send(400, {"error": "invalid_request", "error_description": f"AADSTS90002: Tenant '{tenant}' not found."})
                scope = form.get("scope")
                # Each cloud signs in for its own resources only.
                scopes = (
                    {"https://graph.microsoft.us/.default", "https://dod-graph.microsoft.us/.default", "https://api-gov.securitycenter.microsoft.us/.default"}
                    if host == "login.microsoftonline.us"
                    else {"https://graph.microsoft.com/.default", "https://api.securitycenter.microsoft.com/.default", "https://api-gcc.securitycenter.microsoft.us/.default"}
                )
                if scope not in scopes:
                    return self._send(400, {"error": "invalid_scope", "error_description": "AADSTS70011: invalid scope"})
                if form.get("client_assertion"):
                    assertion = form["client_assertion"]
                    claims = _claims("Bearer " + assertion)
                    if form.get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" or claims.get("aud") != f"https://{host}/{tenant}/oauth2/v2.0/token" or claims.get("sub") != form.get("client_id"):
                        return self._send(401, {"error": "invalid_client", "error_description": "AADSTS700027: Client assertion failed signature validation.\r\nTrace ID: x"})
                    vendors.ms_assertions.append(assertion)
                elif form.get("client_secret") != vendors.ms_secret:
                    return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID.\r\nTrace ID: x"})
                if "securitycenter" in str(scope):
                    vendors.mde_token_requests += 1
                    if not vendors.mde_enabled:
                        return self._send(400, {"error": "invalid_resource", "error_description": "AADSTS500011: The resource principal named https://api.securitycenter.microsoft.com was not found in the tenant named Contoso.\r\nTrace ID: x"})
                    if vendors.mde_opaque_token:
                        return self._send(200, {"access_token": "opaque-mde", "expires_in": 3599, "token_type": "Bearer"})
                    token = _jwt({"aud": str(scope).removesuffix("/.default"), "roles": sorted(vendors.mde_roles), "n": vendors.mde_token_requests})
                    return self._send(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"})
                token = _jwt({"aud": str(scope).removesuffix("/.default"), "roles": sorted(vendors.ms_roles)})
                return self._send(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"})
            if host in GRAPH_HOSTS and parts.path == "/v1.0/security/runHuntingQuery":
                roles = _roles(str(self.headers.get("Authorization") or ""))
                if "ThreatHunting.Read.All" not in roles:
                    return self._send(403, {"error": {"code": "Forbidden", "message": "Missing application roles. API required roles: ThreatHunting.Read.All."}})
                vendors.hunting_queries.append("graph:" + json.loads(self._raw or "{}").get("Query", ""))
                return self._send(200, {"schema": [], "results": _hunting_rows()})
            if _is_mde(host):
                roles = _roles(str(self.headers.get("Authorization") or ""), mde=vendors)
                if parts.path == "/api/advancedqueries/run":
                    if "AdvancedQuery.Read.All" not in roles:
                        return self._send(403, {"error": {"code": "Forbidden", "message": "The application does not have any of the required application roles (AdvancedQuery.Read.All) to access the resource."}})
                    vendors.hunting_queries.append("mde:" + json.loads(self._raw or "{}").get("Query", ""))
                    return self._send(200, {"Schema": [], "Results": _hunting_rows()})
                if parts.path in {"/api/indicators/import", "/api/indicators/BatchDelete"}:
                    if "Ti.ReadWrite.All" not in roles:
                        return self._send(403, {"error": {"code": "Forbidden", "message": "The application does not have any of the required application roles (Ti.ReadWrite.All) to access the resource."}})
                    body = json.loads(self._raw or "{}")
                    if parts.path == "/api/indicators/BatchDelete":
                        ids = list(body.get("IndicatorIds") or [])
                        if not ids or len(ids) > 500:
                            return self._send(400, {"error": {"code": "BadRequest", "message": "IndicatorIds is empty or exceeds the size limit"}})
                        vendors.mde_batch_deletes.append(ids)
                        if any(i not in vendors.mde_indicators for i in ids):
                            return self._send(404, {"error": {"code": "NotFound", "message": "Indicator not found"}})
                        for i in ids:
                            vendors.mde_indicators.pop(i, None)
                        self.send_response(204)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return None
                    batch = list(body.get("Indicators") or [])
                    if len(batch) > 500:
                        return self._send(400, {"error": {"code": "BadRequest", "message": "Up to 500 indicators per request"}})
                    vendors.mde_import_batches.append(batch)
                    answers = []
                    for item in batch:
                        value = item["indicatorValue"]
                        if value in vendors.mde_refuse_values:
                            answers.append({"id": None, "indicator": value, "isFailed": True, "failureReason": vendors.mde_refuse_values[value]})
                            continue
                        existing = next((k for k, v in vendors.mde_indicators.items() if v["indicatorValue"] == value and v["indicatorType"] == item["indicatorType"]), None)
                        if existing is None:
                            vendors.mde_next_indicator_id += 1
                            existing = str(vendors.mde_next_indicator_id)
                        vendors.mde_indicators[existing] = item
                        answers.append({"id": existing, "indicator": value, "isFailed": False, "failureReason": None})
                    return self._send(200, {"@odata.context": f"https://{host}/api/$metadata#Collection(microsoft.windowsDefenderATP.api.ImportIndicatorResult)", "value": answers})
                return self._send(404, {"error": {"code": "NotFound", "message": "not found"}})
            return self._send(404, {"error": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            host, parts = self._host(), urlsplit(self.path)
            vendors.requests.append(("DELETE", host, parts.path))
            roles = _roles(str(self.headers.get("Authorization") or ""), mde=vendors)
            if _is_mde(host) and parts.path.startswith("/api/indicators/"):
                if "Ti.ReadWrite.All" not in roles:
                    return self._send(403, {"error": {"code": "Forbidden", "message": "Missing Ti.ReadWrite.All"}})
                indicator_id = parts.path.rsplit("/", 1)[-1]
                vendors.mde_single_deletes.append(indicator_id)
                if vendors.mde_indicators.pop(indicator_id, None) is None:
                    return self._send(404, {"error": {"code": "NotFound", "message": "Indicator not found"}})
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            return self._send(404, {"error": "not found"})

        def do_GET(self) -> None:  # noqa: N802
            host, parts = self._host(), urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parts.query).items()}
            vendors.requests.append(("GET", host, self.path))
            auth = str(self.headers.get("Authorization") or "")
            if host.endswith(".ast.checkmarx.net") or host == "ast.checkmarx.net":
                if not auth.startswith("Bearer cx-"):
                    return self._send(401, {"message": "Unauthorized"})
                grant = auth.removeprefix("Bearer cx-")
                limit = min(int(query.get("limit", 20)), vendors.cx_page_limit)
                offset = int(query.get("offset", 0))
                if parts.path == "/api/projects":
                    rows = vendors.projects[offset : offset + limit]
                    return self._send(200, {"totalCount": len(vendors.projects), "filteredTotalCount": len(vendors.projects), "projects": rows})
                if parts.path == "/api/scans":
                    project = query.get("project-id", "")
                    scans = [{"id": f"s-{project}", "projectId": project, "status": "Completed", "branch": "main", "engines": ["sast", "sca"], "createdAt": "2026-12-01T10:00:00Z"}]
                    return self._send(200, {"totalCount": 1, "filteredTotalCount": 1, "scans": scans[:limit]})
                if parts.path == "/api/results":
                    if not query.get("scan-id"):
                        return self._send(400, {"code": 400, "message": "scan-id is required"})
                    if grant == "no_results":
                        return self._send(403, {"code": 403, "message": "Forbidden"})
                    scan_id = query["scan-id"]
                    all_rows = []
                    for i in range(vendors.findings_per_scan):
                        sca = i % 2 == 1
                        all_rows.append(
                            {
                                "type": "sca" if sca else "sast",
                                "id": f"r-{scan_id}-{i}",
                                "similarityId": f"sim-{i}",
                                "severity": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "HIGH"][i % 5],
                                "state": "TO_VERIFY",
                                "status": "NEW",
                                "foundAt": "2026-12-01T10:05:00Z",
                                "firstFoundAt": "2026-11-01T10:05:00Z",
                                "description": "desc",
                                "data": (
                                    {"packageIdentifier": "lodash-4.17.20", "packageData": [{"name": "lodash", "version": "4.17.20", "id": "CVE-2021-23337"}], "cveId": "CVE-2021-23337"}
                                    if sca
                                    else {"queryName": "SQL_Injection", "group": "Java_High_Risk", "nodes": [{"fileName": "/src/App.java", "line": 42}], "cweId": 89}
                                ),
                            }
                        )
                    return self._send(200, {"totalCount": len(all_rows), "results": all_rows[offset : offset + limit]})
                return self._send(404, {"message": "not found"})
            if _is_mde(host):
                return self._mde_get(host, parts, query, auth)
            if host in GRAPH_HOSTS:
                roles = _roles(auth)
                if not auth.startswith("Bearer ey"):
                    return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Access token is empty."}})
                if _claims(auth).get("aud") != f"https://{host}":
                    return self._send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "Invalid audience."}})
                if parts.path == "/v1.0/security/alerts_v2":
                    if "SecurityAlert.Read.All" not in roles:
                        return self._send(403, {"error": {"code": "Forbidden", "message": "Missing application roles. API required roles: SecurityAlert.Read.All, SecurityAlert.ReadWrite.All."}})
                    if query.get("$skiptoken") == "page2":
                        return self._send(200, {"value": [_alert(3), _alert(4)]})
                    return self._send(
                        200,
                        {
                            "@odata.context": f"https://{host}/v1.0/$metadata#security/alerts_v2",
                            "@odata.nextLink": f"https://{host}/v1.0/security/alerts_v2?$top=100&$skiptoken=page2",
                            "value": [_alert(1), _alert(2), *vendors.extra_graph_alerts],
                        },
                    )
                if parts.path == "/v1.0/security/incidents":
                    if "SecurityIncident.Read.All" not in roles:
                        return self._send(403, {"error": {"code": "Forbidden", "message": "Missing application roles. API required roles: SecurityIncident.Read.All, SecurityIncident.ReadWrite.All."}})
                    return self._send(200, {"value": [_incident(1)]})
                if parts.path == "/v1.0/security/alerts":
                    return self._send(410, {"error": {"code": "Gone", "message": "The legacy alerts API has been retired."}})
                return self._send(400, {"error": {"code": "BadRequest", "message": f"Resource not found for the segment '{parts.path.rsplit('/', 1)[-1]}'."}})
            return self._send(404, {"error": "unknown host"})

        def _mde_get(self, host: str, parts: Any, query: dict[str, str], auth: str) -> None:
            if not (auth.startswith("Bearer ey") or auth == "Bearer opaque-mde"):
                return self._send(401, {"error": {"code": "Unauthorized", "message": "Unauthorized"}})
            claims = _claims(auth)
            expected_aud = f"https://{host}" if host.endswith(".securitycenter.microsoft.us") else "https://api.securitycenter.microsoft.com"
            if auth.startswith("Bearer ey") and claims.get("aud") != expected_aud:
                return self._send(403, {"error": {"code": "Forbidden", "message": "The token audience is not valid for this API."}})
            if vendors.mde_revoke_once:
                vendors.mde_revoke_once = False
                vendors.mde_revoked = auth
            if auth == getattr(vendors, "mde_revoked", None):
                return self._send(401, {"error": {"code": "Unauthorized", "message": "The access token has been revoked."}})
            roles = _roles(auth, mde=vendors)
            path = parts.path
            throttle = vendors.mde_throttle.get(path)
            if throttle and throttle[0] > 0:
                vendors.mde_throttle[path] = (throttle[0] - 1, throttle[1])
                return self._send_429(throttle[1])
            base = f"https://{host}"

            def forbidden(role: str) -> None:
                return self._send(403, {"error": {"code": "Forbidden", "message": f"The application does not have any of the required application roles ({role}) to access the resource."}})

            if path == "/api/machines":
                if not roles & {"Machine.Read.All", "Machine.ReadWrite.All"}:
                    return forbidden("Machine.Read.All")
                if vendors.mde_no_devices:
                    return self._send(404, {"error": {"code": "NotFound", "message": "No machines found"}})
                if query.get("$skiptoken") == "m2":
                    return self._send(200, {"value": [_machine(3)]})
                next_link = vendors.mde_machines_next or f"{base}/api/machines?$top=10000&$skiptoken=m2"
                return self._send(200, {"@odata.context": f"{base}/api/$metadata#Machines", "@odata.nextLink": next_link, "value": [_machine(1), _machine(2)][: int(query.get("$top", 10000))]})
            if path in {"/api/machines/SoftwareInventoryByMachine", "/api/machines/SoftwareInventoryNoProductCodeByMachine", "/api/Machines/BrowserExtensionsInventoryByMachine"}:
                if "Software.Read.All" not in roles:
                    return forbidden("Software.Read.All")
                rows = {
                    "/api/machines/SoftwareInventoryByMachine": _SOFTWARE_CPE,
                    "/api/machines/SoftwareInventoryNoProductCodeByMachine": _SOFTWARE_NON_CPE,
                    "/api/Machines/BrowserExtensionsInventoryByMachine": _EXTENSIONS,
                }[path]
                if path == "/api/machines/SoftwareInventoryByMachine" and query.get("$skiptoken") != "s2" and "$top" not in query:
                    return self._send(200, {"value": rows[:2], "@odata.nextLink": f"{base}{path}?pagesize=50000&$skiptoken=s2"})
                if path == "/api/machines/SoftwareInventoryByMachine" and query.get("$skiptoken") == "s2":
                    return self._send(200, {"value": rows[2:]})
                return self._send(200, {"value": rows})
            if path == "/api/vulnerabilities/machinesVulnerabilities":
                if "Vulnerability.Read.All" not in roles:
                    return forbidden("Vulnerability.Read.All")
                wanted = query.get("$filter", "")
                rows = [row for row in _VULNERABILITIES if f"productVendor eq '{row['productVendor']}' and productName eq '{row['productName']}'" == wanted or not wanted]
                return self._send(200, {"value": rows})
            if path == "/api/alerts":
                if not roles & {"Alert.Read.All", "Alert.ReadWrite.All"}:
                    return forbidden("Alert.Read.All")
                since = until = None
                found = re.match(r"lastUpdateTime ge (\S+)(?: and lastUpdateTime lt (\S+))?$", query.get("$filter", ""))
                if found:
                    since = datetime.fromisoformat(found.group(1).replace("Z", "+00:00"))
                    until = datetime.fromisoformat(found.group(2).replace("Z", "+00:00")) if found.group(2) else None

                def updated(row: dict[str, Any]) -> datetime:
                    return datetime.fromisoformat(row["lastUpdateTime"].replace("Z", "+00:00"))

                rows = [row for row in vendors.mde_alerts if (since is None or updated(row) >= since) and (until is None or updated(row) < until)]
                skip = int(query.get("$skip", 0))
                return self._send(200, {"value": rows[skip : skip + int(query.get("$top", 10000))]})
            return self._send(404, {"error": {"code": "NotFound", "message": "Resource not found"}})

    return Handler


GRAPH_HOSTS = {"graph.microsoft.com", "graph.microsoft.us", "dod-graph.microsoft.us"}


def _is_mde(host: str) -> bool:
    return host in {"api.security.microsoft.com", "api.securitycenter.microsoft.com", "api-gcc.securitycenter.microsoft.us", "api-gov.securitycenter.microsoft.us"} or host.endswith(".api.security.microsoft.com")


def _claims(auth: str) -> dict[str, Any]:
    token = auth.removeprefix("Bearer ")
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except Exception:  # noqa: BLE001
        return {}


def _roles(auth: str, mde: Vendors | None = None) -> set[str]:
    if mde is not None and auth == "Bearer opaque-mde":
        return set(mde.mde_roles)
    return set(_claims(auth).get("roles") or [])


def _machine(n: int) -> dict[str, Any]:
    return {
        "id": f"m{n}" + "0" * 38,
        "computerDnsName": f"host-{n}.contoso.com",
        "firstSeen": "2026-01-01T00:00:00Z",
        "lastSeen": "2026-12-09T10:00:00Z",
        "osPlatform": "Windows11" if n != 3 else "macOS",
        "healthStatus": "Active",
        "riskScore": ["Low", "High", "Medium"][n % 3],
        "exposureLevel": "Medium",
        "lastIpAddress": "10.0.0.5",
        "machineTags": ["finance"],
    }


def _sw(n: int, vendor: str, name: str, version: str, weaknesses: int = 0) -> dict[str, Any]:
    return {"deviceId": _machine(n)["id"], "deviceName": _machine(n)["computerDnsName"], "osPlatform": "Windows11", "softwareVendor": vendor, "softwareName": name, "softwareVersion": version, "numberOfWeaknesses": weaknesses, "softwareFirstSeenTimestamp": "2026-11-30 10:00:00"}


_SOFTWARE_CPE = [
    _sw(1, "openai", "chatgpt", "1.2025.330", 2),
    _sw(1, "microsoft", "edge_chromium-based", "131.0.2903.70", 5),
    _sw(2, "openai", "chatgpt", "1.2025.301", 2),
    _sw(2, "microsoft", "windows_11", "10.0.26100.1"),
]
_SOFTWARE_NON_CPE = [
    {"deviceId": _machine(2)["id"], "deviceName": _machine(2)["computerDnsName"], "osPlatform": "Windows11", "softwareVendor": "ollama", "softwareName": "ollama", "softwareVersion": "0.5.4", "softwareLastSeenTimestamp": "2026-12-09 10:00:00"},
    {"deviceId": _machine(3)["id"], "deviceName": _machine(3)["computerDnsName"], "osPlatform": "macOS", "softwareVendor": "LM Studio", "softwareName": "LM Studio", "softwareVersion": "0.3.5", "softwareLastSeenTimestamp": "2026-12-09 10:00:00"},
    {"deviceId": _machine(3)["id"], "deviceName": _machine(3)["computerDnsName"], "osPlatform": "macOS", "softwareVendor": "Lob Apps", "softwareName": "Headtrax", "softwareVersion": "60.273.3"},
]
_EXTENSIONS = [
    {"DeviceId": _machine(1)["id"], "DeviceName": _machine(1)["computerDnsName"], "BrowserName": "chrome", "ExtensionId": "jgjaeacdkonaoafenlfkkkmbaopkbilf", "ExtensionName": "ChatGPT for Google", "ExtensionVersion": "4.1.0", "ExtensionRisk": "High", "IsActivated": True},
    {"DeviceId": _machine(3)["id"], "DeviceName": _machine(3)["computerDnsName"], "BrowserName": "chrome", "ExtensionId": "dkpejdfnpdkhifgbancbammdijojoffk", "ExtensionName": "Logitech Smooth Scrolling", "ExtensionVersion": "6.65.62", "ExtensionRisk": "High", "IsActivated": True},
]
_VULNERABILITIES = [
    {"id": f"{_machine(1)['id']}-_-CVE-2026-1111", "cveId": "CVE-2026-1111", "machineId": _machine(1)["id"], "fixingKbId": None, "productName": "chatgpt", "productVendor": "openai", "productVersion": "1.2025.330", "severity": "High"},
    {"id": f"{_machine(2)['id']}-_-CVE-2026-1111", "cveId": "CVE-2026-1111", "machineId": _machine(2)["id"], "fixingKbId": None, "productName": "chatgpt", "productVendor": "openai", "productVersion": "1.2025.301", "severity": "High"},
    {"id": f"{_machine(1)['id']}-_-CVE-2025-9999", "cveId": "CVE-2025-9999", "machineId": _machine(1)["id"], "fixingKbId": "5050000", "productName": "edge_chromium-based", "productVendor": "microsoft", "productVersion": "131.0.2903.70", "severity": "Medium"},
]


def _mde_alert(alert_id: str, updated: datetime, severity: str) -> dict[str, Any]:
    stamp = updated.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {
        "id": alert_id,
        "incidentId": 7587,
        "severity": severity,
        "status": "New",
        "classification": None,
        "detectionSource": "WindowsDefenderAtp",
        "category": "Execution",
        "title": f"Suspicious process launched by an AI tool ({alert_id})",
        "description": "do not keep",
        "alertCreationTime": stamp,
        "lastUpdateTime": stamp,
        "machineId": _machine(1)["id"],
        "computerDnsName": _machine(1)["computerDnsName"],
        "relatedUser": {"userName": "alice", "domainName": "CONTOSO"},
        "comments": [{"comment": "do not keep"}],
        "evidence": [],
    }


def _hunting_rows() -> list[dict[str, Any]]:
    return [
        {"DeviceId": _machine(1)["id"], "DeviceName": _machine(1)["computerDnsName"], "User": "alice@contoso.com", "RemoteUrl": "https://chatgpt.com/backend-api/conversation", "Process": "chrome.exe", "Connections": 42, "LastSeen": "2026-12-09T09:00:00Z"},
        {"DeviceId": _machine(3)["id"], "DeviceName": _machine(3)["computerDnsName"], "User": "bob@contoso.com", "RemoteUrl": "claude.ai", "Process": "Claude", "Connections": 7, "LastSeen": "2026-12-09T08:00:00Z"},
    ]


def _alert(n: int) -> dict[str, Any]:
    return {
        "id": f"da-{n}",
        "providerAlertId": f"pa-{n}",
        "incidentId": "1",
        "status": "new",
        "severity": ["high", "medium", "low", "high"][n % 4],
        "classification": None,
        "title": f"Suspicious PowerShell command line {n}",
        "description": "A suspicious PowerShell activity was observed on the machine.",
        "recommendedActions": "Investigate the process tree.",
        "category": "Execution",
        "serviceSource": "microsoftDefenderForEndpoint",
        "detectionSource": "antivirus",
        "alertWebUrl": f"https://security.microsoft.com/alerts/da-{n}?tid=x",
        "createdDateTime": "2026-12-09T08:00:00Z",
        "lastUpdateDateTime": "2026-12-09T09:00:00Z",
        "assignedTo": "analyst@example.com",
        "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "host-1"}],
        "comments": [{"comment": "looking", "createdByDisplayName": "Analyst"}],
    }


def _incident(n: int) -> dict[str, Any]:
    return {
        "id": str(n),
        "displayName": "Multi-stage incident involving Execution",
        "severity": "high",
        "status": "active",
        "incidentWebUrl": f"https://security.microsoft.com/incidents/{n}?tid=x",
        "createdDateTime": "2026-12-09T08:00:00Z",
        "lastUpdateDateTime": "2026-12-09T09:00:00Z",
        "assignedTo": "analyst@example.com",
    }


class _ToLocalServer(httpx.HTTPTransport):
    """The last hop only: the request, with its Host header, to the local server's port."""

    def __init__(self, port: int) -> None:
        super().__init__()
        self._port = port

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        local = httpx.Request(
            request.method,
            request.url.copy_with(scheme="http", host="127.0.0.1", port=self._port),
            headers=request.headers,
            content=request.read(),
        )
        response = super().handle_request(local)
        response.request = request
        return response


@pytest.fixture()
def vendors(monkeypatch: pytest.MonkeyPatch):
    state = Vendors()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def client_factory(*args: Any, transport: Any = None, timeout: Any = None, **kwargs: Any) -> httpx.Client:
        del args, transport, kwargs
        return _REAL_CLIENT(transport=_ToLocalServer(state.port), timeout=timeout)

    state.port = port
    from app.services import defender_endpoint_service

    defender_endpoint_service.clear_token_cache()
    state.sleeps = []
    monkeypatch.setattr(defender_endpoint_service, "_sleep", lambda seconds: state.sleeps.append(seconds))
    monkeypatch.setattr(httpx, "Client", client_factory)
    monkeypatch.setattr(outbound_destination_policy, "_system_resolver", lambda _h, _p: ("93.184.216.34",))
    monkeypatch.setattr(settings, "outbound_destination_allowlist", "{}")
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def env(tmp_path, monkeypatch: pytest.MonkeyPatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'vendors.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    from app.jobs import monitoring_jobs

    monkeypatch.setattr(monitoring_jobs, "SessionLocal", session_local)
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    response = client.post("/auth/register", json={"email": "vendor-owner@example.com", "password": PASSWORD, "full_name": "Vendor Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    tenant_id = body["tenants"][0]["id"]
    headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": tenant_id}
    try:
        yield {"client": client, "headers": headers, "tenant_id": tenant_id, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _create(env: dict, provider_key: str, config: dict, secrets: dict, name: str = "Connector") -> str:
    response = env["client"].post(
        "/monitoring/connectors",
        headers=env["headers"],
        json={"name": name, "provider_key": provider_key, "connector_type": provider_key, "config": config, "secrets": secrets},
    )
    assert response.status_code == 200, response.text
    return response.json()["id"]


def _pull(env: dict, connector_id: str) -> dict:
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/pull", headers=env["headers"])
    assert response.status_code == 200, response.text
    return response.json()


def _items(env: dict, connector_id: str, **query: Any) -> dict:
    response = env["client"].get(f"/monitoring/connectors/{connector_id}/items", headers=env["headers"], params=query)
    assert response.status_code == 200, response.text
    return response.json()


# ── Checkmarx One ────────────────────────────────────────────────────────────────────────────────────────────────


def test_checkmarx_connect_pull_and_see_findings_through_the_console_routes(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    checkmarx = next(row for row in catalog if row["provider_key"] == "checkmarx")
    # The form asks for what the sign-in needs: region, tenant, API key or OAuth client.
    assert [f["key"] for f in checkmarx["setup_fields"]] == ["region", "tenant_name", "api_key", "client_id", "client_secret"]
    assert {o["value"] for o in checkmarx["setup_fields"][0]["options"]} >= {"eu", "eu2", "deu", "singapore"}
    assert checkmarx["setup_guide_href"] == "https://docs.cyquake.com/t/integrations#checkmarx-one"

    connector_id = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_EU}, name="Checkmarx One EU")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card
    # 3 projects (paged 2 + 1 by Checkmarx' own page limit), their latest scans, 5 findings each (paged too).
    assert card["item_counts"] == {"project": 3, "scan": 3, "finding": 15}
    assert card["last_item_count"] == 21
    assert card["last_success_at"]
    assert card["last_pull_message"].startswith("Fetched 21 items")
    assert card["items_href"] == f"/integrations?connector={connector_id}#fetched-items"
    assert "api_key" not in json.dumps(card) and CX_KEY_EU not in json.dumps(card)

    # The vendor was asked the way Checkmarx One wants: token at the EU IAM realm, results with a scan id.
    assert ("POST", "eu.iam.checkmarx.net", "/auth/realms/acme/protocol/openid-connect/token") in vendors.requests
    results_calls = [path for method, host, path in vendors.requests if path.startswith("/api/results")]
    assert results_calls and all("scan-id=" in path for path in results_calls)

    findings = _items(env, connector_id, item_type="finding", limit=100)
    assert findings["total"] == 15 and findings["type_counts"] == {"finding": 15, "project": 3, "scan": 3}
    critical = [row for row in findings["items"] if row["severity"] == "critical"]
    assert critical and critical[0]["title"].startswith("SQL_Injection in /src/App.java")
    assert critical[0]["url"].startswith("https://eu.ast.checkmarx.net/results/")
    sca = next(row for row in findings["items"] if row["category"] == "sca")
    assert sca["details"]["cve"] == "CVE-2021-23337" and sca["details"]["package"] == "lodash"

    listed = env["client"].get("/monitoring/connectors", headers=env["headers"]).json()["items"]
    assert listed[0]["last_item_count"] == 21 and listed[0]["setup_guide_href"].endswith("#checkmarx-one")

    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    assert test["ok"] is True, test
    assert [step["step"] for step in test["steps"]] == ["Address", "Sign-in", "Projects", "Scans", "Results"]


def test_checkmarx_scheduled_pull_runs_in_the_worker_task_and_updates_in_place(env, vendors) -> None:
    from app.jobs import celery_app as celery_module
    from app.jobs.monitoring_jobs import run_all_connectors

    entry = celery_module.celery_app.conf.beat_schedule["monitoring-checks-every-fifteen-minutes"]
    assert entry["task"] == "app.jobs.monitoring_jobs.run_monitoring_15m_checks" and entry["schedule"] == 900.0

    connector_id = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_EU})
    result = run_all_connectors(env["tenant_id"])
    assert result["executed_connectors"] == 1 and result["configuration_error_count"] == 0
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        assert row.last_pull_status == "success"
        first_seen = {item.external_id: item.last_seen_at for item in db.scalars(select(ConnectorItem)).all()}
        assert len(first_seen) == 21
        row.last_run_at = datetime.now(timezone.utc) - timedelta(minutes=20)
        db.commit()
    vendors.findings_per_scan = 6
    run_all_connectors(env["tenant_id"])
    with env["SessionLocal"]() as db:
        rows = db.scalars(select(ConnectorItem).where(ConnectorItem.connector_id == connector_id)).all()
        # The same records updated, not repeated; the new one added.
        assert len(rows) == 24
        assert len({(r.item_type, r.external_id) for r in rows}) == 24


def test_checkmarx_connector_saved_by_the_old_form_works_from_its_api_key(env, vendors) -> None:
    # HK-00.03.29's form sent only a base URL and "Access token / API key" (saved as access_token), no tenant.
    connector_id = _create(env, "checkmarx", {"base_url": "https://eu.ast.checkmarx.net"}, {"access_token": CX_KEY_EU})
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card
    assert card["item_counts"]["finding"] == 15


def test_checkmarx_failures_reach_the_card_in_plain_words(env, vendors) -> None:
    client, headers = env["client"], env["headers"]

    wrong_tenant = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme-typo"}, {"client_id": "hawk-client", "client_secret": "hawk-secret"})
    card = _pull(env, wrong_tenant)
    assert card["last_pull_status"] == "error" and card["status"] == "degraded"
    assert "no tenant 'acme-typo' at https://eu.iam.checkmarx.net" in card["last_pull_error"]
    assert card["last_pull_message"].startswith("Last pull failed:")

    # An OAuth client of the EU tenant, with the US region chosen: the US IAM has no such tenant.
    wrong_region = _create(env, "checkmarx", {"region": "us", "tenant_name": "acme"}, {"client_id": "hawk-client", "client_secret": "hawk-secret"})
    card = _pull(env, wrong_region)
    assert "no tenant 'acme' at https://iam.checkmarx.net" in card["last_pull_error"] and "region" in card["last_pull_error"]

    bad_client = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"client_id": "hawk-client", "client_secret": "wrong"})
    assert "refused the OAuth client" in _pull(env, bad_client)["last_pull_error"]

    revoked = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_REVOKED})
    assert "refused the API key" in _pull(env, revoked)["last_pull_error"]

    no_roles = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_EU_NO_ROLES})
    card = _pull(env, no_roles)
    assert card["last_pull_status"] == "error"
    assert "403" in card["last_pull_error"] and "ast-viewer" in card["last_pull_error"]
    test = client.post(f"/monitoring/connectors/{no_roles}/test", headers=headers).json()
    assert test["ok"] is False
    assert [s["ok"] for s in test["steps"]] == [True, True, True, True, False]
    assert "view-results" in test["steps"][-1]["message"]

    unknown_region = _create(env, "checkmarx", {"region": "mars", "tenant_name": "acme"}, {"api_key": CX_KEY_EU})
    card = _pull(env, unknown_region)
    assert card["last_pull_status"] == "error" and "region 'mars'" in card["last_pull_error"]


def test_checkmarx_network_refused_is_said_on_the_connector(env, vendors, monkeypatch: pytest.MonkeyPatch) -> None:
    connector_id = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_EU})
    with socket.socket() as probe:  # a port nothing listens on
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    vendors.port = closed
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "Could not connect to eu.iam.checkmarx.net" in card["last_pull_error"]
    assert "Network & proxy" in card["last_pull_error"]


def test_checkmarx_connector_can_be_fixed_in_place(env, vendors) -> None:
    connector_id = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_REVOKED})
    assert _pull(env, connector_id)["last_pull_status"] == "error"
    response = env["client"].patch(f"/monitoring/connectors/{connector_id}", headers=env["headers"], json={"secrets": {"api_key": CX_KEY_EU}})
    assert response.status_code == 200, response.text
    assert CX_KEY_EU not in response.text
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success" and card["last_item_count"] == 21


# ── Microsoft Defender ──────────────────────────────────────────────────────────────────────────────────────────


def _bootstrap_defender(env: dict, vendors: Vendors, secret: str | None = None, region: str | None = None) -> str:
    extra = {"defender_endpoint_region": region} if region else {}
    response = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={
            "name": "Defender",
            "provider_key": "microsoft_defender",
            "tenant_id": vendors.ms_tenant,
            "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "redirect_uri": "https://hawk.localhost:3443/integrations",
            "permission_mode": "poc_safe",
            "create_connector": True,
            "client_secret": secret or vendors.ms_secret,
            "state": "s",
            **extra,
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    # Defender asks for its own two permissions, not the mail, files and chats of the permission profile.
    assert body["selected_scopes"] == ["SecurityAlert.Read.All", "SecurityIncident.Read.All"]
    return body["connector_id"]


MDE_COUNTS = {"device": 3, "ai_app": 5, "vulnerability": 1, "endpoint_alert": 2, "ai_traffic": 2}


def test_defender_connect_pull_and_see_alerts_and_incidents(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card
    # alerts_v2 followed to its second page; the ai_risk_signal read shares the alerts read (asked once).
    assert card["item_counts"] == {"alerts": 4, "incidents": 1, **MDE_COUNTS}
    alert_reads = [p for m, h, p in vendors.requests if h == "graph.microsoft.com" and p.startswith("/v1.0/security/alerts_v2")]
    assert len(alert_reads) == 2
    assert not any(p.startswith("/v1.0/security/alerts?") or p.startswith("/v1.0/alerts") for _, _, p in vendors.requests)

    alerts = _items(env, connector_id, item_type="alerts")
    assert alerts["total"] == 4
    first = next(row for row in alerts["items"] if row["external_id"] == "da-1")
    assert first["title"] == "Suspicious PowerShell command line 1"
    assert first["severity"] == "medium" and first["status"] == "new"
    assert first["category"] == "Execution"
    assert first["url"] == "https://security.microsoft.com/alerts/da-1?tid=x"
    # Metadata only: no evidence, comments, description or who it is assigned to.
    for key in ("evidence", "comments", "description", "assignedTo", "recommendedActions"):
        assert key not in first["details"], key
    assert first["details"]["serviceSource"] == "microsoftDefenderForEndpoint"
    incidents = _items(env, connector_id, item_type="incidents")
    assert incidents["items"][0]["title"] == "Multi-stage incident involving Execution"


def test_defender_missing_incident_permission_is_named_and_alerts_still_arrive(env, vendors) -> None:
    vendors.ms_roles = {"SecurityAlert.Read.All"}
    connector_id = _bootstrap_defender(env, vendors, region="off")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and card["status"] == "active"
    assert card["item_counts"] == {"alerts": 4}
    assert "SecurityIncident.Read.All" in card["last_pull_message"] and "Grant admin consent" in card["last_pull_message"]
    assert "Missing application roles" in card["last_pull_message"]
    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    assert test["ok"] is False
    incidents_step = next(step for step in test["steps"] if step["step"] == "/security/incidents")
    assert "SecurityIncident.Read.All" in incidents_step["message"]

    vendors.ms_roles = set()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "SecurityAlert.Read.All" in card["last_pull_error"] and "SecurityIncident.Read.All" in card["last_pull_error"]
    # The last time it worked is kept.
    assert card["last_success_at"]


def test_defender_wrong_secret_and_wrong_tenant_are_said_plainly(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors, secret="the-secret-id-not-its-value", region="off")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "AADSTS7000215" in card["last_pull_error"] and "Value (not its ID)" in card["last_pull_error"]

    vendors.ms_tenant = "99999999-2222-3333-4444-555555555555"
    card = _pull(env, connector_id)
    assert "AADSTS90002" in card["last_pull_error"] and "tenant ID" in card["last_pull_error"]


def test_defender_connector_saved_with_the_old_security_base_url_still_pulls(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.config = {**row.config, "base_url": "https://graph.microsoft.com/v1.0/security"}
        db.commit()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success" and card["item_counts"]["alerts"] == 4


# ── Microsoft Defender for Endpoint (WindowsDefenderATP) ─────────────────────────────────────────────────────────


def _mde_requests(vendors: Vendors, prefix: str = "") -> list[str]:
    return [path for method, host, path in vendors.requests if _is_mde(host) and path.startswith(prefix)]


def test_defender_endpoint_reads_devices_ai_apps_vulnerabilities_alerts_and_hunting(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    defender = next(row for row in catalog if row["provider_key"] == "microsoft_defender")
    region = next(field for field in defender["setup_fields"] if field["key"] == "defender_endpoint_region")
    assert [o["value"] for o in region["options"]] == ["global", "us", "eu", "uk", "au", "swa", "ina", "aea", "off"]
    assert {"security.microsoft_defender.endpoint_ai_apps", "security.microsoft_defender.endpoint_alerts"} <= {row["signal_type"] for row in defender["signals"]}

    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"] == {"alerts": 4, "incidents": 1, **MDE_COUNTS}
    assert "5 AI apps on endpoints" in card["last_pull_message"] and "3 devices" in card["last_pull_message"]

    # One token for the WindowsDefenderATP scope, at the global address; devices and the software export followed
    # to their second pages with @odata.nextLink.
    assert vendors.mde_token_requests == 1
    assert {host for _, host, _ in vendors.requests if _is_mde(host)} == {"api.security.microsoft.com"}
    assert any("$skiptoken=m2" in path for path in _mde_requests(vendors, "/api/machines?"))
    assert any("$skiptoken=s2" in path for path in _mde_requests(vendors, "/api/machines/SoftwareInventoryByMachine"))
    # Vulnerabilities asked only for the AI application found with a CPE, not for Edge or Windows.
    vuln_reads = _mde_requests(vendors, "/api/vulnerabilities/machinesVulnerabilities")
    assert len(vuln_reads) == 1 and "chatgpt" in vuln_reads[0] and "edge" not in vuln_reads[0]
    # One small hunting query through the Defender for Endpoint API (Graph lacks ThreatHunting.Read.All here).
    assert len(vendors.hunting_queries) == 1 and vendors.hunting_queries[0].startswith("mde:")
    query = vendors.hunting_queries[0]
    assert "DeviceNetworkEvents" in query and "ago(24h)" in query and '"chatgpt.com"' in query and "top 500" in query

    apps = _items(env, connector_id, item_type="ai_app", limit=100)
    titles = sorted(row["title"] for row in apps["items"])
    assert titles == [
        "ChatGPT desktop 1.2025.301 on host-2.contoso.com",
        "ChatGPT desktop 1.2025.330 on host-1.contoso.com",
        "ChatGPT for Google 4.1.0 on host-1.contoso.com",
        "LM Studio 0.3.5 on host-3.contoso.com",
        "Ollama 0.5.4 on host-2.contoso.com",
    ]
    ollama = next(row for row in apps["items"] if row["title"].startswith("Ollama"))
    assert ollama["severity"] == "high" and ollama["category"] == "local_llm_runtime"
    assert ollama["details"]["provider_id"] == "ollama" and ollama["details"]["versions"] == ["0.5.4"]
    extension = next(row for row in apps["items"] if row["category"] == "ai_browser_extension")
    assert extension["details"]["source"] == "browser extension" and extension["details"]["catalogue_app"] == "OpenAI ChatGPT"

    vulnerability = _items(env, connector_id, item_type="vulnerability")["items"][0]
    assert vulnerability["title"] == "CVE-2026-1111 in ChatGPT desktop on 2 devices"
    assert vulnerability["severity"] == "high" and vulnerability["details"]["machine_count"] == 2

    devices = _items(env, connector_id, item_type="device")["items"]
    device = next(row for row in devices if row["title"] == "host-1.contoso.com")
    assert device["severity"] == "high" and device["details"]["exposureLevel"] == "Medium" and device["details"]["osPlatform"] == "Windows11"

    alerts = _items(env, connector_id, item_type="endpoint_alert")["items"]
    assert {row["external_id"] for row in alerts} == {"da-mde-1", "da-mde-2"}
    assert all("description" not in row["details"] and "comments" not in row["details"] for row in alerts)
    assert alerts[0]["url"].startswith("https://security.microsoft.com/alerts/da-mde-")

    traffic = _items(env, connector_id, item_type="ai_traffic")["items"]
    chatgpt = next(row for row in traffic if row["details"]["domain"] == "chatgpt.com")
    assert chatgpt["details"]["user"] == "alice@contoso.com" and chatgpt["details"]["connections"] == 42

    # Test connection: a step per permission, hunting through the Defender for Endpoint API.
    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    assert test["ok"] is True, test
    steps = [step["step"] for step in test["steps"]]
    assert steps[-6:] == [
        "Defender for Endpoint sign-in",
        "Machine.Read.All: devices",
        "Software.Read.All: software inventory",
        "Vulnerability.Read.All: vulnerabilities",
        "Alert.Read.All: endpoint alerts",
        "AdvancedQuery.Read.All: advanced hunting (optional)",
    ]
    assert "Machine.Read.All" in test["steps"][-6]["message"] and "api.securitycenter.microsoft.com/.default" in test["steps"][-6]["message"]


def test_defender_endpoint_ai_apps_reach_shadow_ai_discovery_once(env, vendors) -> None:
    from app.db.models.shadow_ai import ShadowAISignal

    connector_id = _bootstrap_defender(env, vendors)
    assert _pull(env, connector_id)["last_pull_status"] == "success"
    with env["SessionLocal"]() as db:
        signals = [row for row in db.scalars(select(ShadowAISignal).where(ShadowAISignal.tenant_id == env["tenant_id"])).all() if str(row.source_event_id or "").startswith("mde:")]
        assert all(row.source_surface == "endpoint" for row in signals)
        # 5 AI applications on devices and 2 AI domains reached from devices.
        assert len(signals) == 7
        by_event = {row.source_event_id: row for row in signals}
        ollama = next(row for key, row in by_event.items() if key.startswith("mde:ollama@"))
        assert ollama.confidence_signal["host_id"] == "host-2.contoso.com"
        assert (ollama.tool_name or "").lower().startswith("ollama")
        chatgpt = [row for row in signals if row.raw_fingerprint.get("host_id") == "host-1.contoso.com" and (row.provider or "").lower().startswith("openai")]
        assert chatgpt, [(r.tool_name, r.provider) for r in signals]
        web = next(row for row in signals if row.domain == "claude.ai")
        assert web.user_id == "bob@contoso.com"

    # The next pull, within the inventory interval: no new snapshot, no repeated discovery, the counts stay on the card.
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.last_run_at = None
        db.commit()
    before = len(_mde_requests(vendors, "/api/machines/SoftwareInventoryByMachine"))
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success"
    assert len(_mde_requests(vendors, "/api/machines/SoftwareInventoryByMachine")) == before
    assert card["item_counts"]["ai_app"] == 5 and card["item_counts"]["device"] == 3 and card["item_counts"]["ai_traffic"] == 2
    assert len(vendors.hunting_queries) == 1  # at most one hunting query an hour
    with env["SessionLocal"]() as db:
        assert len([row for row in db.scalars(select(ShadowAISignal).where(ShadowAISignal.tenant_id == env["tenant_id"])).all() if str(row.source_event_id or "").startswith("mde:")]) == 7

    # The inventory due again (its interval passed): read again, still nothing handed over twice.
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        metadata = dict(row.metadata_json)
        metadata["pull_state"] = {**metadata["pull_state"], "inventory_at": "2026-01-01T00:00:00Z", "hunting_at": "2026-01-01T00:00:00Z"}
        row.metadata_json = metadata
        db.commit()
    card = _pull(env, connector_id)
    assert len(_mde_requests(vendors, "/api/machines/SoftwareInventoryByMachine")) > before
    assert len(vendors.hunting_queries) == 2
    with env["SessionLocal"]() as db:
        assert len([row for row in db.scalars(select(ShadowAISignal).where(ShadowAISignal.tenant_id == env["tenant_id"])).all() if str(row.source_event_id or "").startswith("mde:")]) == 7


def test_defender_endpoint_alerts_are_pulled_incrementally(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    first = _pull(env, connector_id)
    assert first["item_counts"]["endpoint_alert"] == 2
    filters = [path for path in _mde_requests(vendors, "/api/alerts?")]
    first_since = datetime.fromisoformat(re.search(r"lastUpdateTime\+ge\+(\S+?Z)", filters[0]).group(1).replace("Z", "+00:00"))
    assert datetime.now(timezone.utc) - first_since > timedelta(days=29)  # the first pull looks back 30 days

    # Nothing changed: the next pull asks only from an hour before the last one, and fetches nothing new.
    card = _pull(env, connector_id)
    second = _mde_requests(vendors, "/api/alerts?")[-1]
    second_since = datetime.fromisoformat(re.search(r"lastUpdateTime\+ge\+(\S+?Z)", second).group(1).replace("Z", "+00:00"))
    assert datetime.now(timezone.utc) - second_since < timedelta(hours=1, minutes=5)
    assert "endpoint_alert" not in card["item_counts"]

    # A new alert and an update to an old one arrive; only they are pulled, the old rows stay.
    now = datetime.now(timezone.utc)
    vendors.mde_alerts.append(_mde_alert("da-mde-3", now - timedelta(minutes=5), "High"))
    vendors.mde_alerts[0] = {**vendors.mde_alerts[0], "lastUpdateTime": (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"), "status": "Resolved"}
    card = _pull(env, connector_id)
    assert card["item_counts"]["endpoint_alert"] == 2
    alerts = _items(env, connector_id, item_type="endpoint_alert")["items"]
    assert {row["external_id"] for row in alerts} == {"da-mde-1", "da-mde-2", "da-mde-3"}
    assert next(row for row in alerts if row["external_id"] == "da-mde-1")["status"] == "Resolved"


def test_defender_endpoint_missing_permissions_are_named_and_the_rest_arrives(env, vendors) -> None:
    vendors.mde_roles = {"Software.Read.All", "Alert.Read.All"}
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial" and card["status"] == "active"
    assert "Missing Machine.Read.All, Vulnerability.Read.All (WindowsDefenderATP application permissions, admin consent)" in card["last_pull_message"]
    assert card["item_counts"] == {"alerts": 4, "incidents": 1, "ai_app": 5, "endpoint_alert": 2}
    # Permissions not in the token are not even asked for; hunting is skipped without AdvancedQuery.Read.All.
    assert not _mde_requests(vendors, "/api/machines?") and not _mde_requests(vendors, "/api/vulnerabilities")
    assert vendors.hunting_queries == []

    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    assert test["ok"] is False
    by_step = {step["step"]: step for step in test["steps"]}
    assert by_step["Machine.Read.All: devices"]["ok"] is False
    assert by_step["Machine.Read.All: devices"]["message"] == "Missing Machine.Read.All (WindowsDefenderATP application permission, admin consent)."
    assert by_step["Software.Read.All: software inventory"]["ok"] is True
    hunting = by_step["AdvancedQuery.Read.All: advanced hunting (optional)"]
    assert hunting["ok"] is True and hunting["skipped"] is True and "Skipped" in hunting["message"]

    # A token whose permissions cannot be read: every read is tried and each 403 is named the same way.
    vendors.mde_opaque_token = True
    from app.services import defender_endpoint_service

    defender_endpoint_service.clear_token_cache()
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.metadata_json = {**row.metadata_json, "pull_state": {}}
        db.commit()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "Missing Machine.Read.All, Vulnerability.Read.All" in card["last_pull_message"]
    assert _mde_requests(vendors, "/api/machines?")  # asked, and refused with 403
    assert "Advanced hunting" not in card["last_pull_message"]  # optional: skipped, not a failure

    # No WindowsDefenderATP permission at all, and no Graph permission: nothing works, said in full.
    vendors.mde_opaque_token = False
    vendors.mde_roles = set()
    vendors.ms_roles = set()
    defender_endpoint_service.clear_token_cache()
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.metadata_json = {**row.metadata_json, "pull_state": {}}
        db.commit()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "error"
    assert "Missing Machine.Read.All, Software.Read.All, Vulnerability.Read.All, Alert.Read.All" in card["last_pull_error"]
    assert "SecurityAlert.Read.All" in card["last_pull_error"]


def test_defender_endpoint_honours_retry_after_on_429(env, vendors) -> None:
    vendors.mde_throttle = {"/api/machines": (1, "7"), "/api/alerts": (1, "3600")}
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"]["device"] == 3 and card["item_counts"]["endpoint_alert"] == 2
    # Waited as told, and no more than 30 seconds however long Retry-After says.
    assert vendors.sleeps == [7.0, 30.0]

    # Still limited after the retries: that part fails, in plain words, and the others arrive.
    vendors.mde_throttle = {"/api/alerts": (10, "1")}
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.metadata_json = {**row.metadata_json, "pull_state": {}}
        db.commit()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "Endpoint alerts: Defender for Endpoint is limiting requests (429) after 3 retries" in card["last_pull_message"]
    assert card["item_counts"]["ai_app"] == 5


def test_defender_endpoint_without_licence_or_devices_says_so(env, vendors) -> None:
    vendors.mde_enabled = False
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert card["item_counts"] == {"alerts": 4, "incidents": 1}
    assert "no Defender for Endpoint service" in card["last_pull_message"] and "Defender for Business" in card["last_pull_message"]
    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    sign_in = next(step for step in test["steps"] if step["step"] == "Defender for Endpoint sign-in")
    assert sign_in["ok"] is False and "licence" in sign_in["message"]

    vendors.mde_enabled = True
    vendors.mde_no_devices = True
    from app.services import defender_endpoint_service

    defender_endpoint_service.clear_token_cache()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "no recently seen devices" in card["last_pull_message"] and "Onboarding" in card["last_pull_message"]


def test_defender_endpoint_region_and_graph_hunting(env, vendors) -> None:
    vendors.ms_roles = {"SecurityAlert.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All"}
    connector_id = _bootstrap_defender(env, vendors, region="eu")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert {host for _, host, _ in vendors.requests if _is_mde(host)} == {"eu.api.security.microsoft.com"}
    # Microsoft Graph runHuntingQuery first: the Defender for Endpoint hunting API is being retired.
    assert len(vendors.hunting_queries) == 1 and vendors.hunting_queries[0].startswith("graph:")
    assert not _mde_requests(vendors, "/api/advancedqueries")
    with env["SessionLocal"]() as db:
        assert db.get(Connector, connector_id).config["defender_endpoint_region"] == "eu"

    off = _bootstrap_defender(env, vendors, region="off")
    asked = len(vendors.requests)
    card = _pull(env, off)
    assert card["last_pull_status"] == "success" and card["item_counts"] == {"alerts": 4, "incidents": 1}
    assert not [host for _, host, _ in vendors.requests[asked:] if _is_mde(host)]

    response = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={"name": "D", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://x/y", "client_secret": "s", "defender_endpoint_region": "mars"},
    )
    assert response.status_code == 422 and "defender_endpoint_region" in response.text


def test_defender_endpoint_hosts_are_allowed_on_443_only() -> None:
    from app.services.integration_connector_service import build_monitoring_destination_policy
    from app.services.outbound_destination_policy import OutboundDestinationPolicyError

    policy = build_monitoring_destination_policy()
    allowed = policy._allowed_origins["monitoring:microsoft_defender"]  # noqa: SLF001
    for host in ("api.security.microsoft.com", "eu.api.security.microsoft.com", "us.api.security.microsoft.com", "uk.api.security.microsoft.com", "au.api.security.microsoft.com", "swa.api.security.microsoft.com", "ina.api.security.microsoft.com", "aea.api.security.microsoft.com", "api.securitycenter.microsoft.com"):
        assert f"https://{host}" in allowed, host
    with pytest.raises(OutboundDestinationPolicyError):
        policy.validate("https://api.security.microsoft.com:8443/api/machines", source="monitoring:microsoft_defender")
    with pytest.raises(OutboundDestinationPolicyError):
        policy.validate("https://evil.example.com/api/machines", source="monitoring:microsoft_defender")


# ── HK-00.03.71: Microsoft Defender correct, complete and government-cloud ready ────────────────────────────────


def _graph_alert_paths(vendors: Vendors) -> list[str]:
    from urllib.parse import unquote

    return [unquote(p) for _, h, p in vendors.requests if h in GRAPH_HOSTS and p.startswith("/v1.0/security/alerts_v2")]


def _set_config(env: dict, connector_id: str, **values: Any) -> None:
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.config = {**row.config, **values}
        db.commit()


def _pull_state(env: dict, connector_id: str) -> dict:
    with env["SessionLocal"]() as db:
        return dict((db.get(Connector, connector_id).metadata_json or {}).get("pull_state") or {})


def test_defender_ai_risk_signals_are_only_the_alerts_about_ai(env, vendors) -> None:
    vendors.extra_graph_alerts = [
        {**_alert(5), "id": "da-5", "providerAlertId": "pa-5", "title": "Possible prompt injection against Microsoft 365 Copilot"},
        {**_alert(6), "id": "da-6", "providerAlertId": "pa-6", "title": "LLMNR/NBT-NS poisoning detected", "category": "CredentialAccess"},
        {**_alert(7), "id": "da-7", "providerAlertId": "pa-7", "title": "Suspicious process", "threatDisplayName": "Ollama runtime started by a script"},
    ]
    connector_id = _bootstrap_defender(env, vendors, region="off")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    # Every alert is an alert; only those about AI are AI risk signals ("LLM" is not "LLMNR").
    assert card["item_counts"]["alerts"] == 7
    risk = _items(env, connector_id, item_type="ai_risk_signal")["items"]
    assert sorted(row["external_id"] for row in risk) == ["da-5", "da-7"]
    # The alerts read is asked once for both, and only for alerts updated since the last pull.
    first = _graph_alert_paths(vendors)
    assert len(first) == 2 and "lastUpdateDateTime ge " in first[0] and "lastUpdateDateTime le " in first[0]
    _pull(env, connector_id)
    second = _graph_alert_paths(vendors)[len(first)]
    since = datetime.fromisoformat(re.search(r"lastUpdateDateTime ge (\S+?Z)", second).group(1).replace("Z", "+00:00"))
    assert datetime.now(timezone.utc) - since < timedelta(hours=1, minutes=5)
    incidents = [p for _, h, p in vendors.requests if p.startswith("/v1.0/security/incidents")]
    assert all("lastUpdateDateTime" in p for p in incidents)


def test_unordered_graph_reads_are_split_when_capped_and_nothing_is_skipped() -> None:
    from app.services.integration_connector_service import PROVIDERS, ReadWindow, advance_window, read_window

    alerts = next(m for m in PROVIDERS["microsoft_defender"].signal_mappings if m.signal_key == "alerts")
    assert alerts.cursor_order == "none" and alerts.cursor_field == "lastUpdateDateTime"
    now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    start = now - timedelta(days=4)
    # Capped: the first half of the window is read next, then the rest.
    state = advance_window(alerts, ReadWindow(since=start, until=now), {"complete": False}, now=now)
    assert state == {"since": "2026-12-19T12:00:00Z", "until": "2026-12-21T12:00:00Z", "split": True}
    window = read_window(state, now=now, lookback_days=7)
    assert window.split and window.until == now - timedelta(days=2)
    state = advance_window(alerts, window, {"complete": True}, now=now)
    assert state == {"since": "2026-12-21T12:00:00Z"}  # on from the end of the piece read, up to now
    window = read_window(state, now=now, lookback_days=7)
    assert window.until == now and not window.split
    state = advance_window(alerts, window, {"complete": True}, now=now)
    assert state == {"since": "2026-12-23T11:00:00Z"}  # done: an hour of overlap
    # A minute that holds more than the cap: its first records are kept and the read goes on.
    tiny = ReadWindow(since=now - timedelta(seconds=50), until=now - timedelta(seconds=10), split=True)
    assert advance_window(alerts, tiny, {"complete": False}, now=now) == {"since": "2026-12-23T11:59:50Z"}


def test_defender_endpoint_alerts_capped_read_is_split_and_none_is_lost(env, vendors) -> None:
    now = datetime.now(timezone.utc)
    vendors.mde_alerts = [_mde_alert("da-mde-old", now - timedelta(days=20), "High"), _mde_alert("da-mde-new", now - timedelta(hours=3), "Low")]
    connector_id = _bootstrap_defender(env, vendors)
    _set_config(env, connector_id, max_alerts=1)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "more than 1 alerts were updated between" in card["last_pull_message"] and "smaller windows" in card["last_pull_message"]
    state = _pull_state(env, connector_id)
    assert state["alerts_until"] and state["alerts_since"] < state["alerts_until"]
    # The first half, then the rest: both alerts arrive, each read below the cap.
    _pull(env, connector_id)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert {row["external_id"] for row in _items(env, connector_id, item_type="endpoint_alert")["items"]} == {"da-mde-old", "da-mde-new"}
    state = _pull_state(env, connector_id)
    assert "alerts_until" not in state
    assert datetime.now(timezone.utc) - datetime.fromisoformat(state["alerts_since"].replace("Z", "+00:00")) < timedelta(hours=1, minutes=5)
    reads = _mde_requests(vendors, "/api/alerts?")
    assert all("lastUpdateTime+lt+" in path for path in reads)


def test_defender_endpoint_alert_also_in_graph_is_kept_once(env, vendors) -> None:
    vendors.extra_graph_alerts = [{**_alert(5), "id": "da-mde-2", "providerAlertId": "da-mde-2", "serviceSource": "microsoftDefenderForEndpoint"}]
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"]["alerts"] == 5 and card["item_counts"]["endpoint_alert"] == 1
    assert {row["external_id"] for row in _items(env, connector_id, item_type="endpoint_alert")["items"]} == {"da-mde-1"}
    first = next(row for row in _items(env, connector_id, item_type="alerts")["items"] if row["external_id"] == "da-1")
    assert first["details"]["providerAlertId"] == "pa-1"


def test_defender_us_government_cloud_signs_in_and_reads_there(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    defender = next(row for row in catalog if row["provider_key"] == "microsoft_defender")
    cloud = next(field for field in defender["setup_fields"] if field["key"] == "defender_cloud")
    assert [o["value"] for o in cloud["options"]] == ["commercial", "gcc", "gcc_high", "dod"]

    vendors.ms_roles = {"SecurityAlert.Read.All", "SecurityIncident.Read.All", "ThreatHunting.Read.All"}
    response = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={"name": "Defender (GCC High)", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://hawk.localhost:3443/integrations", "client_secret": vendors.ms_secret, "defender_cloud": "gcc_high"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    connector_id = body["connector_id"]
    assert body["consent_url"].startswith(f"https://login.microsoftonline.us/{vendors.ms_tenant}/adminconsent")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"] == {"alerts": 4, "incidents": 1, **MDE_COUNTS}
    hosts = {host for _, host, _ in vendors.requests}
    assert hosts == {"login.microsoftonline.us", "graph.microsoft.us", "api-gov.securitycenter.microsoft.us"}
    assert vendors.hunting_queries and vendors.hunting_queries[0].startswith("graph:")
    status = _pull_state(env, connector_id)["defender"]
    assert status["cloud"] == "gcc_high" and status["portal"] == "https://security.microsoft.us"
    assert status["admin_consent_url"] == f"https://login.microsoftonline.us/{vendors.ms_tenant}/adminconsent?client_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    test = env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"]).json()
    assert test["ok"] is True, test
    sign_in = next(step for step in test["steps"] if step["step"] == "Defender for Endpoint sign-in")
    assert "api-gov.securitycenter.microsoft.us/.default" in sign_in["message"]

    # GCC: commercial sign-in and Graph, its own Defender for Endpoint API; a cloud that does not exist is refused.
    vendors.requests.clear()
    gcc = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={"name": "Defender (GCC)", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://x/y", "client_secret": vendors.ms_secret, "defender_cloud": "gcc"},
    ).json()["connector_id"]
    assert _pull(env, gcc)["last_pull_status"] == "success"
    assert {host for _, host, _ in vendors.requests} == {"login.microsoftonline.com", "graph.microsoft.com", "api-gcc.securitycenter.microsoft.us"}
    bad = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={"name": "D", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://x/y", "client_secret": "s", "defender_cloud": "moon"},
    )
    assert bad.status_code == 422 and "defender_cloud" in bad.text


def _certificate() -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hawk-ai-defender")])
    now = datetime.now(timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256())
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
    )


def test_defender_certificate_sign_in_signs_a_fresh_assertion_per_token(env, vendors) -> None:
    certificate_pem, private_key_pem = _certificate()
    base = {"name": "Defender (certificate)", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://x/y", "credential_mode": "certificate"}
    refused = env["client"].post("/monitoring/connectors/bootstrap/microsoft", headers=env["headers"], json={**base, "certificate_pem": certificate_pem, "private_key_pem": "not a key"})
    assert refused.status_code == 422 and "could not be read" in refused.text and "not a key" not in refused.text
    response = env["client"].post("/monitoring/connectors/bootstrap/microsoft", headers=env["headers"], json={**base, "certificate_pem": certificate_pem, "private_key_pem": private_key_pem})
    assert response.status_code == 200, response.text
    connector_id = response.json()["connector_id"]
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"] == {"alerts": 4, "incidents": 1, **MDE_COUNTS}
    # One assertion for the Graph token and one for the Defender for Endpoint token, each signed afresh.
    assert len(vendors.ms_assertions) == 2 and len(set(vendors.ms_assertions)) == 2
    assert {_claims("Bearer " + a)["jti"] for a in vendors.ms_assertions}.__len__() == 2


def test_defender_endpoint_token_revoked_early_is_replaced_once(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    vendors.mde_revoke_once = True
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert vendors.mde_token_requests == 2 and card["item_counts"]["device"] == 3
    # Test connection signs in afresh (a permission consented a minute ago is in the new token).
    env["client"].post(f"/monitoring/connectors/{connector_id}/test", headers=env["headers"])
    assert vendors.mde_token_requests == 3


def test_defender_endpoint_next_pages_on_another_defender_host_are_followed_others_refused(env, vendors) -> None:
    vendors.mde_machines_next = "https://api.security.microsoft.com/api/machines?$top=10000&$skiptoken=m2"
    connector_id = _bootstrap_defender(env, vendors, region="eu")
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert card["item_counts"]["device"] == 3
    assert ("GET", "api.security.microsoft.com", "/api/machines?$top=10000&$skiptoken=m2") in vendors.requests

    vendors.mde_machines_next = "https://evil.example.com/api/machines?$skiptoken=m2"
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        row.metadata_json = {**row.metadata_json, "pull_state": {}}
        db.commit()
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "partial"
    assert "Devices: the next page was at an address that is not Defender for Endpoint's (https://evil.example.com)" in card["last_pull_message"]
    assert not [h for _, h, _ in vendors.requests if h == "evil.example.com"]
    assert card["item_counts"]["device"] == 2


def test_defender_permissions_are_listed_once_and_their_status_is_kept(env, vendors) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    defender = next(row for row in catalog if row["provider_key"] == "microsoft_defender")
    listed = [(row["api"], row["permission"], row["required"]) for row in defender["permissions"]]
    assert ("Microsoft Graph", "ThreatHunting.Read.All", False) in listed and ("WindowsDefenderATP", "AdvancedQuery.Read.All", False) in listed
    assert {p for _, p, required in listed if required} == {"SecurityAlert.Read.All", "SecurityIncident.Read.All", "Machine.Read.All", "Software.Read.All", "Vulnerability.Read.All", "Alert.Read.All"}

    vendors.mde_roles = {"Software.Read.All", "Alert.Read.All"}
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    status = _pull_state(env, connector_id)["defender"]
    assert card["defender_status"] == status  # on the card, for the console's status block
    by_permission = {row["permission"]: row for row in status["permissions"]}
    assert by_permission["SecurityAlert.Read.All"]["granted"] is True and by_permission["SecurityAlert.Read.All"]["status"] == "ok"
    assert by_permission["Machine.Read.All"]["granted"] is False and by_permission["Machine.Read.All"]["status"] == "failed"
    assert by_permission["Software.Read.All"]["granted"] is True and by_permission["Software.Read.All"]["status"] == "ok"
    assert by_permission["ThreatHunting.Read.All"]["granted"] is False
    assert status["cloud"] == "commercial" and status["admin_consent_url"].startswith("https://login.microsoftonline.com/")


# ── Shared: a connector that cannot start does not break the others ─────────────────────────────────────────────


def test_a_connector_whose_address_is_not_allowed_says_so_and_the_schedule_runs_the_others(env, vendors) -> None:
    from app.jobs.monitoring_jobs import run_all_connectors

    # A self-managed Jira (Jira Cloud sites under atlassian.net are allowed since HK-00.03.31).
    jira = _create(env, "jira", {"base_url": "https://jira.acme-corp.example"}, {"email": "a@example.com", "api_token": "t"}, name="Jira")
    card = _pull(env, jira)  # was an unexplained server error
    assert card["last_pull_status"] == "error"
    assert "OUTBOUND_DESTINATION_ALLOWLIST" in card["last_pull_error"] and "https://jira.acme-corp.example" in card["last_pull_error"]

    checkmarx = _create(env, "checkmarx", {"region": "eu", "tenant_name": "acme"}, {"api_key": CX_KEY_EU})
    with env["SessionLocal"]() as db:
        for row in db.scalars(select(Connector)).all():
            row.last_run_at = None
        db.commit()
    result = run_all_connectors(env["tenant_id"])
    assert result["executed_connectors"] == 2
    with env["SessionLocal"]() as db:
        assert db.get(Connector, checkmarx).last_pull_status == "success"
        assert db.get(Connector, jira).last_pull_status == "error"
