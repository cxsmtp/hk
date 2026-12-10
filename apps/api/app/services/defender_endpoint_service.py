"""Microsoft Defender for Endpoint (the WindowsDefenderATP API), read by the Microsoft Defender connector beside its
Microsoft Graph alerts and incidents, with the same Entra app registration.

What it reads, as Microsoft documents it (learn.microsoft.com/defender-endpoint/api, December 2026):

- Sign-in: OAuth 2.0 client credentials at https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token with the scope
  https://api.securitycenter.microsoft.com/.default ("Some Microsoft Defender for Endpoint APIs continue to require
  access tokens issued for the legacy resource https://api.securitycenter.microsoft.com", exposed-apis-create-app-webapp).
  The token lasts an hour; it is kept until a minute before it ends.
- Address: https://api.security.microsoft.com, or a server near the tenant's data: us., eu., uk., au., swa., ina.,
  aea.api.security.microsoft.com (exposed-apis-list).
- Devices: GET /api/machines ($top up to 10,000; Machine.Read.All; 100 calls a minute, 1,500 an hour; 404 when there are
  no recent machines).
- Installed software per device: GET /api/machines/SoftwareInventoryByMachine (software with a CPE) and
  /api/machines/SoftwareInventoryNoProductCodeByMachine (without one), browser extensions per device:
  /api/Machines/BrowserExtensionsInventoryByMachine; pageSize up to 200,000 (default 50,000), paged with
  @odata.nextLink; Software.Read.All; 30 calls a minute, 1,000 an hour. A full snapshot each time, so it is read every
  few hours (``inventory_interval_minutes``), not every pull.
- Vulnerabilities: GET /api/vulnerabilities/machinesVulnerabilities with $filter on productVendor and productName
  (Vulnerability.Read.All), asked only for the AI applications found.
- Endpoint alerts: GET /api/alerts?$filter=lastUpdateTime ge {since} ($top up to 10,000; 100 calls a minute, 1,500 an
  hour). The list-alerts page names Alert.ReadWrite.All; the read-only Alert.Read.All ("Read all alerts") is accepted
  as well.
- Advanced hunting: POST /api/advancedqueries/run (AdvancedQuery.Read.All; 45 calls a minute, 1,500 an hour, 10 minutes
  of running time an hour, 100,000 rows, 200 seconds a query). Microsoft began retiring it in January 2026 in favour of
  Microsoft Graph POST /security/runHuntingQuery (ThreatHunting.Read.All), so Graph is asked first when that permission
  is granted. One small query an hour at most; not included in Defender for Business.

A 429 or 503 is retried after the Retry-After the service gives (capped); a missing permission is named in plain words;
the parts that worked are kept when others fail (the connector then reads "Partly fetching").
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote

import httpx

from app.services.outbound_destination_policy import (
    OutboundDestinationPolicy,
    canonical_origin,
    request_with_redirect_validation,
)

logger = logging.getLogger(__name__)

DESTINATION_SOURCE = "monitoring:microsoft_defender"
TOKEN_SCOPE = "https://api.securitycenter.microsoft.com/.default"
LEGACY_API_ORIGIN = "https://api.securitycenter.microsoft.com"
PERMISSION_WHERE = "WindowsDefenderATP application permission, admin consent"

#: The API region select on the Defender form (exposed-apis-list: "use a server closer to your geolocation").
MDE_REGIONS: dict[str, dict[str, str]] = {
    "global": {"label": "Global (api.security.microsoft.com)", "api_url": "https://api.security.microsoft.com"},
    "us": {"label": "United States (us.api.security.microsoft.com)", "api_url": "https://us.api.security.microsoft.com"},
    "eu": {"label": "Europe (eu.api.security.microsoft.com)", "api_url": "https://eu.api.security.microsoft.com"},
    "uk": {"label": "United Kingdom (uk.api.security.microsoft.com)", "api_url": "https://uk.api.security.microsoft.com"},
    "au": {"label": "Australia (au.api.security.microsoft.com)", "api_url": "https://au.api.security.microsoft.com"},
    "swa": {"label": "Switzerland (swa.api.security.microsoft.com)", "api_url": "https://swa.api.security.microsoft.com"},
    "ina": {"label": "India (ina.api.security.microsoft.com)", "api_url": "https://ina.api.security.microsoft.com"},
    "aea": {"label": "UAE (aea.api.security.microsoft.com)", "api_url": "https://aea.api.security.microsoft.com"},
}
REGION_OFF = "off"

#: Each part, the permissions that let it read (any one of them), and the one to ask for.
PERMISSIONS: dict[str, tuple[str, ...]] = {
    "devices": ("Machine.Read.All", "Machine.ReadWrite.All"),
    "software": ("Software.Read.All",),
    "vulnerabilities": ("Vulnerability.Read.All",),
    "alerts": ("Alert.Read.All", "Alert.ReadWrite.All"),
    "hunting": ("AdvancedQuery.Read.All",),
}
GRAPH_HUNTING_PERMISSIONS = ("ThreatHunting.Read.All", "ThreatHunting.ReadWrite.All")

PART_LABELS: dict[str, str] = {
    "devices": "Devices",
    "software": "AI apps on endpoints",
    "vulnerabilities": "Vulnerabilities in AI apps",
    "alerts": "Endpoint alerts",
    "hunting": "Advanced hunting",
}

#: How often the full snapshots (devices, installed software, vulnerabilities) and the hunting query are read.
DEFAULT_INVENTORY_INTERVAL_MINUTES = 360
DEFAULT_HUNTING_INTERVAL_MINUTES = 60
FIRST_ALERTS_LOOKBACK_DAYS = 30
ALERTS_OVERLAP = timedelta(hours=1)
MAX_RETRY_WAIT_SECONDS = 30.0
MAX_RETRIES = 3
MAX_HUNTING_DOMAINS = 300
MAX_HUNTING_ROWS = 500

_sleep: Callable[[float], None] = time.sleep
_TOKEN_CACHE: dict[str, tuple[str, float]] = {}


def clear_token_cache() -> None:
    _TOKEN_CACHE.clear()


def region_key(connector_config: dict[str, Any]) -> str:
    raw = str(connector_config.get("defender_endpoint_region") or connector_config.get("api_region") or "global").strip().lower()
    if raw in {"", "default"}:
        return "global"
    return raw


def endpoint_api_enabled(connector_config: dict[str, Any]) -> bool:
    return region_key(connector_config) != REGION_OFF


def api_url_for(connector_config: dict[str, Any]) -> str:
    key = region_key(connector_config)
    region = MDE_REGIONS.get(key)
    if region is None:
        raise ValueError(
            f"Unknown Defender for Endpoint API region '{key}'. Choose one of: {', '.join(MDE_REGIONS)} (or off)."
        )
    return region["api_url"]


def allowed_origins() -> list[str]:
    """Vendor-owned addresses the connector may send its Defender for Endpoint token to (on 443)."""

    return [*(row["api_url"] for row in MDE_REGIONS.values()), LEGACY_API_ORIGIN]


def missing_permission_text(part: str) -> str:
    return f"Missing {PERMISSIONS[part][0]} ({PERMISSION_WHERE})"


def token_roles(token: str) -> set[str] | None:
    """The application permissions a token carries (its roles claim). Read only to choose which reads to try; the
    token is not verified here (the API does that). None when the token cannot be read."""

    parts = str(token or "").split(".")
    if len(parts) < 2:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode()).decode("utf-8"))
    except Exception:  # noqa: BLE001 - an opaque token: try every read
        return None
    roles = claims.get("roles") if isinstance(claims, dict) else None
    if not isinstance(roles, list):
        return set()
    return {str(role) for role in roles}


# ── AI applications on endpoints ─────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class EndpointAISoftware:
    key: str
    label: str
    #: The canonical AI catalogue entry (app/services/provider_catalog), when there is one.
    provider_id: str | None
    name_pattern: str
    vendor_pattern: str = ""
    kind: str = "desktop_ai_app"


#: Installed AI software as Defender names it (lower case, words joined by _ for software with a CPE). The vendor
#: pattern, when given, must match too, so that a product sharing a common word is not taken for the AI app.
ENDPOINT_AI_SOFTWARE: tuple[EndpointAISoftware, ...] = (
    EndpointAISoftware("chatgpt_desktop", "ChatGPT desktop", "openai_chatgpt", r"^(openai )?chatgpt( desktop| for (windows|mac(os)?))?$", r"openai|^$"),
    EndpointAISoftware("claude_desktop", "Claude desktop", "anthropic_claude", r"^claude( desktop| for (windows|mac(os)?))?$", r"anthropic|^$"),
    EndpointAISoftware("microsoft_copilot", "Microsoft Copilot app", "microsoft_copilot", r"^(microsoft )?(365 )?copilot( app)?$|^m365 copilot$", r"microsoft"),
    EndpointAISoftware("perplexity_desktop", "Perplexity desktop", "perplexity", r"^perplexity( desktop| comet)?$|^comet$", r"perplexity"),
    EndpointAISoftware("ollama", "Ollama", "ollama", r"^ollama( app)?$", "", "local_llm_runtime"),
    EndpointAISoftware("lm_studio", "LM Studio", "lm_studio", r"^lm ?studio$", "", "local_llm_runtime"),
    EndpointAISoftware("gpt4all", "GPT4All", None, r"^gpt4all", "", "local_llm_runtime"),
    EndpointAISoftware("jan", "Jan", None, r"^jan( ai)?$", r"jan|homebrew", "local_llm_runtime"),
    EndpointAISoftware("msty", "Msty", None, r"^msty", "", "local_llm_runtime"),
    EndpointAISoftware("anythingllm", "AnythingLLM", None, r"^anything ?llm", "", "local_llm_runtime"),
    EndpointAISoftware("cursor", "Cursor", "cursor", r"^cursor( ide)?$", r"anysphere|cursor|^$", "ai_coding_assistant"),
    EndpointAISoftware("windsurf", "Windsurf", "windsurf_codeium", r"^windsurf", r"codeium|windsurf|exafunction|^$", "ai_coding_assistant"),
    EndpointAISoftware("grammarly", "Grammarly", "grammarly", r"^grammarly( for (windows|mac(os)?|microsoft office suite)| desktop)?$", r"grammarly"),
    EndpointAISoftware("granola", "Granola", "granola", r"^granola$", "", "ai_meeting_notetaker"),
    EndpointAISoftware("otter", "Otter.ai", "otter_ai", r"^otter( ai)?$", r"otter", "ai_meeting_notetaker"),
    EndpointAISoftware("krisp", "Krisp", "krisp", r"^krisp$", "", "ai_meeting_notetaker"),
)

_GENERIC_EXTENSION_WORDS = {"copilot", "assistant", "agent", "agents", "chat", "writer", "notes", "translate", "search", "reader", "labs"}


def _normal_name(value: Any) -> str:
    text = str(value or "").strip().lower()
    text = re.sub(r"[_\-.:®™()]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def match_installed_software(vendor: Any, name: Any) -> EndpointAISoftware | None:
    normal_name = _normal_name(name)
    normal_vendor = _normal_name(vendor)
    if not normal_name:
        return None
    for row in ENDPOINT_AI_SOFTWARE:
        if not re.search(row.name_pattern, normal_name):
            continue
        if row.vendor_pattern and not re.search(row.vendor_pattern, normal_vendor):
            continue
        return row
    return None


def _extension_names() -> list[tuple[str, str, str]]:
    """(phrase, provider_id, canonical name) from the AI catalogue, longest first, for browser extension names."""

    from app.services.provider_catalog.catalog_data import CATALOG

    phrases: dict[str, tuple[str, str]] = {}
    for entry in CATALOG:
        if entry.provider_type in {"local_model", "agent_framework"}:
            continue
        for name in (entry.canonical_name, *entry.aliases, *entry.known_tool_names):
            phrase = _normal_name(name)
            if len(phrase) < 4 or phrase in _GENERIC_EXTENSION_WORDS:
                continue
            phrases.setdefault(phrase, (entry.provider_id, entry.canonical_name))
    return sorted(((p, pid, label) for p, (pid, label) in phrases.items()), key=lambda row: -len(row[0]))


_EXTENSION_INDEX: list[tuple[str, str, str]] | None = None


def match_browser_extension(name: Any) -> tuple[str, str] | None:
    """(provider_id, canonical name) of the AI application a browser extension's name refers to, if any."""

    global _EXTENSION_INDEX
    if _EXTENSION_INDEX is None:
        _EXTENSION_INDEX = _extension_names()
    normal = f" {_normal_name(name)} "
    for phrase, provider_id, label in _EXTENSION_INDEX:
        if f" {phrase} " in normal:
            return provider_id, label
    return None


def hunting_domains() -> list[str]:
    """AI-only domains from the product's catalogue (the same list the browser extension discovers with)."""

    from app.services.provider_catalog import ai_domains

    return [domain for domain in ai_domains() if "." in domain][:MAX_HUNTING_DOMAINS]


def hunting_query(domains: list[str]) -> str:
    quoted = ", ".join(json.dumps(domain) for domain in domains)
    return (
        f"let ai = dynamic([{quoted}]);\n"
        "DeviceNetworkEvents\n"
        "| where Timestamp > ago(24h)\n"
        "| where isnotempty(RemoteUrl) and RemoteUrl has_any (ai)\n"
        "| summarize Connections = count(), LastSeen = max(Timestamp) by DeviceId, DeviceName, "
        "User = InitiatingProcessAccountUpn, RemoteUrl, Process = InitiatingProcessFileName\n"
        f"| top {MAX_HUNTING_ROWS} by Connections desc"
    )


# ── The client ───────────────────────────────────────────────────────────────────────────────────────────────────


class DefenderEndpointError(Exception):
    """One part could not be read; ``message`` says why in plain words."""

    def __init__(self, message: str, *, status: int | None = None, permission_missing: bool = False, licence: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.permission_missing = permission_missing
        self.licence = licence


_LICENCE_WORDS = ("licen", "not onboarded", "onboarding", "not provisioned", "no active", "subscription", "not enabled for")


def _vendor_message(response: Any) -> str:
    try:
        body = response.json()
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            return str(err.get("message") or err.get("code") or "")[:300]
        if isinstance(err, str):
            return str(body.get("error_description") or body.get("message") or err)[:300]
        return str(body.get("message") or "")[:300]
    return ""


def licence_message() -> str:
    return (
        "Microsoft Defender for Endpoint answered that this tenant has no Defender for Endpoint service: it needs a "
        "Defender for Endpoint Plan 1 or Plan 2 (Microsoft 365 E3/E5), Defender for Business (Microsoft 365 Business "
        "Premium) or Defender for Servers licence, and the Microsoft Defender portal opened once so the service is set "
        "up. Microsoft Graph alerts and incidents are not affected."
    )


def _retry_after_seconds(response: Any, attempt: int) -> float:
    raw = str(getattr(response, "headers", {}).get("Retry-After") or "").strip()
    wait: float | None = None
    if raw:
        try:
            wait = float(raw)
        except ValueError:
            try:
                wait = (parsedate_to_datetime(raw) - datetime.now(timezone.utc)).total_seconds()
            except Exception:  # noqa: BLE001
                wait = None
    if wait is None:
        wait = 2.0 * (2**attempt)
    return max(0.0, min(wait, MAX_RETRY_WAIT_SECONDS))


class DefenderEndpointClient:
    def __init__(
        self,
        *,
        tenant_id: str,
        client_id: str,
        client_secret: str | None,
        api_url: str,
        destination_policy: OutboundDestinationPolicy,
        client_assertion: str | None = None,
        token_url: str | None = None,
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.client_assertion = client_assertion
        self.api_url = api_url.rstrip("/")
        self.policy = destination_policy
        self.token_url = token_url or f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        self._token: str | None = None
        self.calls = 0

    # Sign-in -------------------------------------------------------------------------------------------------------

    def _cache_key(self) -> str:
        secret = self.client_secret or self.client_assertion or ""
        return hashlib.sha256(f"{self.token_url}|{self.client_id}|{secret}".encode()).hexdigest()

    def token(self) -> str:
        if self._token:
            return self._token
        key = self._cache_key()
        cached = _TOKEN_CACHE.get(key)
        if cached and cached[1] > time.time():
            self._token = cached[0]
            return self._token
        from app.services.integration_connector_service import ConnectorSignInError, _explain_token_refusal

        form = {"grant_type": "client_credentials", "client_id": self.client_id, "scope": TOKEN_SCOPE}
        if self.client_secret:
            form["client_secret"] = self.client_secret
        elif self.client_assertion:
            form["client_assertion"] = self.client_assertion
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        else:
            raise DefenderEndpointError("Missing the client secret of the app registration.")
        response = request_with_redirect_validation(
            "POST",
            self.token_url,
            source=DESTINATION_SOURCE,
            policy=self.policy,
            timeout=20.0,
            client_factory=httpx.Client,
            data=form,
        )
        if response.status_code >= 400:
            description = ""
            try:
                description = str(response.json().get("error_description") or "")
            except Exception:  # noqa: BLE001
                description = ""
            if "AADSTS500011" in description or "AADSTS650057" in description:
                # The resource principal api.securitycenter.microsoft.com is not in the tenant: no Defender for Endpoint.
                raise DefenderEndpointError(licence_message(), status=response.status_code, licence=True)
            raise DefenderEndpointError(
                "Defender for Endpoint sign-in: " + str(ConnectorSignInError(_explain_token_refusal(response, token_url=self.token_url, client_id=self.client_id))),
                status=response.status_code,
            )
        payload = response.json()
        token = str(payload.get("access_token") or "").strip()
        if not token:
            raise DefenderEndpointError("Defender for Endpoint sign-in returned no access token.")
        try:
            lifetime = float(payload.get("expires_in") or 3599)
        except (TypeError, ValueError):
            lifetime = 3599.0
        _TOKEN_CACHE[key] = (token, time.time() + max(0.0, lifetime - 60.0))
        self._token = token
        return token

    def roles(self) -> set[str] | None:
        return token_roles(self.token())

    # Requests ------------------------------------------------------------------------------------------------------

    def _request(self, method: str, url: str, *, part: str, json_body: Any = None, timeout: float = 60.0) -> Any:
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}
        attempt = 0
        while True:
            self.calls += 1
            kwargs: dict[str, Any] = {"headers": headers}
            if json_body is not None:
                kwargs["json"] = json_body
            response = request_with_redirect_validation(
                method, url, source=DESTINATION_SOURCE, policy=self.policy, timeout=timeout, client_factory=httpx.Client, **kwargs
            )
            status = int(response.status_code)
            if status in {429, 503} and attempt < MAX_RETRIES:
                wait = _retry_after_seconds(response, attempt)
                attempt += 1
                logger.info("Defender for Endpoint answered %s; retrying in %.1fs", status, wait)
                _sleep(wait)
                continue
            if status >= 400:
                raise self._error(response, part=part)
            try:
                return response.json()
            except Exception as exc:  # noqa: BLE001
                raise DefenderEndpointError(f"{PART_LABELS.get(part, part)}: Defender for Endpoint answered something that is not JSON.") from exc

    def _error(self, response: Any, *, part: str) -> DefenderEndpointError:
        status = int(response.status_code)
        said = _vendor_message(response)
        label = PART_LABELS.get(part, part)
        quoted = f' (Microsoft said: "{said}")' if said else ""
        if status in {401, 403} and any(word in said.lower() for word in _LICENCE_WORDS):
            return DefenderEndpointError(licence_message(), status=status, licence=True)
        if status == 403:
            permission = PERMISSIONS.get(part, ("",))[0]
            if part == "hunting" and self._hunting_graph:
                permission = GRAPH_HUNTING_PERMISSIONS[0]
                return DefenderEndpointError(
                    f"{label}: Missing {permission} (Microsoft Graph application permission, admin consent).{quoted}",
                    status=status,
                    permission_missing=True,
                )
            return DefenderEndpointError(f"{label}: Missing {permission} ({PERMISSION_WHERE}).{quoted}", status=status, permission_missing=True)
        if status == 401:
            return DefenderEndpointError(f"{label}: Defender for Endpoint did not accept the token (401).{quoted}", status=status)
        if status == 404 and part == "devices":
            return DefenderEndpointError(
                "Devices: Defender for Endpoint has no recently seen devices (404). Onboard devices in the Microsoft "
                "Defender portal (Settings → Endpoints → Onboarding) and check the API region.",
                status=status,
            )
        if status == 404:
            return DefenderEndpointError(f"{label}: not found (404) at {canonical_origin(self.api_url)}. Check the API region.{quoted}", status=status)
        if status == 429:
            return DefenderEndpointError(f"{label}: Defender for Endpoint is limiting requests (429) after {MAX_RETRIES} retries; the next pull tries again.{quoted}", status=status)
        if status >= 500:
            return DefenderEndpointError(f"{label}: Defender for Endpoint had an error ({status}); the next pull tries again.{quoted}", status=status)
        return DefenderEndpointError(f"{label}: Defender for Endpoint answered {status}.{quoted}", status=status)

    _hunting_graph = False

    def get(self, path_or_url: str, *, part: str) -> Any:
        url = path_or_url if path_or_url.startswith("https://") else f"{self.api_url}{path_or_url}"
        return self._request("GET", url, part=part)

    def paged(self, path: str, *, part: str, max_records: int, max_pages: int = 50, page_size: int | None = None, top_param: str = "$top") -> list[dict[str, Any]]:
        """Every page, following @odata.nextLink (same address only); where a page comes back full without a next link,
        the next one is asked with $skip."""

        records: list[dict[str, Any]] = []
        url: str | None = f"{self.api_url}{path}"
        pages = 0
        skip = 0
        while url and len(records) < max_records and pages < max_pages:
            pages += 1
            payload = self.get(url, part=part)
            rows = payload.get("value") if isinstance(payload, dict) else payload
            rows = [row for row in (rows or []) if isinstance(row, dict)]
            records.extend(rows)
            link = payload.get("@odata.nextLink") if isinstance(payload, dict) else None
            if isinstance(link, str) and link.startswith("https://") and canonical_origin(link) == canonical_origin(self.api_url):
                url = link
            elif page_size and top_param == "$top" and len(rows) >= page_size:
                skip += len(rows)
                sep = "&" if "?" in path else "?"
                url = f"{self.api_url}{path}{sep}$skip={skip}"
            else:
                url = None
        return records[:max_records]

    def run_hunting(self, query: str, *, graph_headers: dict[str, str] | None) -> list[dict[str, Any]]:
        """Microsoft Graph runHuntingQuery when the Graph token carries ThreatHunting.Read.All, else the Defender for
        Endpoint advanced hunting API."""

        if graph_headers:
            self._hunting_graph = True
            try:
                attempt = 0
                while True:
                    self.calls += 1
                    response = request_with_redirect_validation(
                        "POST",
                        "https://graph.microsoft.com/v1.0/security/runHuntingQuery",
                        source=DESTINATION_SOURCE,
                        policy=self.policy,
                        timeout=220.0,
                        client_factory=httpx.Client,
                        headers={**graph_headers, "Content-Type": "application/json"},
                        json={"Query": query, "Timespan": "P1D"},
                    )
                    if response.status_code in {429, 503} and attempt < MAX_RETRIES:
                        _sleep(_retry_after_seconds(response, attempt))
                        attempt += 1
                        continue
                    if response.status_code >= 400:
                        raise self._error(response, part="hunting")
                    body = response.json()
                    return [row for row in (body.get("results") or body.get("Results") or []) if isinstance(row, dict)]
            finally:
                self._hunting_graph = False
        body = self._request("POST", f"{self.api_url}/api/advancedqueries/run", part="hunting", json_body={"Query": query}, timeout=220.0)
        return [row for row in (body.get("Results") or body.get("results") or []) if isinstance(row, dict)]


def client_from_connector(
    connector_config: dict[str, Any], secrets: dict[str, Any], *, destination_policy: OutboundDestinationPolicy
) -> DefenderEndpointClient:
    def first(*keys: str) -> str:
        for source in (secrets, connector_config):
            for key in keys:
                value = str(source.get(key) or "").strip()
                if value:
                    return value
        return ""

    tenant_id = first("tenant_id")
    client_id = first("client_id")
    client_secret = str(secrets.get("client_secret") or "").strip() or None
    client_assertion = str(secrets.get("client_assertion") or "").strip() or None
    if not tenant_id or not client_id or not (client_secret or client_assertion):
        raise DefenderEndpointError("Defender for Endpoint needs the tenant ID, client ID and client secret of the app registration.")
    api_url = api_url_for(connector_config)
    destination_policy.validate(api_url, source=DESTINATION_SOURCE)
    return DefenderEndpointClient(
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
        client_assertion=client_assertion,
        api_url=api_url,
        destination_policy=destination_policy,
    )


# ── Collection ───────────────────────────────────────────────────────────────────────────────────────────────────


@dataclass
class EndpointCollection:
    items: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: part → "ok" | "failed" | "skipped" | "not_due"
    parts: dict[str, str] = field(default_factory=dict)
    #: Payloads for shadow-AI endpoint discovery (app/services/shadow_ai/endpoint_ingest_service.py), each with
    #: ``_item`` = (item_type, external_id) of the connector item it belongs to.
    discovery: list[dict[str, Any]] = field(default_factory=list)
    #: What the next pull needs (alerts cursor, when the snapshots were last read, the counts carried forward).
    state: dict[str, Any] = field(default_factory=dict)
    #: Item counts of parts not read this time (not due), carried from the last pull that read them.
    carried_counts: dict[str, int] = field(default_factory=dict)
    summaries: dict[str, dict[str, Any]] = field(default_factory=dict)
    signed_in: bool = False
    licence_missing: bool = False


def _parse_time(value: Any) -> datetime | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _due(state: dict[str, Any], key: str, minutes: int, now: datetime) -> bool:
    last = _parse_time(state.get(key))
    return last is None or now - last >= timedelta(minutes=max(0, minutes))


def _odata_text(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _device_item(row: dict[str, Any]) -> dict[str, Any]:
    name = str(row.get("computerDnsName") or row.get("id") or "")
    return {
        "item_type": "device",
        "external_id": str(row.get("id") or name),
        "title": name,
        "severity": str(row.get("riskScore") or "").lower() if str(row.get("riskScore") or "").lower() in {"high", "medium", "low"} else "",
        "status": str(row.get("healthStatus") or ""),
        "category": str(row.get("osPlatform") or ""),
        "url": f"https://security.microsoft.com/machines/v2/{row.get('id')}" if row.get("id") else "",
        "observed_at": str(row.get("lastSeen") or ""),
        "details": {
            key: row.get(key)
            for key in ("id", "computerDnsName", "osPlatform", "osVersion", "version", "lastSeen", "firstSeen", "healthStatus", "riskScore", "exposureLevel", "onboardingStatus", "deviceValue", "rbacGroupName", "aadDeviceId", "isAadJoined")
            if row.get(key) is not None
        },
    }


def _alert_item(row: dict[str, Any]) -> dict[str, Any]:
    related = row.get("relatedUser") if isinstance(row.get("relatedUser"), dict) else {}
    alert_id = str(row.get("id") or "")
    return {
        "item_type": "endpoint_alert",
        "external_id": alert_id,
        "title": str(row.get("title") or alert_id),
        "severity": str(row.get("severity") or "").lower() if str(row.get("severity") or "").lower() in {"high", "medium", "low", "informational"} else "",
        "status": str(row.get("status") or ""),
        "category": str(row.get("category") or ""),
        "url": f"https://security.microsoft.com/alerts/{alert_id}" if alert_id else "",
        "observed_at": str(row.get("lastUpdateTime") or row.get("alertCreationTime") or ""),
        "details": {
            **{
                key: row.get(key)
                for key in ("id", "incidentId", "severity", "status", "classification", "determination", "detectionSource", "category", "threatFamilyName", "alertCreationTime", "lastUpdateTime", "machineId", "computerDnsName", "rbacGroupName")
                if row.get(key) is not None
            },
            **({"mitreTechniques": list(row.get("mitreTechniques") or [])[:20]} if row.get("mitreTechniques") else {}),
            **({"relatedUser": f"{related.get('domainName')}\\{related.get('userName')}".strip("\\")} if related.get("userName") else {}),
        },
    }


def _software_rows_to_ai(rows: list[dict[str, Any]], source: str, found: dict[tuple[str, str], dict[str, Any]], products: dict[tuple[str, str], str]) -> None:
    for row in rows:
        lowered = {str(k).lower(): v for k, v in row.items()}
        device_id = str(lowered.get("deviceid") or "")
        if not device_id:
            continue
        if source == "browser_extension":
            match = match_browser_extension(lowered.get("extensionname"))
            if match is None:
                continue
            provider_id, catalogue_name = match
            name = str(lowered.get("extensionname") or "")
            app_key = f"ext:{lowered.get('browsername') or ''}:{lowered.get('extensionid') or name}"
            label = name
            vendor = str(lowered.get("browsername") or "")
            version = str(lowered.get("extensionversion") or "")
            kind = "ai_browser_extension"
        else:
            vendor = str(lowered.get("softwarevendor") or "")
            name = str(lowered.get("softwarename") or "")
            signature = match_installed_software(vendor, name)
            if signature is None:
                continue
            provider_id, label, kind = signature.provider_id, signature.label, signature.kind
            catalogue_name = label
            app_key = signature.key
            version = str(lowered.get("softwareversion") or "")
            if source == "cpe":
                products[(vendor, name)] = signature.key
        key = (app_key, device_id)
        entry = found.setdefault(
            key,
            {
                "app_key": app_key,
                "app": label,
                "catalogue_name": catalogue_name,
                "provider_id": provider_id,
                "kind": kind,
                "vendor": vendor,
                "software_name": name,
                "versions": set(),
                "device_id": device_id,
                "device_name": str(lowered.get("devicename") or ""),
                "os_platform": str(lowered.get("osplatform") or ""),
                "source": source,
                "first_seen": str(lowered.get("softwarefirstseentimestamp") or lowered.get("installationtime") or lowered.get("softwarelastseentimestamp") or ""),
                "weaknesses": 0,
                "extension_risk": str(lowered.get("extensionrisk") or ""),
            },
        )
        if version:
            entry["versions"].add(version)
        try:
            entry["weaknesses"] = max(int(entry["weaknesses"]), int(lowered.get("numberofweaknesses") or 0))
        except (TypeError, ValueError):
            pass


def _ai_item(entry: dict[str, Any]) -> dict[str, Any]:
    versions = sorted(entry["versions"])
    version_text = ", ".join(versions[:3])
    severity = ""
    if entry["kind"] == "local_llm_runtime":
        severity = "high"
    elif entry.get("extension_risk", "").lower() in {"critical", "high", "medium", "low"}:
        severity = entry["extension_risk"].lower()
    elif entry["weaknesses"]:
        severity = "medium"
    return {
        "item_type": "ai_app",
        "external_id": f"{entry['app_key']}@{entry['device_id']}"[:255],
        "title": f"{entry['app']}{' ' + version_text if version_text else ''} on {entry['device_name'] or entry['device_id']}"[:500],
        "severity": severity,
        "status": "installed",
        "category": entry["kind"],
        "url": f"https://security.microsoft.com/machines/v2/{entry['device_id']}/software" if entry["source"] != "browser_extension" else f"https://security.microsoft.com/machines/v2/{entry['device_id']}/browserextensions",
        "observed_at": entry["first_seen"],
        "details": {
            "app": entry["app"],
            "catalogue_app": entry["catalogue_name"],
            "provider_id": entry["provider_id"],
            "kind": entry["kind"],
            "vendor": entry["vendor"],
            "software_name": entry["software_name"],
            "versions": versions[:10],
            "device_id": entry["device_id"],
            "device_name": entry["device_name"],
            "os_platform": entry["os_platform"],
            "source": {"cpe": "installed software", "non_cpe": "installed software (no CPE)", "browser_extension": "browser extension"}[entry["source"]],
            "weaknesses": entry["weaknesses"],
        },
    }


def _discovery_payload(entry: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    versions = sorted(entry["versions"])
    return {
        "_item": (item["item_type"], item["external_id"]),
        "source_surface": "endpoint",
        "source_event_id": f"mde:{item['external_id']}"[:255],
        "tool_name": entry["catalogue_name"] if entry["provider_id"] else entry["app"],
        "app_name": entry["app"],
        "process_name": entry["software_name"],
        "tool_category": entry["kind"],
        "host_id": entry["device_name"] or entry["device_id"],
        "severity": "high" if entry["kind"] == "local_llm_runtime" else "medium",
        "timestamp": None,
        "correlation_id": f"mde-{hashlib.sha256(item['external_id'].encode()).hexdigest()[:24]}",
        "discovery_source": "microsoft_defender_for_endpoint",
        "software_version": versions[0] if versions else None,
    }


def collect(
    client: DefenderEndpointClient,
    *,
    connector_config: dict[str, Any],
    state: dict[str, Any] | None,
    graph_headers: dict[str, str] | None = None,
    now: datetime | None = None,
) -> EndpointCollection:
    now = now or datetime.now(timezone.utc)
    state = dict(state or {})
    out = EndpointCollection(state=dict(state))
    last_counts: dict[str, int] = dict(state.get("last_counts") or {})
    counts: dict[str, int] = {}

    try:
        roles = client.roles()
        out.signed_in = True
    except DefenderEndpointError as exc:
        out.warnings.append(exc.message)
        out.licence_missing = exc.licence
        for part in PART_LABELS:
            out.parts[part] = "failed"
        return out
    except Exception as exc:  # noqa: BLE001
        from app.services.integration_connector_service import PROVIDERS, explain_connector_error

        out.warnings.append("Defender for Endpoint: " + explain_connector_error(PROVIDERS.get("microsoft_defender"), exc))
        for part in PART_LABELS:
            out.parts[part] = "failed"
        return out

    def granted(part: str) -> bool:
        return roles is None or any(role in roles for role in PERMISSIONS[part])

    missing: list[str] = []
    inventory_minutes = int(connector_config.get("inventory_interval_minutes") or DEFAULT_INVENTORY_INTERVAL_MINUTES)
    hunting_minutes = int(connector_config.get("hunting_interval_minutes") or DEFAULT_HUNTING_INTERVAL_MINUTES)
    inventory_due = _due(state, "inventory_at", inventory_minutes, now)

    def fail(part: str, exc: DefenderEndpointError) -> None:
        out.parts[part] = "failed"
        if exc.licence:
            out.licence_missing = True
            if licence_message() not in out.warnings:
                out.warnings.append(licence_message())
            return
        if exc.permission_missing and part != "hunting":
            missing.append(PERMISSIONS[part][0])
            return
        out.warnings.append(exc.message)

    # Devices ------------------------------------------------------------------------------------------------------
    if not inventory_due:
        out.parts["devices"] = "not_due"
    elif not granted("devices"):
        out.parts["devices"] = "failed"
        missing.append(PERMISSIONS["devices"][0])
    else:
        try:
            machines = client.paged("/api/machines?$top=10000", part="devices", max_records=int(connector_config.get("max_devices") or 50000), page_size=10000)
            items = [_device_item(row) for row in machines if row.get("id")]
            out.items.extend(items)
            counts["device"] = len(items)
            out.parts["devices"] = "ok"
            if not items:
                out.warnings.append(
                    "Devices: Defender for Endpoint lists no devices. Onboard devices in the Microsoft Defender portal "
                    "(Settings → Endpoints → Onboarding) and check the API region."
                )
            out.summaries["devices"] = {
                "devices": len(items),
                "high_risk": sum(1 for row in machines if str(row.get("riskScore") or "").lower() == "high"),
                "inactive": sum(1 for row in machines if str(row.get("healthStatus") or "").lower() not in {"active", ""}),
            }
        except DefenderEndpointError as exc:
            if exc.status == 404:
                out.parts["devices"] = "ok"
                counts["device"] = 0
                out.warnings.append(exc.message)
            else:
                fail("devices", exc)

    # AI applications on endpoints ---------------------------------------------------------------------------------
    products: dict[tuple[str, str], str] = {}
    found: dict[tuple[str, str], dict[str, Any]] = {}
    if not inventory_due:
        out.parts["software"] = "not_due"
    elif not granted("software"):
        out.parts["software"] = "failed"
        missing.append(PERMISSIONS["software"][0])
    else:
        read_any = False
        errors: list[DefenderEndpointError] = []
        for path, source in (
            ("/api/machines/SoftwareInventoryByMachine?pageSize=50000", "cpe"),
            ("/api/machines/SoftwareInventoryNoProductCodeByMachine?pageSize=50000", "non_cpe"),
            ("/api/Machines/BrowserExtensionsInventoryByMachine?pageSize=50000", "browser_extension"),
        ):
            try:
                rows = client.paged(path, part="software", max_records=int(connector_config.get("max_software_rows") or 2_000_000), max_pages=40, top_param="pageSize")
                read_any = True
                _software_rows_to_ai(rows, source, found, products)
            except DefenderEndpointError as exc:
                errors.append(exc)
        if read_any:
            out.parts["software"] = "ok"
            for exc in errors:
                if not exc.permission_missing:
                    out.warnings.append(exc.message)
            ai_items = []
            for entry in sorted(found.values(), key=lambda row: (row["app"], row["device_name"])):
                item = _ai_item(entry)
                ai_items.append(item)
                out.discovery.append(_discovery_payload(entry, item))
            out.items.extend(ai_items)
            counts["ai_app"] = len(ai_items)
            per_app: dict[str, int] = {}
            for entry in found.values():
                per_app[entry["app"]] = per_app.get(entry["app"], 0) + 1
            out.summaries["software"] = {"ai_apps": dict(sorted(per_app.items(), key=lambda kv: -kv[1])[:30]), "installations": len(ai_items)}
            out.state["ai_products"] = [[vendor, name, key] for (vendor, name), key in sorted(products.items())][:50]
        elif errors:
            fail("software", errors[0])

    # Vulnerabilities in those AI applications ---------------------------------------------------------------------
    if not inventory_due:
        out.parts["vulnerabilities"] = "not_due"
    elif not granted("vulnerabilities"):
        out.parts["vulnerabilities"] = "failed"
        missing.append(PERMISSIONS["vulnerabilities"][0])
    elif out.parts.get("software") != "ok":
        out.parts["vulnerabilities"] = "skipped"
    else:
        cves: dict[tuple[str, str, str], dict[str, Any]] = {}
        try:
            for vendor, name in list(products)[:25]:
                odata = quote(f"productVendor eq {_odata_text(vendor)} and productName eq {_odata_text(name)}", safe="'")
                rows = client.paged(f"/api/vulnerabilities/machinesVulnerabilities?$filter={odata}", part="vulnerabilities", max_records=20000, page_size=10000)
                for row in rows:
                    cve = str(row.get("cveId") or "")
                    if not cve:
                        continue
                    entry = cves.setdefault(
                        (cve, vendor, name),
                        {"cve": cve, "vendor": vendor, "product": name, "app": products[(vendor, name)], "severity": str(row.get("severity") or "").lower(), "machines": set(), "versions": set(), "fixing_kb": row.get("fixingKbId")},
                    )
                    if row.get("machineId"):
                        entry["machines"].add(str(row["machineId"]))
                    if row.get("productVersion"):
                        entry["versions"].add(str(row["productVersion"]))
            out.parts["vulnerabilities"] = "ok"
            labels = {row.key: row.label for row in ENDPOINT_AI_SOFTWARE}
            for entry in sorted(cves.values(), key=lambda e: (-len(e["machines"]), e["cve"])):
                app_label = labels.get(entry["app"], entry["product"])
                out.items.append(
                    {
                        "item_type": "vulnerability",
                        "external_id": f"{entry['cve']}:{entry['vendor']}:{entry['product']}"[:255],
                        "title": f"{entry['cve']} in {app_label} on {len(entry['machines'])} device{'s' if len(entry['machines']) != 1 else ''}",
                        "severity": entry["severity"] if entry["severity"] in {"critical", "high", "medium", "low"} else "",
                        "status": "open",
                        "category": app_label,
                        "url": f"https://security.microsoft.com/vulnerabilities/vulnerability/{entry['cve']}/overview",
                        "observed_at": _iso(now),
                        "details": {
                            "cve": entry["cve"],
                            "app": app_label,
                            "vendor": entry["vendor"],
                            "product": entry["product"],
                            "severity": entry["severity"],
                            "machine_count": len(entry["machines"]),
                            "versions": sorted(entry["versions"])[:10],
                            "fixing_kb": entry["fixing_kb"],
                        },
                    }
                )
            counts["vulnerability"] = len(cves)
            out.summaries["vulnerabilities"] = {"cves": len(cves), "critical_or_high": sum(1 for e in cves.values() if e["severity"] in {"critical", "high"})}
        except DefenderEndpointError as exc:
            fail("vulnerabilities", exc)

    # Endpoint alerts (incremental) --------------------------------------------------------------------------------
    if not granted("alerts"):
        out.parts["alerts"] = "failed"
        missing.append(PERMISSIONS["alerts"][0])
    else:
        since = _parse_time(state.get("alerts_since")) or (now - timedelta(days=FIRST_ALERTS_LOOKBACK_DAYS))
        try:
            rows = client.paged(f"/api/alerts?$filter=lastUpdateTime+ge+{_iso(since)}&$top=1000", part="alerts", max_records=int(connector_config.get("max_alerts") or 5000), page_size=1000)
            alert_items = [_alert_item(row) for row in rows if row.get("id")]
            out.items.extend(alert_items)
            counts["endpoint_alert"] = len(alert_items)
            out.parts["alerts"] = "ok"
            # The next pull asks from an hour before this one (alerts updated late are not missed; repeats update in
            # place), never from earlier than this one asked.
            out.state["alerts_since"] = _iso(max(since, now - ALERTS_OVERLAP))
            out.summaries["alerts"] = {
                "since": _iso(since),
                "updated_alerts": len(alert_items),
                "high": sum(1 for item in alert_items if item["severity"] == "high"),
            }
        except DefenderEndpointError as exc:
            fail("alerts", exc)

    # Advanced hunting: AI domains reached from endpoints in the last 24 hours --------------------------------------
    graph_roles = token_roles(str((graph_headers or {}).get("Authorization") or "").removeprefix("Bearer ")) if graph_headers else None
    use_graph = bool(graph_headers) and graph_roles is not None and any(role in graph_roles for role in GRAPH_HUNTING_PERMISSIONS)
    if not _due(state, "hunting_at", hunting_minutes, now):
        out.parts["hunting"] = "not_due"
    elif not use_graph and not granted("hunting"):
        out.parts["hunting"] = "skipped"
        out.summaries["hunting"] = {"skipped": "Neither AdvancedQuery.Read.All (WindowsDefenderATP) nor ThreatHunting.Read.All (Microsoft Graph) is granted."}
    else:
        try:
            domains = hunting_domains()
            rows = client.run_hunting(hunting_query(domains), graph_headers=graph_headers if use_graph else None)
            out.parts["hunting"] = "ok"
            out.state["hunting_at"] = _iso(now)
            traffic = _hunting_items(rows, now)
            out.items.extend(item for item, _ in traffic)
            out.discovery.extend(payload for _, payload in traffic)
            counts["ai_traffic"] = len(traffic)
            out.summaries["hunting"] = {"rows": len(rows), "domains_checked": len(domains), "via": "Microsoft Graph runHuntingQuery" if use_graph else "Defender for Endpoint advanced hunting"}
        except DefenderEndpointError as exc:
            out.parts["hunting"] = "failed"
            if exc.licence:
                fail("hunting", exc)
            elif exc.permission_missing:
                out.parts["hunting"] = "skipped"
                out.summaries["hunting"] = {"skipped": exc.message}
            else:
                out.warnings.append(exc.message)

    if missing:
        unique = list(dict.fromkeys(missing))
        out.warnings.insert(0, f"Defender for Endpoint: Missing {', '.join(unique)} ({PERMISSION_WHERE if len(unique) == 1 else 'WindowsDefenderATP application permissions, admin consent'}).")

    if inventory_due and any(out.parts.get(part) == "ok" for part in ("devices", "software")):
        out.state["inventory_at"] = _iso(now)
    # Counts of the parts not read this time stay on the card, from the pull that last read them.
    for part, kinds in (("devices", ("device",)), ("software", ("ai_app",)), ("vulnerabilities", ("vulnerability",)), ("hunting", ("ai_traffic",))):
        for kind in kinds:
            if out.parts.get(part) == "not_due" and kind in last_counts:
                out.carried_counts[kind] = int(last_counts[kind])
    out.state["last_counts"] = {**{k: v for k, v in last_counts.items() if k != "endpoint_alert"}, **counts}
    out.state["calls"] = client.calls
    return out


def _hunting_items(rows: list[dict[str, Any]], now: datetime) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    from app.services.shadow_ai.provider_catalog import match_domain

    out: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for row in rows[:MAX_HUNTING_ROWS]:
        lowered = {str(k).lower(): v for k, v in row.items()}
        remote = str(lowered.get("remoteurl") or "").strip()
        if not remote:
            continue
        host = remote.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        matched = match_domain(host) or {}
        device = str(lowered.get("devicename") or lowered.get("deviceid") or "")
        user = str(lowered.get("user") or lowered.get("initiatingprocessaccountupn") or "")
        process = str(lowered.get("process") or lowered.get("initiatingprocessfilename") or "")
        tool = str(matched.get("tool_name") or matched.get("provider") or host)
        external = hashlib.sha256(f"{lowered.get('deviceid')}|{user}|{host}".encode()).hexdigest()[:40]
        try:
            connections = int(lowered.get("connections") or 0)
        except (TypeError, ValueError):
            connections = 0
        item = {
            "item_type": "ai_traffic",
            "external_id": f"traffic:{external}",
            "title": f"{tool}: {host} from {device}{' by ' + user if user else ''}"[:500],
            "severity": "",
            "status": f"{connections} connections" if connections else "",
            "category": str(matched.get("category") or "ai_domain"),
            "url": "",
            "observed_at": str(lowered.get("lastseen") or _iso(now)),
            "details": {"domain": host, "tool": tool, "device_id": lowered.get("deviceid"), "device_name": device, "user": user or None, "process": process or None, "connections": connections, "window": "last 24 hours"},
        }
        payload = {
            "_item": (item["item_type"], item["external_id"]),
            "source_surface": "endpoint",
            "source_event_id": f"mde:{item['external_id']}",
            "destination_domain": host,
            "tool_name": matched.get("tool_name") or None,
            "process_name": process or None,
            "host_id": device,
            "user_id": user or None,
            "severity": "medium",
            "timestamp": str(lowered.get("lastseen") or "") or None,
            "correlation_id": f"mde-{external[:24]}",
            "discovery_source": "microsoft_defender_for_endpoint",
        }
        out.append((item, payload))
    return out


def test_steps(client: DefenderEndpointClient, *, graph_headers: dict[str, str] | None) -> list[dict[str, Any]]:
    """Test connection: one step per permission, each passed, failed or skipped with the reason. Small reads only."""

    steps: list[dict[str, Any]] = []
    try:
        roles = client.roles()
        granted_text = ", ".join(sorted(roles)) if roles else ("none" if roles is not None else "not readable from the token")
        steps.append({"step": "Defender for Endpoint sign-in", "ok": True, "message": f"Signed in at {client.api_url} (scope {TOKEN_SCOPE}). Permissions in the token: {granted_text}."})
    except DefenderEndpointError as exc:
        return [{"step": "Defender for Endpoint sign-in", "ok": False, "message": exc.message}]
    except Exception as exc:  # noqa: BLE001
        from app.services.integration_connector_service import PROVIDERS, explain_connector_error

        return [{"step": "Defender for Endpoint sign-in", "ok": False, "message": explain_connector_error(PROVIDERS.get("microsoft_defender"), exc)}]

    def granted(part: str) -> bool:
        return roles is None or any(role in roles for role in PERMISSIONS[part])

    checks = (
        ("devices", "Machine.Read.All: devices", "/api/machines?$top=1"),
        ("software", "Software.Read.All: software inventory", "/api/machines/SoftwareInventoryByMachine?pageSize=1&$top=1"),
        ("vulnerabilities", "Vulnerability.Read.All: vulnerabilities", "/api/vulnerabilities/machinesVulnerabilities?$top=1"),
        ("alerts", "Alert.Read.All: endpoint alerts", "/api/alerts?$top=1"),
    )
    for part, label, path in checks:
        if not granted(part):
            steps.append({"step": label, "ok": False, "message": missing_permission_text(part) + "."})
            continue
        try:
            client.get(path, part=part)
            steps.append({"step": label, "ok": True, "message": f"Read {path.split('?')[0]}."})
        except DefenderEndpointError as exc:
            if part == "devices" and exc.status == 404:
                steps.append({"step": label, "ok": True, "message": exc.message})
            else:
                steps.append({"step": label, "ok": False, "message": exc.message})
    graph_roles = token_roles(str((graph_headers or {}).get("Authorization") or "").removeprefix("Bearer ")) if graph_headers else None
    use_graph = bool(graph_headers) and graph_roles is not None and any(role in graph_roles for role in GRAPH_HUNTING_PERMISSIONS)
    label = "AdvancedQuery.Read.All: advanced hunting (optional)"
    if not use_graph and not granted("hunting"):
        steps.append({"step": label, "ok": True, "skipped": True, "message": "Skipped: neither AdvancedQuery.Read.All (WindowsDefenderATP) nor ThreatHunting.Read.All (Microsoft Graph) is granted; AI traffic from endpoints is not read. Not available with Defender for Business."})
        return steps
    try:
        client.run_hunting("DeviceNetworkEvents | where Timestamp > ago(1h) | take 1 | project Timestamp", graph_headers=graph_headers if use_graph else None)
        via = "Microsoft Graph runHuntingQuery (ThreatHunting.Read.All)" if use_graph else "Defender for Endpoint advanced hunting (AdvancedQuery.Read.All)"
        steps.append({"step": label, "ok": True, "message": f"Ran a one-row query through {via}."})
    except DefenderEndpointError as exc:
        if exc.permission_missing:
            steps.append({"step": label, "ok": True, "skipped": True, "message": f"Skipped: {exc.message}"})
        else:
            steps.append({"step": label, "ok": False, "message": exc.message})
    return steps
