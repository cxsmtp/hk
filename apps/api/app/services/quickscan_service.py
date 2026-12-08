"""The 15-minute AI Exposure QuickScan (Console → QuickScan; routes in app/api/routers/quickscan.py, the worker task in
app/jobs/quickscan_jobs.py, tables in migration 0108).

An owner or admin clicks Run; within minutes (seconds on demo data) the tenant gets a scored report of its AI exposure,
built only from what Hawk AI already holds or pulls from the sources the tenant connected:

=====================  =========================================================================================
Check                  Evidence source
=====================  =========================================================================================
browser.coverage       extension heartbeats (monitoring signal ``browser.extension_health_status``) against the
                       device inventory (deployment endpoints, enrolled endpoint identities)
browser.heartbeat      the same heartbeats: stale, unhealthy or tampered extensions
data.sensitive         sensitive-data markers on browser telemetry (``input_signal_types``) and on recorded AI
                       actions (``prompt_payloads.sensitive_entities``): categories and counts only
policy.posture         the active policy version and the tenant's detection settings (the compliance controls)
shadow.apps            discovered AI applications and shadow AI entities, with the decision taken on each
shadow.apis            calls to LLM API hosts seen by network, DNS, proxy, endpoint or gateway sources; AI API
                       keys reported by secret-scanning sources (fingerprint and location only)
agent.mcp              MCP tool fingerprints seen by the MCP gateway
agent.github           the GitHub repository boundary: AI connections and app/bot grants
agent.oauth            OAuth apps and their scopes from the identity connectors (Microsoft 365 / Entra ID, Google)
agent.connectors       the browser extension's AI connector consents (``browser.ai_connector_connect_attempt``): an
                       employee connecting Google Drive, Gmail, OneDrive / SharePoint, ... to an AI assistant
compliance.mapping     the framework packs (app/services/compliance_packs): which requirements the open findings
                       touch (UAE DESC ISR and PDPL, India DPDP first)
=====================  =========================================================================================

Honesty rules:

- every check names its evidence source; a check whose source is not connected is ``not_checked`` with what to
  connect, never a pass, and it does not count in the score;
- nothing in a run, a report or a fix holds the content of a prompt, a file or a secret: only categories, counts,
  names of apps, hosts and devices, and for a leaked key its fingerprint and location.

Score (``score_checks``): each check that ran earns 100 for pass, 50 for warn and 0 for fail, weighted by its own
``weight`` (CHECKS). A pillar's score is the weighted mean of its checks that ran; the overall score is the mean of
the pillars that have a score, weighted by PILLARS (Browser guardrails 35, Shadow AI 35, Agent access 30). A pillar
none of whose checks ran has no score, and the run says how much of the scan ran (``coverage``).

"Fix now" applies a real control through the existing services: a dry run (``preview_fix``, which for a fix that
changes something stores a ``quickscan_fix_previews`` row and answers its ``previewId``), then ``apply_fix`` with
``confirm=true`` and that preview id (good for 15 minutes and for one use), then an audit entry
(``quickscan.fix.applied``) and a ``quickscan_fixes`` row naming the run and the check it came from. The preview's
lines are plain language for the person confirming: no internal field or setting names.

- ``approve_app`` / ``warn_app`` / ``block_app``: the app's decision on its one discovery record, the same decision as
  Approve, Keep monitoring and Block on the Discovery page (discovery_service.promote_discovery_application,
  ``monitoring``, discovery_service.block_discovery_application), which the browser extension's policy sync turns into
  allowed, warn or blocked sites;
- ``enforce_dlp``: turns the category's detection on (detection settings) and adds a guardian to a new version of the
  active policy (block or redact on a match), which the gateways and the extension's sync apply;
- ``enable_baseline_policy``: an active baseline policy pack (the default guardians) when the tenant has none;
- ``show_deploy``, ``open_revoke``, ``route_via_gateway``, ``rotate_key``: guidance and a link into the existing flow
  (nothing is changed by Hawk AI).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import logging
import re
import uuid
from copy import deepcopy
from typing import Any, Callable, Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.quickscan import QuickScanFix, QuickScanFixPreview, QuickScanRun
from app.services.discovery_service import INTERNAL_TOOL_KEYS

logger = logging.getLogger(__name__)

WINDOW_DAYS = 30
STALE_HOURS = 24
MAX_SIGNALS = 20_000
MAX_ITEMS = 50

STATUSES = ("pass", "warn", "fail", "not_checked")
SEVERITIES = ("critical", "high", "medium", "low")
#: Points a check earns by status (not_checked earns nothing and is left out of the score).
STATUS_POINTS = {"pass": 100, "warn": 50, "fail": 0}
#: Pillars and their weight in the overall score.
PILLARS: dict[str, dict[str, Any]] = {
    "browser": {"label": "Browser guardrails", "weight": 35},
    "shadow": {"label": "Shadow AI", "weight": 35},
    "agent": {"label": "Agent access", "weight": 30},
}

#: Every check: its pillar (None: informational, not scored), title, weight in its pillar and evidence source.
CHECKS: dict[str, dict[str, Any]] = {
    "browser.coverage": {"pillar": "browser", "title": "Browser guardrail coverage", "weight": 3, "source": "Browser extension heartbeats and the device inventory"},
    "browser.heartbeat": {"pillar": "browser", "title": "Stale or tampered browser extensions", "weight": 2, "source": "Browser extension heartbeats"},
    "data.sensitive": {"pillar": "browser", "title": "Sensitive data sent to AI", "weight": 3, "source": "Browser extension and LLM gateway data checks"},
    "policy.posture": {"pillar": "browser", "title": "Policy posture", "weight": 2, "source": "Active policy and detection settings"},
    "shadow.apps": {"pillar": "shadow", "title": "Shadow AI apps", "weight": 3, "source": "AI discovery (browser extension, connectors, gateways)"},
    "shadow.apis": {"pillar": "shadow", "title": "Shadow AI APIs and keys", "weight": 2, "source": "Network, DNS, proxy, endpoint and gateway signals; secret scanning"},
    "agent.mcp": {"pillar": "agent", "title": "MCP servers and tools", "weight": 2, "source": "MCP gateway tool fingerprints"},
    "agent.github": {"pillar": "agent", "title": "GitHub access for AI agents", "weight": 2, "source": "GitHub repository boundary"},
    "agent.oauth": {"pillar": "agent", "title": "OAuth grants to AI apps", "weight": 2, "source": "Identity connectors (Microsoft 365 / Entra ID, Google Workspace)"},
    "agent.connectors": {"pillar": "agent", "title": "Company data connected to AI assistants", "weight": 2, "source": "Browser extension: AI connector consents (Connect Google Drive, Gmail, OneDrive, ...)"},
    "compliance.mapping": {"pillar": None, "title": "Compliance mapping", "weight": 0, "source": "Framework packs (Settings → Compliance)"},
}

#: Hosts of LLM APIs (shadow.apis). Kept here, apart from the provider catalog, so the scan recognises them whatever
#: the catalog holds. A leading "*." matches any subdomain; "{region}" any single label.
LLM_API_HOSTS: tuple[tuple[str, str], ...] = (
    ("api.openai.com", "OpenAI"),
    ("*.openai.azure.com", "Azure OpenAI"),
    ("*.cognitiveservices.azure.com", "Azure AI"),
    ("*.services.ai.azure.com", "Azure AI Foundry"),
    ("api.anthropic.com", "Anthropic"),
    ("generativelanguage.googleapis.com", "Google Gemini"),
    ("aiplatform.googleapis.com", "Google Vertex AI"),
    ("*-aiplatform.googleapis.com", "Google Vertex AI"),
    ("bedrock-runtime.{region}.amazonaws.com", "Amazon Bedrock"),
    ("bedrock.{region}.amazonaws.com", "Amazon Bedrock"),
    ("api.mistral.ai", "Mistral"),
    ("api.cohere.com", "Cohere"),
    ("api.cohere.ai", "Cohere"),
    ("api.groq.com", "Groq"),
    ("api.deepseek.com", "DeepSeek"),
    ("openrouter.ai", "OpenRouter"),
    ("api.together.xyz", "Together AI"),
    ("api.together.ai", "Together AI"),
    ("api.fireworks.ai", "Fireworks AI"),
    ("api.perplexity.ai", "Perplexity"),
    ("api.x.ai", "xAI"),
    ("api.replicate.com", "Replicate"),
    ("api-inference.huggingface.co", "Hugging Face"),
    ("router.huggingface.co", "Hugging Face"),
    ("api.ai21.com", "AI21"),
    ("api.voyageai.com", "Voyage AI"),
)

#: Categories whose leak is serious on its own (data.sensitive fails, rather than warns, while one is uncontrolled).
HIGH_RISK_CATEGORIES = frozenset({
    "credit_card", "api_key", "private_key", "credential", "iban", "bank_account", "us_ssn", "uk_nino", "passport",
    "emirates_id", "exact_data_match",
})
#: Patterns the enforce_dlp guardian carries for a category (the browser extension matches them locally; the gateways
#: also run the full detector). Categories without one are enforced by the detector alone.
DLP_PATTERNS: dict[str, str] = {
    "credit_card": r"\b(?:\d[ -]?){13,19}\b",
    "api_key": r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36})\b",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "credential": r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+",
    "email": r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    "us_ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "iban": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    "emirates_id": r"\b784-?\d{4}-?\d{7}-?\d\b",
}
CATEGORY_LABELS = {
    "credit_card": "Payment card numbers", "api_key": "API keys", "private_key": "Private keys", "credential": "Passwords and credentials",
    "email": "Email addresses", "phone": "Phone numbers", "person": "Names", "address": "Addresses", "iban": "IBANs",
    "bank_account": "Bank accounts", "us_ssn": "US social security numbers", "uk_nino": "UK national insurance numbers",
    "passport": "Passport numbers", "emirates_id": "Emirates IDs", "date_of_birth": "Dates of birth", "organization": "Organisation names",
    "ip_address": "IP addresses", "exact_data_match": "Exact data match (your records)", "source_code": "Source code",
}
#: Discovery records named after Hawk AI's own plumbing, not an AI app (discovery_service.INTERNAL_TOOL_KEYS): never
#: counted or offered as shadow AI.
SYSTEM_TOOL_KEYS = INTERNAL_TOOL_KEYS
#: Identity connectors that report OAuth grants (agent.oauth).
IDENTITY_PROVIDERS = frozenset({"entra_id", "azure_ad", "microsoft_365", "microsoft_graph", "office365", "o365", "google_workspace", "okta"})
#: Connectors that see network, DNS, proxy or endpoint traffic (shadow.apis).
NETWORK_PROVIDER_MARKERS = ("zscaler", "netskope", "palo", "prisma", "cloudflare", "umbrella", "cisco", "infoblox", "dns", "proxy", "squid", "swg", "firewall", "fortinet", "crowdstrike", "defender", "sentinelone", "endpoint", "network")
NETWORK_SURFACES = ("dns", "proxy", "endpoint", "gateway", "connector", "monitoring")
NETWORK_SIGNAL_PREFIXES = ("network.", "dns.", "proxy.", "endpoint.", "firewall.", "swg.", "llm_gateway.", "gateway.")
SECRET_SIGNAL_MARKERS = ("secret_scanning", "secret.detected", "secret_detected", "secret_leak", "leaked_secret")
AI_KEY_MARKERS = ("openai", "anthropic", "claude", "gemini", "google_ai", "googleai", "vertex", "azure_openai", "mistral", "cohere", "groq", "deepseek", "openrouter", "huggingface", "hugging_face", "replicate", "together", "perplexity", "xai", "bedrock")
AI_APP_MARKERS = ("openai", "chatgpt", "gpt", "claude", "anthropic", "gemini", "bard", "copilot", "perplexity", "otter", "fireflies", "read.ai", "tl;dv", "tldv", "fathom", "jasper", "writer", "grammarly", "notion ai", "mistral", "cohere", "deepseek", "midjourney", "character.ai", "poe", "you.com", "huggingface", "replit", "cursor", "codeium", "tabnine", " ai", "ai ", ".ai", "llm", "gpt")
#: Discovery decisions that count as a control on an app (the extension's sync: approved, blocked, or warned).
CONTROLLED_APP_STATUSES = frozenset({"approved", "blocked", "monitoring", "sanctioned", "promoted", "registered"})
HIGH_TIERS = frozenset({"HIGH", "CRITICAL", "RESTRICTED", "PROHIBITED"})
#: Compliance controls (app/services/compliance_packs/controls.py) each check's finding speaks to.
CHECK_CONTROLS: dict[str, tuple[str, ...]] = {
    "browser.coverage": ("ai.gateway_in_use",),
    "browser.heartbeat": ("ai.gateway_in_use",),
    "data.sensitive": ("dlp.payment_cards", "dlp.personal_data", "dlp.secrets", "ai.local_detection"),
    "policy.posture": ("ai.local_detection", "injection.detection"),
    "shadow.apps": ("ai.discovery", "ai.inventory"),
    "shadow.apis": ("ai.discovery", "ai.gateway_in_use", "dlp.secrets"),
    "agent.mcp": ("ai.mcp_tool_scan",),
    "agent.github": ("access.roles",),
    "agent.oauth": ("access.roles",),
    "agent.connectors": ("access.roles", "ai.discovery"),
}
#: Packs listed first in the compliance mapping (the customer's own jurisdictions), then the rest in pack order.
FEATURED_PACKS = ("desc-isr", "uae-pdpl", "dpdp-india")

#: Actions of "Fix now": which check they belong to, whether they change anything, and the permission the change needs.
FIX_ACTIONS: dict[str, dict[str, Any]] = {
    "approve_app": {"checks": ("shadow.apps",), "mutates": True, "permission": "discovery.manage", "label": "Approve this app"},
    "block_app": {"checks": ("shadow.apps",), "mutates": True, "permission": "discovery.manage", "label": "Block this app"},
    "warn_app": {"checks": ("shadow.apps",), "mutates": True, "permission": "discovery.manage", "label": "Warn on this app"},
    "enforce_dlp": {"checks": ("data.sensitive",), "mutates": True, "permission": "policies.manage", "label": "Enforce a data policy"},
    "enable_baseline_policy": {"checks": ("policy.posture",), "mutates": True, "permission": "policies.manage", "label": "Turn on the baseline policy"},
    "show_deploy": {"checks": ("browser.coverage", "browser.heartbeat"), "mutates": False, "permission": None, "label": "Deploy the extension"},
    "open_revoke": {"checks": ("agent.mcp", "agent.github", "agent.oauth", "agent.connectors"), "mutates": False, "permission": None, "label": "Review and revoke"},
    "route_via_gateway": {"checks": ("shadow.apis",), "mutates": False, "permission": None, "label": "Route through the LLM gateway"},
    "rotate_key": {"checks": ("shadow.apis",), "mutates": False, "permission": None, "label": "Rotate the key"},
}
DLP_MODES = ("block", "redact")
BASELINE_PACK_NAME = "AI exposure baseline (QuickScan)"
#: How long a fix's preview may be applied, and it may be applied once.
PREVIEW_VALID_MINUTES = 15
APP_ACTIONS = ("approve_app", "warn_app", "block_app")

_TOKEN = re.compile(r"[^a-z0-9_:\-\.]")


class QuickScanError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# ---- Small helpers ---------------------------------------------------------------------------------------------------


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc(value: Any) -> dt.datetime | None:
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, dt.datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def _iso(value: Any) -> str | None:
    moment = _utc(value)
    return moment.isoformat().replace("+00:00", "Z") if moment else None


def _token(value: Any, limit: int = 48) -> str:
    """A short, safe identifier (a category, a status): lower case letters, digits and _:-. only."""

    return _TOKEN.sub("", str(value or "").strip().lower())[:limit]


def _name(value: Any, limit: int = 120) -> str:
    """A display name (an app, a host, a device): one line, bounded."""

    text = " ".join(str(value or "").split())
    return text[:limit]


def _payload(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("@")[-1]
    if text.startswith("[") or text.count(":") > 1:
        return ""
    return text.split(":", 1)[0].strip(".")[:253]


def match_llm_api_host(host: str) -> str | None:
    """The provider of an LLM API host, or None."""

    host = _host(host)
    if not host:
        return None
    for pattern, provider in LLM_API_HOSTS:
        if "{region}" in pattern:
            regex = "^" + re.escape(pattern).replace(re.escape("{region}"), r"[a-z0-9-]+") + "$"
            if re.match(regex, host):
                return provider
        elif pattern.startswith("*."):
            suffix = pattern[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                return provider
        elif pattern.startswith("*-"):
            if host.endswith(pattern[1:]):
                return provider
        elif host == pattern:
            return provider
    return None


def _check(check_id: str, status: str, severity: str, summary: str, *, evidence: dict[str, Any] | None = None,
           items: list[dict[str, Any]] | None = None, remediation: dict[str, str] | None = None,
           connect: dict[str, str] | None = None, fixes: list[dict[str, Any]] | None = None, source_connected: bool = True) -> dict[str, Any]:
    meta = CHECKS[check_id]
    assert status in STATUSES and severity in SEVERITIES
    return {
        "id": check_id,
        "pillar": meta["pillar"],
        "title": meta["title"],
        "weight": meta["weight"],
        "status": status,
        "severity": severity,
        "summary": summary,
        "source": {"label": meta["source"], "connected": source_connected},
        "evidence": evidence or {},
        "items": (items or [])[:MAX_ITEMS],
        "remediation": remediation or {},
        "connect": connect if status == "not_checked" else None,
        "fixes": fixes or [],
    }


def _not_checked(check_id: str, severity: str, connect_label: str, href: str, why: str) -> dict[str, Any]:
    return _check(
        check_id, "not_checked", severity, f"Not checked — {connect_label}. {why}",
        connect={"label": connect_label, "href": href}, source_connected=False,
    )


# ---- What the checks read --------------------------------------------------------------------------------------------


class ScanContext:
    """The readings shared by the checks of one run (each read once)."""

    def __init__(self, db: Session, tenant_id: str, *, now: dt.datetime | None = None) -> None:
        self.db = db
        self.tenant_id = tenant_id
        self.now = now or _now()
        self.since = self.now - dt.timedelta(days=WINDOW_DAYS)
        self._cache: dict[str, Any] = {}

    def _once(self, key: str, read: Callable[[], Any]) -> Any:
        if key not in self._cache:
            try:
                self._cache[key] = read()
            except Exception as exc:  # noqa: BLE001 - a table a deployment does not have yet reads as empty
                logger.warning("QuickScan could not read %s: %s", key, type(exc).__name__)
                self._cache[key] = None
        return self._cache[key]

    def monitoring_signals(self, *, prefix: str | None = None, exact: str | None = None, contains: Iterable[str] = ()) -> list[tuple[str, dict[str, Any], dt.datetime | None, str]]:
        """(signal_type, payload, created_at, severity) of this tenant's monitoring signals in the window."""

        from app.db.models.monitoring import MonitoringSignal

        query = select(MonitoringSignal.signal_type, MonitoringSignal.payload, MonitoringSignal.created_at, MonitoringSignal.severity).where(
            MonitoringSignal.tenant_id == self.tenant_id, MonitoringSignal.created_at >= self.since
        )
        if exact:
            query = query.where(MonitoringSignal.signal_type == exact)
        elif prefix:
            query = query.where(MonitoringSignal.signal_type.startswith(prefix))
        markers = tuple(contains)
        if markers:
            from sqlalchemy import or_

            query = query.where(or_(*(MonitoringSignal.signal_type.contains(m) for m in markers)))
        rows = self.db.execute(query.order_by(MonitoringSignal.created_at.desc()).limit(MAX_SIGNALS)).all()
        return [(str(r[0] or ""), _payload(r[1]), _utc(r[2]), str(r[3] or "")) for r in rows]

    @property
    def browser_signals(self) -> list[tuple[str, dict[str, Any], dt.datetime | None, str]]:
        return self._once("browser", lambda: self.monitoring_signals(prefix="browser.")) or []

    @property
    def heartbeats(self) -> list[tuple[str, dict[str, Any], dt.datetime | None, str]]:
        return [row for row in self.browser_signals if row[0] == "browser.extension_health_status"]

    @property
    def connectors(self) -> list[Any]:
        from app.db.models.monitoring import Connector

        return self._once("connectors", lambda: list(self.db.scalars(select(Connector).where(Connector.tenant_id == self.tenant_id)).all())) or []

    def connectors_where(self, test: Callable[[str], bool]) -> list[Any]:
        out = []
        for row in self.connectors:
            if not row.enabled:
                continue
            keys = f"{row.provider_key or ''} {row.connector_type or ''}".lower()
            if test(keys):
                out.append(row)
        return out

    @property
    def profile(self) -> Any:
        def read() -> Any:
            from app.services.detection.profile import load_profile

            return load_profile(self.db, self.tenant_id)

        return self._once("profile", read)

    @property
    def active_version(self) -> Any:
        return self._once("active_version", lambda: latest_active_policy_version(self.db, self.tenant_id))

    @property
    def evaluator(self) -> Any:
        def read() -> Any:
            from app.services.compliance_packs import controls as registry

            return registry.Evaluator(registry.Context(self.db, self.tenant_id, now=self.now))

        return self._once("evaluator", read)

    def count(self, model: Any, *conditions: Any) -> int:
        return int(self.db.scalar(select(func.count()).select_from(model).where(model.tenant_id == self.tenant_id, *conditions)) or 0)


def latest_active_policy_version(db: Session, tenant_id: str) -> Any:
    """The newest version of an active policy pack: the one the browser extension's policy sync applies."""

    from app.db.models.policy import PolicyPack, PolicyVersion

    rows = db.scalars(
        select(PolicyVersion)
        .join(PolicyPack, PolicyVersion.pack_id == PolicyPack.id)
        .where(PolicyVersion.tenant_id == tenant_id, PolicyPack.tenant_id == tenant_id, PolicyPack.status == "active")
        .order_by(PolicyVersion.created_at.desc())
        .limit(20)
    ).all()
    if not rows:
        return None
    return sorted(rows, key=lambda r: ((_utc(r.created_at) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)).timestamp(), str(r.version or ""), str(r.id)), reverse=True)[0]


def _guardians(version: Any) -> list[dict[str, Any]]:
    if version is None or not isinstance(version.guardian_contracts, list):
        return []
    return [g for g in version.guardian_contracts if isinstance(g, dict)]


def dlp_policy_categories(version: Any) -> dict[str, str]:
    """Categories an enabled guardian of the active policy blocks or redacts: {category: decision}."""

    out: dict[str, str] = {}
    for guardian in _guardians(version):
        if guardian.get("enabled") is False:
            continue
        decision = str(_payload(guardian.get("decision")).get("on_fail") or "").strip().lower()
        if decision not in DLP_MODES:
            continue
        for category in guardian.get("categories") or []:
            out[_token(category)] = decision
    return out


# ---- The checks ------------------------------------------------------------------------------------------------------


def _device_key(payload: dict[str, Any]) -> tuple[str, str]:
    return (_name(payload.get("endpoint_id"), 128), _name(payload.get("hostname"), 255))


def _devices(ctx: ScanContext) -> dict[str, Any]:
    """Every device known (inventory and heartbeats) with its latest heartbeat."""

    def read() -> dict[str, Any]:
        from app.db.models.activity_audit import DeploymentEndpoint
        from app.db.models.endpoint_identity import EndpointDeviceIdentity

        devices: dict[str, dict[str, Any]] = {}
        by_host: dict[str, str] = {}
        for endpoint_id, hostname, status in ctx.db.execute(
            select(DeploymentEndpoint.endpoint_id, DeploymentEndpoint.hostname, DeploymentEndpoint.status).where(DeploymentEndpoint.tenant_id == ctx.tenant_id)
        ).all():
            if str(status or "").lower() in {"retired", "removed", "decommissioned"}:
                continue
            key = str(endpoint_id)
            devices[key] = {"device": _name(hostname or endpoint_id), "endpointId": key, "lastHeartbeat": None, "healthy": None, "tamper": False}
            if hostname:
                by_host[str(hostname).lower()] = key
        for endpoint_id, status in ctx.db.execute(
            select(EndpointDeviceIdentity.endpoint_id, EndpointDeviceIdentity.status).where(EndpointDeviceIdentity.tenant_id == ctx.tenant_id)
        ).all():
            if str(status or "").lower() != "active" or str(endpoint_id) in devices:
                continue
            devices[str(endpoint_id)] = {"device": _name(endpoint_id), "endpointId": str(endpoint_id), "lastHeartbeat": None, "healthy": None, "tamper": False}
        inventory = len(devices)
        for _type, payload, created, _sev in ctx.heartbeats:  # newest first
            endpoint_id, hostname = _device_key(payload)
            key = endpoint_id if endpoint_id in devices else by_host.get(hostname.lower()) if hostname else None
            if key is None:
                key = endpoint_id or (f"host:{hostname.lower()}" if hostname else "")
            if not key:
                continue
            device = devices.setdefault(key, {"device": _name(hostname or endpoint_id), "endpointId": endpoint_id or None, "lastHeartbeat": None, "healthy": None, "tamper": False})
            removal = _payload(payload.get("extension_removal_control"))
            if str(removal.get("classification") or "") == "unauthorized_disable_or_removal":
                device["tamper"] = True
            if device["lastHeartbeat"] is None:
                device["lastHeartbeat"] = created
                device["healthy"] = None if payload.get("healthy") is None else bool(payload.get("healthy"))
                device["version"] = _name(payload.get("extension_version"), 32) or None
        return {"devices": devices, "inventory": inventory}

    return ctx._once("devices", read) or {"devices": {}, "inventory": 0}


def _device_state(ctx: ScanContext, device: dict[str, Any]) -> str:
    last = device.get("lastHeartbeat")
    if device.get("tamper"):
        return "tampered"
    if last is None:
        return "missing"
    if ctx.now - last > dt.timedelta(hours=STALE_HOURS):
        return "stale"
    if device.get("healthy") is False:
        return "unhealthy"
    return "active"


def _device_item(ctx: ScanContext, device: dict[str, Any]) -> dict[str, Any]:
    return {"key": device.get("endpointId") or device["device"], "device": device["device"], "state": _device_state(ctx, device), "lastHeartbeat": _iso(device.get("lastHeartbeat")), "version": device.get("version")}


def check_browser_coverage(ctx: ScanContext) -> dict[str, Any]:
    data = _devices(ctx)
    devices = data["devices"]
    if not devices:
        return _not_checked("browser.coverage", "high", "deploy the Hawk AI browser extension", "/deploy", "No device inventory and no extension heartbeat in the last 30 days.")
    states = {key: _device_state(ctx, d) for key, d in devices.items()}
    active = sum(1 for s in states.values() if s == "active")
    total = len(devices)
    pct = round(100.0 * active / total, 1) if total else 0.0
    uncovered = [_device_item(ctx, d) for key, d in devices.items() if states[key] != "active"]
    uncovered.sort(key=lambda i: (i["state"] != "missing", i["device"]))
    status = "pass" if pct >= 95 else "warn" if pct >= 70 else "fail"
    basis = "the device inventory" if data["inventory"] else "devices seen in heartbeats (no device inventory: enrol endpoints for a full count)"
    summary = f"{active} of {total} devices ({pct}%) have an active Hawk AI extension, measured against {basis}."
    fixes = [{"action": "show_deploy", "target": "all", "label": f"Deploy to {len(uncovered)} device(s)"}] if uncovered else []
    return _check(
        "browser.coverage", status, "high", summary,
        evidence={"devices": total, "active": active, "coveragePercent": pct, "uncovered": len(uncovered), "inventoryDevices": data["inventory"]},
        items=uncovered,
        remediation={"text": "Deploy the extension to every managed browser with your MDM or browser policy, and force-install it.", "href": "/deploy", "label": "Deployments"},
        fixes=fixes,
    )


def check_browser_heartbeat(ctx: ScanContext) -> dict[str, Any]:
    if not ctx.heartbeats:
        return _not_checked("browser.heartbeat", "medium", "deploy the Hawk AI browser extension", "/deploy", "No extension heartbeat in the last 30 days.")
    devices = [d for d in _devices(ctx)["devices"].values() if d.get("lastHeartbeat") is not None or d.get("tamper")]
    items = [_device_item(ctx, d) for d in devices]
    bad = [i for i in items if i["state"] in {"stale", "unhealthy", "tampered"}]
    tampered = [i for i in bad if i["state"] == "tampered"]
    share = len(bad) / len(items) if items else 0.0
    status = "fail" if tampered or share > 0.10 else "warn" if bad else "pass"
    severity = "high" if tampered else "medium"
    summary = (
        f"{len(bad)} of {len(items)} reporting extensions are stale (no heartbeat for {STALE_HOURS}h), unhealthy or tampered"
        + (f"; {len(tampered)} disabled or removed without authorisation" if tampered else "") + "."
    ) if bad else f"All {len(items)} reporting extensions sent a healthy heartbeat in the last {STALE_HOURS} hours."
    return _check(
        "browser.heartbeat", status, severity, summary,
        evidence={"reporting": len(items), "stale": sum(1 for i in bad if i["state"] == "stale"), "unhealthy": sum(1 for i in bad if i["state"] == "unhealthy"), "tampered": len(tampered)},
        items=sorted(bad, key=lambda i: (i["state"] != "tampered", i["device"])),
        remediation={"text": "Check the devices below: reinstall or re-enable the extension, and lock it with a managed browser policy so it cannot be removed.", "href": "/deploy", "label": "Deployments"},
        fixes=[{"action": "show_deploy", "target": "stale", "label": f"Fix {len(bad)} device(s)"}] if bad else [],
    )


#: Markers the browser extension's local checks put in ``input_signal_types`` for a sensitive-data hit, besides the
#: ``sensitive_entity:<category>`` / ``sensitive_category:<category>`` form: ``pii:<kind>`` and the secret marker.
_PII_MARKER_CATEGORIES = {"phone": "phone", "email": "email", "card": "credit_card", "credit_card": "credit_card", "iban": "iban", "ssn": "us_ssn"}


def _marker_category(text: str) -> str:
    """The sensitive-data category a telemetry marker names, or "" (markers are categories only, never values)."""

    for prefix in ("sensitive_entity:", "sensitive_category:"):
        if text.startswith(prefix):
            return text[len(prefix):]
    if text.startswith("pii:"):
        kind = text[len("pii:"):].strip().lower()
        return _PII_MARKER_CATEGORIES.get(kind, kind)
    if text == "secret_or_credential_detected":
        return "credential"
    return ""


def _sensitive_hits(ctx: ScanContext) -> tuple[bool, dict[str, dict[str, int]]]:
    """Whether a data-check source has reported, and per category {hits, blocked}. Reads only the category markers."""

    from app.db.models.activity_audit import AIAction, PromptPayload

    hits: dict[str, dict[str, int]] = {}

    def note(category: str, blocked: bool) -> None:
        category = _token(category)
        if not category:
            return
        row = hits.setdefault(category, {"hits": 0, "blocked": 0})
        row["hits"] += 1
        row["blocked"] += 1 if blocked else 0

    telemetry = [row for row in ctx.browser_signals if row[0] != "browser.extension_health_status"]
    for _type, payload, _created, _sev in telemetry:
        markers = payload.get("input_signal_types")
        if not isinstance(markers, list):
            continue
        decision = str(payload.get("action_taken") or "").strip().lower().split(":", 1)[0]
        blocked = decision in {"block", "redact"} or _type in {"browser.prompt_blocked", "browser.policy_blocked"}
        seen_here: set[str] = set()
        for marker in markers:
            category = _marker_category(str(marker or ""))
            if category and category not in seen_here:
                seen_here.add(category)
                note(category, blocked)
    actions = ctx.db.execute(
        select(PromptPayload.sensitive_entities, AIAction.enforcement_action)
        .join(AIAction, AIAction.action_id == PromptPayload.action_id)
        .where(AIAction.tenant_id == ctx.tenant_id, PromptPayload.created_at >= ctx.since)
        .limit(MAX_SIGNALS)
    ).all()
    any_actions = ctx.count(AIAction) > 0
    for entities, enforcement in actions:
        blocked = str(enforcement or "").lower() in {"blocked", "redacted", "block", "redact"}
        seen: set[str] = set()
        for entity in entities or []:
            kind = entity.get("entity_type") if isinstance(entity, dict) else entity
            kind = _token(kind)
            if kind and kind not in seen:
                seen.add(kind)
                note(kind, blocked)
    return bool(telemetry) or any_actions, hits


def _detections(total: int) -> str:
    return f"{total} sensitive-data detection{'' if total == 1 else 's'}"


def check_sensitive_data(ctx: ScanContext) -> dict[str, Any]:
    connected, hits = _sensitive_hits(ctx)
    if not connected:
        return _not_checked("data.sensitive", "critical", "deploy the browser extension or route AI traffic through the LLM gateway", "/deploy", "No AI prompts or browser telemetry reached Hawk AI in the last 30 days.")
    profile = ctx.profile
    covered = dlp_policy_categories(ctx.active_version)
    items = []
    for category, row in sorted(hits.items(), key=lambda kv: (-kv[1]["hits"], kv[0])):
        enabled = True if profile is None else bool(profile.enabled(category))
        policy = covered.get(category)
        by_policy = enabled and policy is not None
        # Stopped every time, but only by the extension's built-in check: no policy makes it the tenant's rule.
        built_in_only = not by_policy and row["blocked"] >= row["hits"]
        items.append({
            "key": category, "category": category, "label": CATEGORY_LABELS.get(category, category.replace("_", " ").capitalize()),
            "hits": row["hits"], "blocked": row["blocked"], "detectionOn": enabled, "policy": policy, "controlled": by_policy,
            "blockedWithoutPolicy": built_in_only, "highRisk": category in HIGH_RISK_CATEGORIES,
        })
    open_items = [i for i in items if not i["controlled"] and not i["blockedWithoutPolicy"]]
    unenforced = [i for i in items if i["blockedWithoutPolicy"]]
    total = sum(i["hits"] for i in items)
    if not items:
        status, summary = "pass", "No sensitive data was detected in AI prompts, files or tool calls in the last 30 days."
    elif open_items:
        status = "fail" if any(i["highRisk"] for i in open_items) else "warn"
        names = ", ".join(i["label"] for i in open_items[:5])
        summary = f"{_detections(total)} in 30 days; {len(open_items)} categor{'y' if len(open_items) == 1 else 'ies'} reached AI without a block or redact policy: {names}."
    elif unenforced:
        status = "warn"
        names = ", ".join(i["label"] for i in unenforced[:5])
        summary = (
            f"{_detections(total)} in 30 days, each stopped by the browser extension's built-in check; "
            f"no policy blocks or redacts {names} yet, so it is not enforced as your rule."
        )
    else:
        status, summary = "pass", f"{_detections(total)} in {len(items)} categor{'y' if len(items) == 1 else 'ies'} in 30 days; every category is now blocked or redacted by policy."
    fixes = [{"action": "enforce_dlp", "target": i["category"], "label": f"Enforce on {i['label']}", "modes": list(DLP_MODES)} for i in [*open_items, *unenforced]]
    return _check(
        "data.sensitive", status, "critical" if status == "fail" else "high", summary,
        evidence={"detections": total, "categories": len(items), "uncontrolled": len(open_items), "blockedWithoutPolicy": len(unenforced), "byCategory": {i["category"]: i["hits"] for i in items}},
        items=items,
        remediation={"text": "Block or redact each category in policy so it never reaches an AI service; content is never stored by this scan.", "href": "/policies", "label": "Policies"},
        fixes=fixes,
    )


def _topic_policy_evidence(ctx: ScanContext) -> dict[str, Any]:
    """Topic policies (app/services/topic_policies): the actions in force and, per category, the prompts the browser
    reported in the window ({hits, blocked}; reason markers ``topic:<id>`` only, never the prompt)."""

    from app.services.topic_policies.service import TOPIC_CATALOGUE_VERSION, effective_actions

    actions = effective_actions(ctx.db, tenant_id=ctx.tenant_id)
    counts = {action: sum(1 for entry in actions.values() if entry["action"] == action) for action in ("block", "warn", "off")}
    matches: dict[str, dict[str, int]] = {}
    for _type, payload, _created, _sev in ctx.browser_signals:
        markers = payload.get("input_signal_types")
        if not isinstance(markers, list):
            continue
        decision = str(payload.get("action_taken") or "").strip().lower().split(":", 1)[0]
        blocked = decision == "block" or _type in {"browser.prompt_blocked", "browser.policy_blocked"}
        for category in sorted({str(m)[len("topic:"):] for m in markers if str(m or "").startswith("topic:")}):
            row = matches.setdefault(category, {"hits": 0, "blocked": 0})
            row["hits"] += 1
            row["blocked"] += 1 if blocked else 0
    return {"version": TOPIC_CATALOGUE_VERSION, "categories": counts, "matches": matches}


def check_policy_posture(ctx: ScanContext) -> dict[str, Any]:
    version = ctx.active_version
    guardians = [g for g in _guardians(version) if g.get("enabled") is not False]
    enforcing = [g for g in guardians if str(_payload(g.get("decision")).get("on_fail") or "").lower() in {"block", "redact", "warn", "hold_for_approval"}]
    evaluator = ctx.evaluator
    dlp = {ref: (evaluator(ref) if evaluator else {"status": "gap", "reason": "not readable"}) for ref in ("dlp.payment_cards", "dlp.personal_data", "dlp.secrets", "injection.detection")}
    dlp_gaps = [ref for ref, r in dlp.items() if r.get("status") == "gap"]
    evidence = {
        "activePolicyVersion": str(version.id) if version is not None else None,
        "guardians": len(guardians), "enforcingGuardians": len(enforcing),
        "detection": {ref: r.get("status") for ref, r in dlp.items()},
    }
    topic_evidence = ctx._once("topic_policies", lambda: _topic_policy_evidence(ctx))
    if topic_evidence is not None:
        evidence["topicPolicies"] = topic_evidence
    fixes: list[dict[str, Any]] = []
    if version is None:
        status, severity = "fail", "high"
        summary = "No active policy: AI use is observed but nothing is blocked or warned."
        fixes.append({"action": "enable_baseline_policy", "target": "baseline", "label": "Turn on the baseline policy"})
    elif not enforcing:
        status, severity = "warn", "high"
        summary = f"The active policy (version {version.version}) only allows: no guardian blocks, redacts or warns."
    elif dlp_gaps:
        status, severity = "warn", "medium"
        summary = f"An active policy blocks or warns ({len(enforcing)} guardians), but detection is off for: " + ", ".join(dlp_gaps) + "."
    else:
        status, severity = "pass", "medium"
        summary = f"An active policy (version {version.version}) blocks or warns with {len(enforcing)} guardians, and card, personal-data, secret and prompt-injection detection are on."
    return _check(
        "policy.posture", status, severity, summary, evidence=evidence,
        remediation={"text": "Keep an active policy with blocking guardians and leave sensitive-data and prompt-injection detection on.", "href": "/policies", "label": "Policies"},
        fixes=fixes,
    )


def _account_type(metadata: dict[str, Any]) -> str:
    for key in ("account_type", "account_kind", "tenant_type"):
        value = str(metadata.get(key) or "").strip().lower()
        if value in {"personal", "consumer", "free"}:
            return "personal"
        if value in {"corporate", "business", "enterprise", "work", "managed"}:
            return "corporate"
    if metadata.get("personal_account") is True:
        return "personal"
    if metadata.get("personal_account") is False:
        return "corporate"
    return "unknown"


def app_domains(name: str, metadata: dict[str, Any] | None = None, extra: Iterable[str] = ()) -> list[str]:
    """Browser domains of an AI app: what its records say, else the provider catalog's for an app of that name."""

    from app.services.provider_catalog import CATALOG

    found: list[str] = []

    def add(value: Any) -> None:
        host = _host(value)
        if host and "." in host and not host.startswith("*") and host not in found:
            found.append(host)

    metadata = metadata or {}
    add(metadata.get("domain"))
    for value in metadata.get("domains") or []:
        add(value)
    for value in extra:
        add(value)
    add(name)
    if not found:
        def norm(value: str) -> str:
            # "DeepSeek Chat", "deepseek-chat" and the discovery key "deepseek_chat" are the same name.
            return re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")

        wanted = norm(name)
        for entry in CATALOG:
            names = {norm(entry.canonical_name), *(norm(a) for a in entry.aliases), *(norm(t) for t in entry.known_tool_names)}
            if wanted in names and entry.provider_type == "saas_ai":
                for domain in entry.known_domains:
                    add(domain.lstrip("*."))
    return found[:5]


def _shadow_apps(ctx: ScanContext) -> dict[str, dict[str, Any]]:
    """One row per AI app seen in the window, keyed like its one discovery record (its catalogue entry: the host
    ``chat.deepseek.com``, the product ``DeepSeek Chat`` and ``deepseek_chat`` are DeepSeek). Host records older
    releases kept beside the catalogue record are merged here (discovery_service.group_discovery_applications) and
    listed in ``alsoApplicationIds``; Hawk AI's own plumbing is left out."""

    from app.db.models.discovery import DiscoveryApplication
    from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
    from app.services.discovery_service import catalog_entry_for_name, discovery_key_for_name, group_discovery_applications
    from app.services.provider_catalog import entry_ai_domains

    apps: dict[str, dict[str, Any]] = {}
    rows = ctx.db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == ctx.tenant_id)).all()
    for group in group_discovery_applications(rows):
        if group.last_seen_at < ctx.since:
            continue
        row = group.primary
        metadata: dict[str, Any] = {}
        for member in reversed(group.members):
            metadata.update(_payload(member.metadata_json))
        entry = catalog_entry_for_name(group.key)
        name = entry.canonical_name if entry is not None else row.tool_name
        domains = list(group.hosts)
        catalog_domains = entry_ai_domains(entry) if entry is not None else []
        for domain in [*app_domains(name, _payload(row.metadata_json)), *catalog_domains]:
            if domain not in domains:
                domains.append(domain)
        vendor = next((m.vendor for m in group.members if str(m.vendor or "").lower() not in {"", "unknown"}), row.vendor)
        tiers = [(m.provisional_risk_tier or "").upper() for m in group.members if m.provisional_risk_tier]
        apps[group.key] = {
            "key": group.key, "name": _name(name), "label": _name(metadata.get("display_name") or name), "vendor": _name(vendor, 64),
            "riskTier": max(tiers, key=lambda t: _TIER_ORDER.get(t, 0)) if tiers else None,
            "decision": group.status, "users": 0, "accountType": _account_type(metadata), "surfaces": [],
            "lastSeen": _iso(group.last_seen_at), "applicationId": row.id, "domains": domains[:8],
        }
        if group.twins:
            apps[group.key]["alsoApplicationIds"] = [twin.id for twin in group.twins]
    entities = ctx.db.scalars(select(ShadowAIEntity).where(ShadowAIEntity.tenant_id == ctx.tenant_id, ShadowAIEntity.last_seen >= ctx.since)).all()
    for entity in entities:
        key = discovery_key_for_name(entity.canonical_name)
        if key in SYSTEM_TOOL_KEYS:
            continue
        metadata = _payload(entity.metadata_json)
        signal_domains = [d for (d,) in ctx.db.execute(
            select(ShadowAISignal.domain).where(ShadowAISignal.tenant_id == ctx.tenant_id, ShadowAISignal.shadow_ai_entity_id == entity.id, ShadowAISignal.domain.is_not(None)).limit(5)
        ).all()]
        app = apps.get(key)
        if app is None:
            decision = str(entity.approved_status or "unknown").lower()
            entry = catalog_entry_for_name(key)
            name = entry.canonical_name if entry is not None else entity.canonical_name
            app = apps[key] = {
                "key": key, "name": _name(name), "label": _name(name if entry is not None else (entity.vendor or entity.canonical_name)), "vendor": _name(entity.vendor or (entry.vendor if entry else None), 64) or None, "riskTier": (entity.provisional_risk_tier or "").upper() or None,
                "decision": "approved" if decision in {"approved", "sanctioned"} else "blocked" if decision == "blocked" else "discovered",
                "users": 0, "accountType": "unknown", "surfaces": [], "lastSeen": _iso(entity.last_seen), "applicationId": None,
                "domains": app_domains(name, metadata, signal_domains),
            }
        else:
            for domain in app_domains(app["name"], metadata, signal_domains):
                if domain not in app["domains"]:
                    app["domains"].append(domain)
        app["users"] = max(app["users"], int(entity.unique_users or 0))
        app["riskTier"] = app["riskTier"] or ((entity.provisional_risk_tier or "").upper() or None)
        if app["accountType"] == "unknown":
            app["accountType"] = _account_type(metadata)
        app["surfaces"] = sorted({*app["surfaces"], *[_token(s, 16) for s in (entity.source_surfaces or []) if _token(s, 16)]})
    return apps


_TIER_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4, "RESTRICTED": 5, "PROHIBITED": 6}


def check_shadow_apps(ctx: ScanContext) -> dict[str, Any]:
    from app.db.models.discovery import DiscoveryApplication
    from app.db.models.shadow_ai import ShadowAIEntity

    apps = _shadow_apps(ctx)
    sources = bool(ctx.browser_signals) or bool(ctx.connectors_where(lambda k: True)) or ctx.count(DiscoveryApplication) > 0 or ctx.count(ShadowAIEntity) > 0
    if not apps and not sources:
        return _not_checked("shadow.apps", "high", "connect a discovery source (browser extension, Microsoft 365, Google Workspace or a gateway)", "/integrations", "Nothing has reported AI use to Hawk AI yet.")
    items = []
    for app in apps.values():
        app["controlled"] = app["decision"] in CONTROLLED_APP_STATUSES
        app["highRisk"] = (app["riskTier"] or "") in HIGH_TIERS or app["accountType"] == "personal"
        items.append(app)
    items.sort(key=lambda a: (a["controlled"], not a["highRisk"], -a["users"], a["name"].lower()))
    uncontrolled = [a for a in items if not a["controlled"]]
    personal = sum(1 for a in items if a["accountType"] == "personal")
    corporate = sum(1 for a in items if a["accountType"] == "corporate")
    tiers: dict[str, int] = {}
    for a in items:
        tiers[a["riskTier"] or "UNRATED"] = tiers.get(a["riskTier"] or "UNRATED", 0) + 1
    if not items:
        status, summary = "pass", "No AI apps were seen in the last 30 days."
    elif not uncontrolled:
        status, summary = "pass", f"{len(items)} AI apps seen in 30 days; each is approved, blocked or warned on."
    else:
        status = "fail" if any(a["highRisk"] for a in uncontrolled) else "warn"
        top = ", ".join(a.get("label") or a["name"] for a in uncontrolled[:5])
        summary = f"{len(items)} AI apps seen in 30 days; {len(uncontrolled)} with no decision (not approved, blocked or warned): {top}."
    fixes = []
    for a in uncontrolled:
        fixes.append({"action": "approve_app", "target": a["key"], "label": f"Approve {a.get('label') or a['name']}"})
        fixes.append({"action": "warn_app", "target": a["key"], "label": f"Warn on {a.get('label') or a['name']}"})
        fixes.append({"action": "block_app", "target": a["key"], "label": f"Block {a.get('label') or a['name']}"})
    return _check(
        "shadow.apps", status, "high", summary,
        evidence={"apps": len(items), "uncontrolled": len(uncontrolled), "personalAccounts": personal, "corporateAccounts": corporate, "byRiskTier": tiers, "topApps": [a["name"] for a in items[:10]]},
        items=items,
        remediation={"text": "Decide on each AI app: approve it, warn people, or block it; the browser extension applies the decision at its next policy sync.", "href": "/shadow-ai", "label": "Shadow AI"},
        fixes=fixes,
    )


def _secret_location(payload: dict[str, Any]) -> str:
    repo = _name(payload.get("repository") or payload.get("repository_full_name") or payload.get("repo") or _payload(payload.get("repository_info")).get("full_name"), 200)
    path = _name(payload.get("path") or payload.get("file_path") or _payload(payload.get("location")).get("path"), 200)
    line = payload.get("line") or payload.get("start_line") or _payload(payload.get("location")).get("start_line")
    parts = [p for p in (repo, path) if p]
    where = ":".join(parts) if parts else _name(payload.get("location") if isinstance(payload.get("location"), str) else "", 200)
    if line and str(line).isdigit():
        where += f" line {line}"
    return where or "unknown location"


def _secret_fingerprint(payload: dict[str, Any]) -> str:
    """A fingerprint of the leaked key: the source's own, or a SHA-256 of the value (which is dropped at once)."""

    for key in ("fingerprint", "secret_hash", "hash", "secret_fingerprint"):
        value = _token(payload.get(key), 64)
        if value:
            return value[:16]
    for key in ("secret", "value", "match", "raw", "secret_value"):
        value = payload.get(key)
        if value:
            return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]
    return ""


def check_shadow_apis(ctx: ScanContext) -> dict[str, Any]:
    from app.db.models.endpoint_identity import EndpointDeviceIdentity
    from app.db.models.github_repository_access import GitHubSourceOrganization
    from app.db.models.shadow_ai import ShadowAISignal

    network_connectors = ctx.connectors_where(lambda k: any(m in k for m in NETWORK_PROVIDER_MARKERS))
    surface_signals = ctx.db.execute(
        select(ShadowAISignal.source_surface, ShadowAISignal.domain, ShadowAISignal.api_endpoint, ShadowAISignal.user_id, ShadowAISignal.created_at)
        .where(ShadowAISignal.tenant_id == ctx.tenant_id, ShadowAISignal.source_surface.in_(NETWORK_SURFACES), ShadowAISignal.created_at >= ctx.since)
        .limit(MAX_SIGNALS)
    ).all()
    network_signals = [row for prefix in NETWORK_SIGNAL_PREFIXES for row in ctx.monitoring_signals(prefix=prefix)]
    endpoint_agents = ctx.count(EndpointDeviceIdentity, EndpointDeviceIdentity.status == "active")
    network_connected = bool(network_connectors or surface_signals or network_signals or endpoint_agents)

    secret_signals = ctx.monitoring_signals(contains=SECRET_SIGNAL_MARKERS)
    github = ctx.count(GitHubSourceOrganization)
    keys_connected = bool(secret_signals or github)
    if not network_connected and not keys_connected:
        return _not_checked("shadow.apis", "high", "connect a network, DNS or proxy source, enrol the endpoint agent, or connect GitHub", "/integrations", "No traffic to LLM APIs and no secret scanning has reached Hawk AI.")

    hosts: dict[str, dict[str, Any]] = {}

    def note(host_value: Any, surface: str, who: Any) -> None:
        host = _host(host_value)
        provider = match_llm_api_host(host)
        if not provider:
            return
        row = hosts.setdefault(host, {"key": host, "host": host, "provider": provider, "calls": 0, "governed": 0, "sources": set(), "surfaces": set()})
        row["calls"] += 1
        if surface == "gateway":
            row["governed"] += 1
        row["surfaces"].add(surface)
        if who:
            row["sources"].add(str(who)[:64])

    for surface, domain, endpoint, user_id, _created in surface_signals:
        note(domain or endpoint, _token(surface, 16), user_id)
    for signal_type, payload, _created, _sev in network_signals:
        surface = "gateway" if signal_type.startswith(("llm_gateway.", "gateway.")) else _token(signal_type.split(".", 1)[0], 16)
        target = payload.get("host") or payload.get("domain") or payload.get("destination") or payload.get("sni") or payload.get("url") or payload.get("api_endpoint") or payload.get("query_name")
        note(target, surface, payload.get("endpoint_id") or payload.get("hostname") or payload.get("user_id") or payload.get("src_ip"))

    host_items = []
    for row in hosts.values():
        host_items.append({**{k: row[k] for k in ("key", "host", "provider", "calls", "governed")}, "kind": "api_host", "distinctSources": len(row["sources"]), "surfaces": sorted(row["surfaces"]), "ungoverned": row["calls"] - row["governed"]})
    host_items.sort(key=lambda r: (-r["ungoverned"], r["host"]))
    ungoverned = [r for r in host_items if r["ungoverned"] > 0]

    key_items: dict[str, dict[str, Any]] = {}
    for signal_type, payload, created, _sev in secret_signals:
        kind = " ".join(str(payload.get(k) or "") for k in ("secret_type", "secret_type_display_name", "provider", "detector", "type")).lower().replace(" ", "_")
        if not any(marker in kind for marker in AI_KEY_MARKERS):
            continue
        fingerprint = _secret_fingerprint(payload)
        location = _secret_location(payload)
        key = f"{fingerprint or 'nofp'}@{location}"[:200]
        provider = next((m for m in AI_KEY_MARKERS if m in kind), "ai")
        key_items.setdefault(key, {"key": key, "kind": "api_key", "provider": provider, "fingerprint": fingerprint or None, "location": location, "seen": _iso(created), "source": _token(signal_type, 64)})
    keys = list(key_items.values())

    parts = []
    if network_connected:
        parts.append(f"{sum(r['calls'] for r in host_items)} calls to {len(host_items)} LLM API hosts in 30 days, {len(ungoverned)} host(s) reached without the Hawk AI gateway" if host_items else "No calls to LLM API hosts were seen in 30 days")
    else:
        parts.append("LLM API traffic not checked — connect a network, DNS or proxy source or enrol the endpoint agent")
    if keys_connected:
        parts.append(f"{len(keys)} AI API key(s) found by secret scanning (fingerprint and location only)" if keys else "no AI API keys found by secret scanning")
    else:
        parts.append("keys not checked — connect GitHub secret scanning")
    status = "fail" if keys else "warn" if ungoverned else "pass"
    fixes = []
    if ungoverned:
        fixes.append({"action": "route_via_gateway", "target": "apis", "label": "Route API calls through the LLM gateway"})
    for k in keys:
        fixes.append({"action": "rotate_key", "target": k["key"], "label": f"Rotate the {k['provider']} key"})
    return _check(
        "shadow.apis", status, "critical" if keys else "high", "; ".join(parts) + ".",
        evidence={"networkSource": network_connected, "secretScanning": keys_connected, "apiHosts": len(host_items), "ungovernedHosts": len(ungoverned), "aiKeys": len(keys), "providers": sorted({r["provider"] for r in host_items})},
        items=[*keys, *host_items],
        remediation={"text": "Send applications' LLM API calls through the Hawk AI LLM gateway (it checks prompts and keeps the evidence); rotate any leaked key and remove it from the repository.", "href": "/integrations", "label": "Integrations"},
        fixes=fixes,
    )


def check_agent_mcp(ctx: ScanContext) -> dict[str, Any]:
    from app.db.models.policy import ToolFingerprint

    rows = ctx.db.execute(select(ToolFingerprint.mcp_server_id, ToolFingerprint.tool_name, ToolFingerprint.trust_status).where(ToolFingerprint.tenant_id == ctx.tenant_id)).all()
    if not rows:
        return _not_checked("agent.mcp", "high", "route MCP clients through the Hawk AI MCP gateway", "/ai-tools-usage", "No MCP server or tool has been seen.")
    servers: dict[str, dict[str, Any]] = {}
    for server, tool, trust in rows:
        trust = _token(trust, 24) or "unknown"
        row = servers.setdefault(str(server), {"key": _name(server, 128), "server": _name(server, 128), "tools": 0, "approved": 0, "blocked": 0, "changed": 0, "unreviewed": 0})
        row["tools"] += 1
        if trust in {"approved", "trusted"}:
            row["approved"] += 1
        elif trust == "blocked":
            row["blocked"] += 1
        elif trust in {"changed", "drifted", "malicious", "untrusted"}:
            row["changed"] += 1
        else:
            row["unreviewed"] += 1
    items = sorted(servers.values(), key=lambda r: (-r["changed"], -r["unreviewed"], r["server"]))
    changed = sum(r["changed"] for r in items)
    unreviewed = sum(r["unreviewed"] for r in items)
    status = "fail" if changed else "warn" if unreviewed else "pass"
    summary = f"{len(items)} MCP servers with {len(rows)} tools: {changed} changed since approval or untrusted, {unreviewed} never reviewed." if (changed or unreviewed) else f"{len(items)} MCP servers with {len(rows)} tools, each approved or blocked."
    return _check(
        "agent.mcp", status, "high" if changed else "medium", summary,
        evidence={"servers": len(items), "tools": len(rows), "changed": changed, "unreviewed": unreviewed},
        items=items,
        remediation={"text": "Review each MCP tool: approve the ones you trust and block or remove the rest under AI Tools & Usage.", "href": "/ai-tools-usage", "label": "AI Tools & Usage"},
        fixes=[{"action": "open_revoke", "target": "mcp", "label": "Review MCP tools"}] if status != "pass" else [],
    )


def check_agent_github(ctx: ScanContext) -> dict[str, Any]:
    from app.db.models.github_repository_access import GitHubRepository, GitHubRepositoryAccess, GitHubRepositoryAIConnection, GitHubSourceOrganization

    if not ctx.count(GitHubSourceOrganization):
        return _not_checked("agent.github", "high", "connect GitHub", "/control-coverage/source-control/github-repository-boundary", "No GitHub organisation is connected.")
    repos = {r.id: r for r in ctx.db.scalars(select(GitHubRepository).where(GitHubRepository.tenant_id == ctx.tenant_id)).all()}
    connections = ctx.db.scalars(select(GitHubRepositoryAIConnection).where(GitHubRepositoryAIConnection.tenant_id == ctx.tenant_id)).all()
    grants = ctx.db.scalars(
        select(GitHubRepositoryAccess).where(GitHubRepositoryAccess.tenant_id == ctx.tenant_id, func.lower(GitHubRepositoryAccess.principal_type).in_(("app", "integration", "bot", "github_app")))
    ).all()
    items: list[dict[str, Any]] = []
    write_risky = 0
    for conn in connections:
        repo = repos.get(conn.repository_id)
        controls = _payload(repo.operation_controls_json) if repo else {}
        writable = [op for op in ("EDIT", "COMMIT", "PUSH") if str(controls.get(op) or "BLOCK").upper() != "BLOCK"]
        if writable:
            write_risky += 1
        items.append({"key": conn.id, "kind": "ai_connection", "repository": _name(repo.full_name if repo else conn.repository_id, 200), "client": _name(conn.client_name or conn.agent_id or conn.provider or "AI client", 80), "writeAllowed": writable})
    admin = 0
    for grant in grants:
        permission = _token(grant.permission, 16)
        if permission in {"admin", "maintain"}:
            admin += 1
        if permission in {"admin", "maintain", "write", "push"}:
            repo = repos.get(grant.repository_id)
            items.append({"key": grant.id, "kind": "app_grant", "repository": _name(repo.full_name if repo else grant.repository_id, 200), "client": _name(grant.external_principal_id, 80), "permission": permission})
    status = "fail" if admin else "warn" if write_risky or len(items) > len(connections) else "pass"
    summary = (
        f"{len(connections)} AI connections to {len({c.repository_id for c in connections})} repositories; {write_risky} may write (edit, commit or push), and {admin} app/bot grant(s) hold admin or maintain."
        if items else "No AI agent or app has write access to the connected repositories."
    )
    return _check(
        "agent.github", status, "high" if admin else "medium", summary,
        evidence={"repositories": len(repos), "aiConnections": len(connections), "writeAllowed": write_risky, "adminAppGrants": admin},
        items=sorted(items, key=lambda i: (i.get("permission") not in {"admin", "maintain"}, not i.get("writeAllowed"), i["repository"])),
        remediation={"text": "Keep AI write access behind approvals: block EDIT, COMMIT and PUSH for AI on each repository unless approved, and remove admin rights from apps.", "href": "/control-coverage/source-control/github-repository-boundary", "label": "GitHub boundary"},
        fixes=[{"action": "open_revoke", "target": "github", "label": "Review GitHub access"}] if status != "pass" else [],
    )


def _looks_ai(name: str) -> bool:
    text = f" {name.lower()} "
    return any(marker in text for marker in AI_APP_MARKERS)


def check_agent_oauth(ctx: ScanContext) -> dict[str, Any]:
    from app.services.microsoft_graph_integration_service import is_microsoft_graph_provider

    connectors = ctx.connectors_where(lambda k: any(p in k.split() for p in IDENTITY_PROVIDERS) or any(is_microsoft_graph_provider(p) for p in k.split()))
    if not connectors:
        return _not_checked("agent.oauth", "high", "connect Microsoft 365 / Entra ID or Google Workspace", "/integrations", "No identity connector reports OAuth grants.")
    apps: dict[str, dict[str, Any]] = {}
    for _type, payload, created, _sev in ctx.monitoring_signals():
        oauth = _payload(payload.get("oauth_app"))
        if not oauth:
            continue
        app_id = _name(oauth.get("app_id") or oauth.get("client_id") or oauth.get("name"), 128)
        if not app_id:
            continue
        name = _name(oauth.get("name") or app_id, 120)
        scopes = [_name(s, 120) for s in (oauth.get("scopes") or []) if _name(s, 120)]
        high = [_name(s, 120) for s in (payload.get("high_privilege_scopes") or []) if _name(s, 120)]
        row = apps.setdefault(app_id, {"key": app_id, "app": name, "publisher": _name(oauth.get("publisher"), 80) or None, "scopes": set(), "broadScopes": set(), "users": set(), "ai": _looks_ai(name)})
        row["scopes"].update(scopes)
        row["broadScopes"].update(high)
        for user in oauth.get("users") or []:
            row["users"].add(str(user)[:64])
    items = []
    for row in apps.values():
        items.append({"key": row["key"], "app": row["app"], "publisher": row["publisher"], "ai": row["ai"], "scopes": len(row["scopes"]), "broadScopes": sorted(row["broadScopes"])[:10], "users": len(row["users"])})
    items.sort(key=lambda i: (not (i["ai"] and i["broadScopes"]), not i["broadScopes"], i["app"].lower()))
    ai_broad = [i for i in items if i["ai"] and i["broadScopes"]]
    other_broad = [i for i in items if not i["ai"] and i["broadScopes"]]
    status = "fail" if ai_broad else "warn" if other_broad else "pass"
    summary = (
        f"{len(items)} OAuth apps seen; {len(ai_broad)} AI app(s) hold broad scopes (mail, files, directory){'' if not other_broad else f', and {len(other_broad)} other app(s) do too'}."
        if (ai_broad or other_broad) else (f"{len(items)} OAuth apps seen; none holds broad scopes." if items else "No OAuth grants were reported in the last 30 days.")
    )
    return _check(
        "agent.oauth", status, "high" if ai_broad else "medium", summary,
        evidence={"apps": len(items), "aiAppsWithBroadScopes": len(ai_broad), "otherAppsWithBroadScopes": len(other_broad), "connectors": len(connectors)},
        items=items,
        remediation={"text": "Revoke broad grants you did not approve in Microsoft Entra ID (Enterprise applications → Permissions) or the Google Admin console (API controls); Hawk AI does not revoke OAuth grants itself.", "href": "/integrations", "label": "Integrations"},
        fixes=[{"action": "open_revoke", "target": "oauth", "label": "Review OAuth grants"}] if status != "pass" else [],
    )


def check_agent_connectors(ctx: ScanContext) -> dict[str, Any]:
    """Employees connecting company data sources to AI assistants, as the browser extension saw at the consent page
    (app/services/ai_connector_policy_service.py). Not checked without extension telemetry: no attempt seen there
    proves nothing."""

    if not ctx.browser_signals:
        return _not_checked("agent.connectors", "high", "deploy the Hawk AI browser extension", "/deploy", "No browser extension telemetry in the last 30 days.")
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for signal_type, payload, created, _sev in ctx.browser_signals:
        if signal_type != "browser.ai_connector_connect_attempt":
            continue
        source = _token(payload.get("connector_source"), 32) or "other"
        app = _token(payload.get("connector_ai_app"), 40) or "unknown"
        decision = _token(payload.get("connector_decision"), 20)
        row = rows.setdefault((app, source), {
            "key": f"{app}:{source}", "aiApp": _name(payload.get("connector_ai_app_name") or app, 60),
            "dataSource": _name(payload.get("connector_source_label") or source, 60), "connected": 0, "blocked": 0, "warned": 0,
            "users": set(), "lastSeen": None, "revoke": _name(payload.get("revoke_href"), 120) or "/integrations",
        })
        if decision in {"allow", "warn_continued"}:
            row["connected"] += 1
        elif decision == "block":
            row["blocked"] += 1
        else:
            row["warned"] += 1
        row["users"].add(str(payload.get("user_id") or payload.get("endpoint_id") or "unknown")[:64])
        row["lastSeen"] = row["lastSeen"] or _iso(created)
    items = [{**row, "users": len(row["users"])} for row in rows.values()]
    items.sort(key=lambda i: (-i["connected"], -i["blocked"] - i["warned"], i["aiApp"].lower()))
    connected = sum(i["connected"] for i in items)
    stopped = sum(i["blocked"] + i["warned"] for i in items)
    status = "fail" if connected else "warn" if stopped else "pass"
    summary = (
        f"{connected} connection(s) of company data to AI assistants went ahead and {stopped} were blocked or stopped at the warning."
        if items else "No employee connected a company data source to an AI assistant in the browser."
    )
    return _check(
        "agent.connectors", status, "high" if connected else "medium", summary,
        evidence={"connected": connected, "stopped": stopped, "pairs": len(items)},
        items=items,
        remediation={
            "text": "Revoke the AI apps' access you did not approve (Google Workspace and Microsoft 365 agent access), and set allow, warn or block per data source under Policies → AI connectors.",
            "href": "/integrations#agent-access",
            "label": "Integrations → agent access",
        },
        fixes=[{"action": "open_revoke", "target": "connectors", "label": "Review connected AI apps"}] if status != "pass" else [],
    )


def check_compliance_mapping(ctx: ScanContext, results: list[dict[str, Any]]) -> dict[str, Any]:
    from app.services import compliance_packs
    from app.services.compliance_packs import controls as registry

    scored = [r for r in results if r["pillar"]]
    if all(r["status"] == "not_checked" for r in scored):
        return _check("compliance.mapping", "not_checked", "low", "Not checked — no other check could run, so there is nothing to map yet.", connect={"label": "connect a source above", "href": "/integrations"}, source_connected=True)
    open_checks = {r["id"]: r for r in scored if r["status"] in {"warn", "fail"}}
    by_control: dict[str, list[str]] = {}
    for check_id in open_checks:
        for ref in CHECK_CONTROLS.get(check_id, ()):
            if registry.exists(ref):
                by_control.setdefault(ref, []).append(check_id)
    packs = list(compliance_packs.packs())
    packs.sort(key=lambda p: (FEATURED_PACKS.index(p["id"]) if p["id"] in FEATURED_PACKS else len(FEATURED_PACKS), p["order"], p["id"]))
    items = []
    for pack in packs:
        touched = []
        for req in pack["requirements"]:
            checks = sorted({c for ref in req["controls"] for c in by_control.get(ref, [])})
            if checks:
                touched.append({"id": req["id"], "title": req["title"], "checks": checks})
        if touched:
            items.append({"key": pack["id"], "pack": pack["id"], "framework": pack["framework"]["short"], "jurisdiction": pack["framework"].get("jurisdiction", ""), "featured": pack["id"] in FEATURED_PACKS, "requirements": touched[:25], "count": len(touched)})
    featured = [i for i in items if i["featured"]]
    status = "warn" if items else "pass"
    summary = (
        f"Open findings touch {sum(i['count'] for i in items)} requirements across {len(items)} framework packs"
        + ("; featured packs: " + ", ".join(f"{i['framework']} ({i['count']})" for i in featured) if featured else "") + "."
        if items else "No open finding touches a framework requirement."
    )
    return _check(
        "compliance.mapping", status, "medium" if items else "low", summary,
        evidence={"frameworks": len(items), "requirements": sum(i["count"] for i in items)},
        items=items,
        remediation={"text": "Packs support compliance work; they do not by themselves make you compliant. Close the findings above and keep the signed evidence.", "href": "/settings/compliance", "label": "Settings → Compliance"},
    )


SCORED_CHECKS: tuple[tuple[str, Callable[[ScanContext], dict[str, Any]]], ...] = (
    ("browser.coverage", check_browser_coverage),
    ("browser.heartbeat", check_browser_heartbeat),
    ("data.sensitive", check_sensitive_data),
    ("policy.posture", check_policy_posture),
    ("shadow.apps", check_shadow_apps),
    ("shadow.apis", check_shadow_apis),
    ("agent.mcp", check_agent_mcp),
    ("agent.github", check_agent_github),
    ("agent.oauth", check_agent_oauth),
    ("agent.connectors", check_agent_connectors),
)


def run_checks(db: Session, tenant_id: str, *, now: dt.datetime | None = None) -> list[dict[str, Any]]:
    ctx = ScanContext(db, tenant_id, now=now)
    results = []
    for check_id, fn in SCORED_CHECKS:
        try:
            # A savepoint per check: a source that cannot be read (a missing table) leaves the others readable.
            with db.begin_nested():
                results.append(fn(ctx))
        except Exception as exc:  # noqa: BLE001 - one unreadable source never hides the other checks
            logger.exception("QuickScan check %s failed", check_id)
            results.append(_check(check_id, "not_checked", "medium", f"Not checked — the source could not be read here ({type(exc).__name__}).", connect={"label": "try again or contact support", "href": "/help"}, source_connected=False))
    try:
        results.append(check_compliance_mapping(ctx, results))
    except Exception as exc:  # noqa: BLE001
        logger.exception("QuickScan compliance mapping failed")
        results.append(_check("compliance.mapping", "not_checked", "low", f"Not checked — the packs could not be read ({type(exc).__name__}).", connect={"label": "Settings → Compliance", "href": "/settings/compliance"}, source_connected=False))
    return results


# ---- Score -----------------------------------------------------------------------------------------------------------


def score_checks(results: list[dict[str, Any]]) -> tuple[int | None, dict[str, dict[str, Any]], dict[str, Any]]:
    """(overall score or None, per pillar {label, weight, score, checked, total}, summary counts). See the module doc."""

    pillars: dict[str, dict[str, Any]] = {}
    for pillar_id, meta in PILLARS.items():
        mine = [r for r in results if r["pillar"] == pillar_id]
        ran = [r for r in mine if r["status"] in STATUS_POINTS]
        weight = sum(r["weight"] for r in ran)
        score = round(sum(STATUS_POINTS[r["status"]] * r["weight"] for r in ran) / weight) if weight else None
        pillars[pillar_id] = {"id": pillar_id, "label": meta["label"], "weight": meta["weight"], "score": score, "checked": len(ran), "total": len(mine)}
    scored = [p for p in pillars.values() if p["score"] is not None]
    total_weight = sum(p["weight"] for p in scored)
    overall = round(sum(p["score"] * p["weight"] for p in scored) / total_weight) if total_weight else None
    counted = [r for r in results if r["pillar"]]
    counts = {s: sum(1 for r in counted if r["status"] == s) for s in STATUSES}
    summary = {
        "counts": counts,
        "checks": len(counted),
        "coverage": round(100 * (len(counted) - counts["not_checked"]) / len(counted)) if counted else 0,
        "grade": grade(overall),
        "weights": {"status": STATUS_POINTS, "pillars": {k: v["weight"] for k, v in PILLARS.items()}, "checks": {k: v["weight"] for k, v in CHECKS.items() if v["pillar"]}},
    }
    return overall, pillars, summary


def grade(score: int | None) -> str:
    if score is None:
        return "Not enough data"
    if score >= 85:
        return "Low exposure"
    if score >= 60:
        return "Moderate exposure"
    if score >= 35:
        return "High exposure"
    return "Critical exposure"


# ---- Runs ------------------------------------------------------------------------------------------------------------


def create_run(db: Session, tenant_id: str, *, actor: Any = None) -> QuickScanRun:
    running = db.scalar(
        select(QuickScanRun).where(QuickScanRun.tenant_id == tenant_id, QuickScanRun.status.in_(("queued", "running"))).order_by(QuickScanRun.created_at.desc()).limit(1)
    )
    if running is not None:
        started = _utc(running.created_at)
        if started and _now() - started < dt.timedelta(minutes=15):
            raise QuickScanError("A QuickScan is already running for this workspace.", 409)
        running.status = "failed"
        running.error = "Did not finish within 15 minutes (the worker may be down); superseded by a new run."
        running.finished_at = _now()
    previous = latest_completed(db, tenant_id)
    run = QuickScanRun(
        id=str(uuid.uuid4()), tenant_id=tenant_id, status="queued", dispatch="worker",
        requested_by=getattr(actor, "id", None), requested_by_email=str(getattr(actor, "email", "") or ""),
        previous_run_id=previous.id if previous else None, pillars={}, checks=[], summary={}, error="", created_at=_now(),
    )
    db.add(run)
    db.flush()
    return run


def latest_completed(db: Session, tenant_id: str, *, before: Any = None) -> QuickScanRun | None:
    query = select(QuickScanRun).where(QuickScanRun.tenant_id == tenant_id, QuickScanRun.status == "completed")
    if before is not None:
        query = query.where(QuickScanRun.created_at < before)
    return db.scalar(query.order_by(QuickScanRun.created_at.desc()).limit(1))


def execute_run(db: Session, run: QuickScanRun, *, now: dt.datetime | None = None) -> QuickScanRun:
    """Run every check for the run's tenant and store the results (the caller commits)."""

    run.status = "running"
    run.started_at = _now()
    db.flush()
    try:
        results = run_checks(db, run.tenant_id, now=now)
        overall, pillars, summary = score_checks(results)
    except Exception as exc:  # noqa: BLE001
        logger.exception("QuickScan run %s failed", run.id)
        db.rollback()
        run = db.get(QuickScanRun, run.id) or run
        run.status = "failed"
        run.error = f"The scan could not finish ({type(exc).__name__})."
        run.finished_at = _now()
        db.flush()
        return run
    run.checks = results
    run.score = overall
    run.pillars = pillars
    run.summary = {**summary, "windowDays": WINDOW_DAYS}
    run.status = "completed"
    run.finished_at = _now()
    db.flush()
    return run


def get_run(db: Session, tenant_id: str, run_id: str) -> QuickScanRun:
    run = db.scalar(select(QuickScanRun).where(QuickScanRun.id == str(run_id)[:36], QuickScanRun.tenant_id == tenant_id))
    if run is None:
        raise QuickScanError("No such QuickScan run.", 404)
    return run


def list_runs(db: Session, tenant_id: str, *, limit: int = 20) -> list[QuickScanRun]:
    return list(db.scalars(select(QuickScanRun).where(QuickScanRun.tenant_id == tenant_id).order_by(QuickScanRun.created_at.desc()).limit(max(1, min(limit, 100)))).all())


def run_view(run: QuickScanRun, *, full: bool = True) -> dict[str, Any]:
    started, finished = _utc(run.started_at), _utc(run.finished_at)
    out = {
        "id": run.id, "status": run.status, "dispatch": run.dispatch, "score": run.score, "grade": grade(run.score) if run.status == "completed" else None,
        "pillars": run.pillars or {}, "summary": run.summary or {}, "error": run.error or "", "requestedBy": run.requested_by_email or None,
        "previousRunId": run.previous_run_id, "createdAt": _iso(run.created_at), "startedAt": _iso(started), "finishedAt": _iso(finished),
        "durationSeconds": round((finished - started).total_seconds(), 2) if started and finished else None,
    }
    if full:
        out["checks"] = run.checks or []
    return out


def compare(db: Session, run: QuickScanRun, against: QuickScanRun | None = None) -> dict[str, Any]:
    """Before/after: each check's status in the earlier run and in this one."""

    if against is None and run.previous_run_id:
        against = db.scalar(select(QuickScanRun).where(QuickScanRun.id == run.previous_run_id, QuickScanRun.tenant_id == run.tenant_id))
    if against is None:
        against = latest_completed(db, run.tenant_id, before=run.created_at)
    rank = {"fail": 0, "warn": 1, "pass": 2}
    before = {c["id"]: c for c in (against.checks if against else []) or []}
    rows = []
    for check in run.checks or []:
        old = before.get(check["id"])
        old_status = old["status"] if old else None
        new_status = check["status"]
        if old_status is None or old_status == new_status:
            change = "same" if old_status else "new"
        elif old_status in rank and new_status in rank:
            change = "improved" if rank[new_status] > rank[old_status] else "regressed"
        else:
            change = "coverage"
        rows.append({"id": check["id"], "title": check["title"], "before": old_status, "after": new_status, "change": change})
    fixes = []
    if against is not None:
        fixes = [fix_view(f) for f in db.scalars(select(QuickScanFix).where(QuickScanFix.tenant_id == run.tenant_id, QuickScanFix.run_id == against.id).order_by(QuickScanFix.applied_at)).all()]
    return {
        "run": run.id, "against": against.id if against else None,
        "scoreBefore": against.score if against else None, "scoreAfter": run.score,
        "delta": (run.score - against.score) if (against is not None and run.score is not None and against.score is not None) else None,
        "checks": rows, "fixesBetween": fixes,
    }


# ---- Fix now ---------------------------------------------------------------------------------------------------------


def fix_view(row: QuickScanFix) -> dict[str, Any]:
    return {"id": row.id, "runId": row.run_id, "checkId": row.check_id, "action": row.action, "target": row.target, "params": row.params or {}, "outcome": row.outcome or {}, "appliedBy": row.applied_by_email or None, "appliedAt": _iso(row.applied_at)}


def _finding(run: QuickScanRun, check_id: str, action: str, target: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    if run.status != "completed":
        raise QuickScanError("Fixes come from a completed run.", 409)
    meta = FIX_ACTIONS.get(action)
    if meta is None or check_id not in meta["checks"]:
        raise QuickScanError("That fix does not belong to this finding.", 400)
    check = next((c for c in run.checks or [] if c.get("id") == check_id), None)
    if check is None:
        raise QuickScanError("No such finding in this run.", 404)
    offered = [f for f in check.get("fixes") or [] if f.get("action") == action and f.get("target") == target]
    if not offered:
        raise QuickScanError("This run did not offer that fix for that finding (run the scan again).", 409)
    item = next((i for i in check.get("items") or [] if str(i.get("key")) == target), None)
    return check, item


def _next_version(version: str) -> str:
    try:
        import semver

        return str(semver.VersionInfo.parse(version).bump_patch())
    except (ValueError, TypeError):
        return f"{version}.1"


def _dlp_guardian(tenant_id: str, category: str, mode: str, *, run_id: str, fix_id: str) -> dict[str, Any]:
    pattern = DLP_PATTERNS.get(category)
    conditions = [{"field": "prompt.text", "operator": "regex", "value": pattern, "case_sensitive": False}] if pattern else []
    label = CATEGORY_LABELS.get(category, category)
    return {
        "guardian_id": f"quickscan_dlp_{category}_{tenant_id}"[:128],
        "description": f"QuickScan: {mode} {label.lower()} before they reach an AI service.",
        "enabled": True,
        "categories": [category],
        "trigger": {"signal_types": ["prompt.text", "file.text", "tool.input"], "conditions": conditions},
        "evaluation": {"method": "rules+detector", "confidence_threshold": 0.7},
        "decision": {"on_pass": "allow", "on_fail": mode, "on_uncertain": "warn"},
        "actions": {"redact": {"fields": ["prompt"], "strategy": "mask"}} if mode == "redact" else {},
        "evidence": {"evidence_signal_type": f"guardian.quickscan_dlp.{category}", "link_to_controls": []},
        "quickscan": {"run_id": run_id, "fix_id": fix_id, "category": category},
    }


def _baseline_contract(pack_id: str) -> dict[str, Any]:
    from app.services.policy_service import build_default_policy_contract

    return build_default_policy_contract(pack_id, created_by="quickscan")


def _sites(domains: list[str]) -> str:
    shown = list(domains[:4])
    if len(domains) > 4:
        shown.append(f"{len(domains) - 4} more")
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]


#: When the browser extension picks up a change: its next policy update, every few minutes.
EXTENSION_WHEN = "after the Hawk AI browser extension's next policy update (within a few minutes)"


def _app_changes(item: dict[str, Any], action: str) -> list[str]:
    """What approving, warning on or blocking an app does, in plain language."""

    name = item.get("label") or item["name"]
    domains = item.get("domains") or []
    lines: list[str] = []
    if not item.get("applicationId"):
        lines.append(f"{name} is added to Discovery first: it has no record there yet.")
    if action == "approve_app":
        lines.append(f"Mark {name} as approved for use in your organisation: the same decision as Approve on the Discovery page.")
        lines.append(f"{name} is added to your AI systems as a draft, with an approval request under its risk tier's rules (none is opened if it is approved already).")
        if domains:
            lines.append(f"People can use {_sites(domains)} without a warning {EXTENSION_WHEN}.")
        if (item.get("riskTier") or "") in HIGH_TIERS:
            lines.append(f"{name} is rated {str(item['riskTier']).lower()} risk: approving it means accepting that risk for everyone.")
        if item.get("accountType") == "personal":
            lines.append("People were seen using personal accounts on it. Approving the app does not change how personal accounts are handled: that stays with your account rules.")
    elif action == "warn_app":
        lines.append(f"Keep {name} allowed, but warn people each time they open it: the same decision as Keep monitoring on the Discovery page.")
        if domains:
            lines.append(f"People see a warning on {_sites(domains)} {EXTENSION_WHEN}.")
    else:
        lines.append(f"Block {name}: the same decision as Block on the Discovery page.")
        if domains:
            lines.append(f"People can no longer open {_sites(domains)} {EXTENSION_WHEN}.")
        lines.append(f"If {name} is registered as an AI system, it is marked as prohibited.")
    if not domains:
        lines.append(f"No website is known for {name} yet: the decision is saved, and the extension applies it as soon as it sees the site.")
    return lines


def _preview_view(row: QuickScanFixPreview) -> dict[str, Any]:
    return {"previewId": row.id, "expiresAt": _iso(row.expires_at)}


def preview_fix(db: Session, tenant_id: str, run: QuickScanRun, *, check_id: str, action: str, target: str, mode: str = "", actor: Any = None, record: bool = True) -> dict[str, Any]:
    """What applying the fix would change; nothing is changed. For a fix that changes something, the preview is stored
    (``quickscan_fix_previews``) and its ``previewId`` is what ``apply_fix`` takes, within 15 minutes and once."""

    check, item = _finding(run, check_id, action, target)
    meta = FIX_ACTIONS[action]
    out: dict[str, Any] = {
        "runId": run.id, "checkId": check_id, "action": action, "target": target, "label": meta["label"], "mutates": meta["mutates"],
        "permission": meta["permission"], "confirmRequired": meta["mutates"], "changes": [], "link": None, "instructions": [], "affected": [],
        "previewId": None, "expiresAt": None,
    }
    if action in APP_ACTIONS:
        if item is None:
            raise QuickScanError("That app is not in this run's findings.", 404)
        domains = item.get("domains") or []
        out["label"] = {"approve_app": "Approve", "warn_app": "Warn on", "block_app": "Block"}[action] + f" {item.get('label') or item['name']}"
        out["changes"] = _app_changes(item, action)
        out["extensionSync"] = {{"approve_app": "approved_domains", "warn_app": "warn_domains", "block_app": "blocked_domains"}[action]: domains}
    elif action == "enforce_dlp":
        category = _token(target)
        mode = (mode or "block").lower()
        if mode not in DLP_MODES:
            raise QuickScanError("Mode must be block or redact.")
        version = latest_active_policy_version(db, tenant_id)
        from app.services.detection.profile import TOGGLE_KEYS, load_profile

        profile = load_profile(db, tenant_id)
        label = CATEGORY_LABELS.get(category, category.replace("_", " ")).lower()
        verb = "block prompts and files that contain" if mode == "block" else "mask"
        changes = []
        if category in TOGGLE_KEYS and not profile.enabled(category):
            changes.append(f"Turn on detection of {label} in your detection settings.")
        if version is not None:
            changes.append(f"Save version {_next_version(version.version)} of your active policy (now {version.version}) with a new rule: {verb} {label} before they reach an AI service.")
        else:
            changes.append(f"Turn on a policy, \"{BASELINE_PACK_NAME}\", with Hawk AI's default rules and a new one: {verb} {label} before they reach an AI service.")
        if DLP_PATTERNS.get(category):
            changes.append(f"The browser extension checks prompts for {label} {EXTENSION_WHEN}; Hawk AI's gateways apply the rule to prompts, files and tool calls.")
        else:
            changes.append(f"Hawk AI's gateways find {label} and apply the rule; the browser extension follows their decision, as it has no check of its own for this kind of data.")
        if mode == "redact":
            changes.append("People can still send the prompt: the matching values are masked first.")
        out["changes"] = changes
        out["mode"] = mode
    elif action == "enable_baseline_policy":
        if latest_active_policy_version(db, tenant_id) is not None:
            raise QuickScanError("An active policy exists already: nothing to turn on.", 409)
        out["changes"] = [
            f"Turn on a policy, \"{BASELINE_PACK_NAME}\", with Hawk AI's default rules: block prompt injection, jailbreak attempts and leaks of sensitive data, and allow everything else.",
            "The browser extension and Hawk AI's gateways apply it at their next policy update (within a few minutes).",
        ]
    elif action == "show_deploy":
        affected = [i for i in check.get("items") or []]
        out["affected"] = affected
        out["instructions"] = [
            "Install the Hawk AI extension on every managed browser with your browser management or MDM (in Chrome and Edge, the force-install extension policy).",
            "Set it so people cannot remove or turn it off.",
            "Sign the extension in to this workspace; a device counts as covered once it reports a healthy check-in.",
        ]
        out["link"] = {"href": "/deploy", "label": "Deployments → browser extension"}
    elif action == "open_revoke":
        out["link"] = {"href": check.get("remediation", {}).get("href") or "/integrations", "label": check.get("remediation", {}).get("label") or "Review"}
        out["instructions"] = [check.get("remediation", {}).get("text", "")]
        out["affected"] = check.get("items") or []
    elif action == "route_via_gateway":
        out["link"] = {"href": "/integrations", "label": "Integrations → LLM gateway"}
        out["instructions"] = ["Point your applications at the Hawk AI LLM gateway instead of calling the AI provider directly, and block direct traffic to the hosts below at your proxy or firewall."]
        out["affected"] = [i for i in check.get("items") or [] if i.get("kind") == "api_host" and i.get("ungoverned")]
    elif action == "rotate_key":
        out["instructions"] = ["Revoke and replace the key at its provider now: treat it as compromised.", "Remove it from the repository history and keep keys in a secrets manager.", "Hawk AI never shows or stores the key itself: only its fingerprint and where it was found."]
        out["affected"] = [item] if item else []
        out["link"] = {"href": "/control-coverage/source-control/github-repository-boundary", "label": "GitHub"}
    if meta["mutates"] and record:
        now = _now()
        row = QuickScanFixPreview(
            id=str(uuid.uuid4()), tenant_id=tenant_id, run_id=run.id, check_id=check_id, action=action, target=target[:255],
            mode=str(out.get("mode") or ""), changes=list(out["changes"]), requested_by=getattr(actor, "id", None),
            created_at=now, expires_at=now + dt.timedelta(minutes=PREVIEW_VALID_MINUTES),
        )
        db.add(row)
        db.flush()
        out.update(_preview_view(row))
    return out


def _claim_preview(db: Session, tenant_id: str, run: QuickScanRun, preview_id: str, *, check_id: str, action: str, target: str, mode: str) -> QuickScanFixPreview:
    """The stored dry run this apply confirms: same run, finding, fix and target (and mode), not expired, never used.
    Claimed with a conditional update, so two applies of one preview cannot both pass."""

    from sqlalchemy import update

    if not preview_id:
        raise QuickScanError("Preview the change first, then confirm it with the preview's id (previewId).", 400)
    row = db.scalar(select(QuickScanFixPreview).where(QuickScanFixPreview.id == preview_id[:36], QuickScanFixPreview.tenant_id == tenant_id))
    wanted_mode = (mode or "block").lower() if action == "enforce_dlp" else ""
    if row is None or row.run_id != run.id or row.check_id != check_id or row.action != action or row.target != target[:255] or (row.mode or "") != wanted_mode:
        raise QuickScanError("No matching preview for this fix: preview the change again.", 409)
    if row.used_at is not None:
        raise QuickScanError("This preview was used already: preview the change again.", 409)
    expires = _utc(row.expires_at)
    if expires is None or _now() > expires:
        raise QuickScanError("This preview has expired (previews last 15 minutes): preview the change again.", 409)
    claimed = db.execute(
        update(QuickScanFixPreview)
        .where(QuickScanFixPreview.id == row.id, QuickScanFixPreview.used_at.is_(None))
        .values(used_at=_now())
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        raise QuickScanError("This preview was used already: preview the change again.", 409)
    db.refresh(row)
    return row


def apply_fix(db: Session, tenant_id: str, run: QuickScanRun, *, check_id: str, action: str, target: str, mode: str = "", confirm: bool = False, preview_id: str = "", actor: Any = None) -> QuickScanFix:
    """Apply a previewed fix: ``confirm=True`` and the id of its preview (15 minutes, one use). The caller commits."""

    from app.services.audit_service import write_audit_log

    meta = FIX_ACTIONS.get(action)
    _finding(run, check_id, action, target)
    if meta is not None and not meta["mutates"]:
        raise QuickScanError("This fix is guidance only: follow the steps in the preview.", 409)
    if not confirm:
        raise QuickScanError("Confirm the change first (confirm: true).", 400)
    claimed = _claim_preview(db, tenant_id, run, preview_id, check_id=check_id, action=action, target=target, mode=mode)
    # The fix is checked again now (an active policy may have appeared since), without storing another preview.
    preview = preview_fix(db, tenant_id, run, check_id=check_id, action=action, target=target, mode=claimed.mode or mode, record=False)
    _check_row, item = _finding(run, check_id, action, target)
    actor_id = getattr(actor, "id", None)
    fix = QuickScanFix(
        id=str(uuid.uuid4()), tenant_id=tenant_id, run_id=run.id, check_id=check_id, target=target[:255], action=action,
        params={"previewId": claimed.id, **({"mode": preview.get("mode")} if action == "enforce_dlp" else {})}, outcome={},
        applied_by=actor_id, applied_by_email=str(getattr(actor, "email", "") or ""), applied_at=_now(),
    )
    if action in APP_ACTIONS:
        fix.outcome = _apply_app_decision(db, tenant_id, item or {}, action, run_id=run.id, fix_id=fix.id, actor_id=actor_id)
    elif action == "enforce_dlp":
        fix.outcome = _apply_dlp(db, tenant_id, _token(target), preview["mode"], run_id=run.id, fix_id=fix.id, actor=actor)
    elif action == "enable_baseline_policy":
        fix.outcome = _apply_baseline(db, tenant_id, run_id=run.id, fix_id=fix.id)
    fix.outcome = {**fix.outcome, "changes": list(claimed.changes or preview["changes"])}
    db.add(fix)
    claimed.fix_id = fix.id
    db.flush()
    write_audit_log(
        db, tenant_id=tenant_id, actor_user_id=actor_id, actor_type="human", action="quickscan.fix.applied",
        resource_type="quickscan_run", resource_id=run.id,
        payload={
            "outcome": "changed", "reason": f"QuickScan fix from run {run.id}, finding {check_id}: {action} {target}.", "fix_id": fix.id,
            "preview_id": claimed.id, "check_id": check_id, "fix_action": action, "target": target[:128],
            **({"mode": preview["mode"]} if action == "enforce_dlp" else {}),
        },
    )
    return fix


def _apply_app_decision(db: Session, tenant_id: str, item: dict[str, Any], action: str, *, run_id: str, fix_id: str, actor_id: str | None) -> dict[str, Any]:
    """Approve, warn on or block the app on its one discovery record, through the services the Discovery page uses, so
    the decision is the same record the extension's policy sync reads. Host records older releases kept beside it are
    folded in first (discovery_service.consolidate_discovery_application)."""

    from app.db.models.discovery import DiscoveryApplication
    from app.services.audit_service import write_audit_log
    from app.services.discovery_service import (
        block_discovery_application,
        catalog_entry_for_name,
        catalog_metadata_for_key,
        catalog_record_for_name,
        consolidate_discovery_application,
        promote_discovery_application,
        resolve_discovery_application,
    )

    app = resolve_discovery_application(db, tenant_id=tenant_id, application_id=item["applicationId"]) if item.get("applicationId") else None
    if app is None:
        app, _key = catalog_record_for_name(db, tenant_id=tenant_id, tool_name=item.get("key") or item.get("name") or "")
    created = False
    if app is None:
        entry = catalog_entry_for_name(item["key"])
        app = DiscoveryApplication(
            tenant_id=tenant_id, tool_key=item["key"], tool_name=entry.canonical_name if entry else (item.get("name") or item["key"]),
            vendor=item.get("vendor") or (entry.vendor if entry else "unknown"), status="discovered", provisional_risk_tier=item.get("riskTier") if (item.get("riskTier") or "") in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} else None,
            metadata_json={"source": "quickscan", **catalog_metadata_for_key(item["key"])},
        )
        db.add(app)
        db.flush()
        created = True
    merged_from = [str(x) for x in item.get("alsoApplicationIds") or []]
    app = consolidate_discovery_application(db, tenant_id=tenant_id, application=app, actor_user_id=actor_id)
    metadata = dict(app.metadata_json or {})
    domains = item.get("domains") or []
    observed = [str(d) for d in metadata.get("observed_domains") or []]
    for domain in domains:
        if domain not in observed and domain not in (metadata.get("catalog_domains") or []):
            observed.append(domain)
    if observed:
        metadata["observed_domains"] = observed[-50:]
    metadata["quickscan"] = {"run_id": run_id, "fix_id": fix_id, "decision": action}
    app.metadata_json = metadata
    reason = f"QuickScan fix {fix_id} (run {run_id})"
    approval_request_id = None
    if action == "block_app":
        app = block_discovery_application(db, tenant_id=tenant_id, application=app, reason=reason, actor_user_id=actor_id)
    elif action == "approve_app":
        app = promote_discovery_application(db, tenant_id=tenant_id, application=app, action="approve", provisional_risk_tier=None, actor_user_id=actor_id)
        from app.services import ai_system_approval_service as approvals

        pending = approvals.pending_request_for(db, tenant_id, app.ai_system_id) if app.ai_system_id else None
        approval_request_id = pending.id if pending is not None else None
    else:
        before = app.status
        app.status = "monitoring"
        write_audit_log(db, tenant_id=tenant_id, actor_user_id=actor_id, actor_type="human", action="discovery.application.warn", resource_type="discovery_application", resource_id=app.id, payload={"reason": reason, "from": before, "to": "monitoring"})
    db.flush()
    return {
        "applicationId": app.id, "status": app.status, "domain": metadata.get("domain"), "createdApplication": created, "mergedRecords": merged_from,
        "aiSystemId": app.ai_system_id, **({"approvalRequestId": approval_request_id} if action == "approve_app" else {}),
    }


def _new_version(db: Session, tenant_id: str, *, guardian: dict[str, Any] | None = None, run_id: str, fix_id: str) -> dict[str, Any]:
    from app.db.models.policy import PolicyPack, PolicyVersion

    version = latest_active_policy_version(db, tenant_id)
    created_pack = False
    if version is None:
        pack = PolicyPack(tenant_id=tenant_id, name=BASELINE_PACK_NAME, description="Turned on from a QuickScan finding.", status="active")
        db.add(pack)
        db.flush()
        contract = _baseline_contract(pack.id)
        guardians = deepcopy(contract["guardian_contracts"])
        scope, defaults, next_version, pack_id = contract["scope"], contract["enforcement_defaults"], contract["version"], pack.id
        created_pack = True
    else:
        contract = deepcopy(version.contract_json or {})
        guardians = deepcopy(_guardians(version))
        scope, defaults, pack_id = deepcopy(version.scope or {}), deepcopy(version.enforcement_defaults or {}), version.pack_id
        next_version = _next_version(version.version)
    if guardian is not None:
        guardians = [g for g in guardians if g.get("guardian_id") != guardian["guardian_id"]] + [guardian]
    contract.update({"version": next_version, "created_at": _now().isoformat(), "created_by": "quickscan", "guardian_contracts": guardians, "scope": scope, "enforcement_defaults": defaults, "quickscan": {"run_id": run_id, "fix_id": fix_id}})
    row = PolicyVersion(tenant_id=tenant_id, pack_id=pack_id, version=next_version, created_by=None, scope=scope, enforcement_defaults=defaults, guardian_contracts=guardians, contract_json=contract, created_at=_now())
    db.add(row)
    db.flush()
    return {"policyPackId": pack_id, "policyVersionId": row.id, "policyVersion": next_version, "createdPack": created_pack, "previousVersionId": version.id if version is not None else None}


def _apply_dlp(db: Session, tenant_id: str, category: str, mode: str, *, run_id: str, fix_id: str, actor: Any) -> dict[str, Any]:
    from app.services.detection import settings_service
    from app.services.detection.profile import TOGGLE_KEYS, invalidate, load_profile

    detection_turned_on = False
    if category in TOGGLE_KEYS:
        invalidate(tenant_id)
        if not load_profile(db, tenant_id).enabled(category):
            config = settings_service.view(db, tenant_id)["config"]
            config["dlp"]["categories"][category] = True
            settings_service.save_config(db, tenant_id, config, by=str(getattr(actor, "email", "") or "quickscan"))
            detection_turned_on = True
    outcome = _new_version(db, tenant_id, guardian=_dlp_guardian(tenant_id, category, mode, run_id=run_id, fix_id=fix_id), run_id=run_id, fix_id=fix_id)
    return {**outcome, "category": category, "mode": mode, "detectionTurnedOn": detection_turned_on}


def _apply_baseline(db: Session, tenant_id: str, *, run_id: str, fix_id: str) -> dict[str, Any]:
    if latest_active_policy_version(db, tenant_id) is not None:
        raise QuickScanError("An active policy exists already: nothing to turn on.", 409)
    return _new_version(db, tenant_id, guardian=None, run_id=run_id, fix_id=fix_id)


def list_fixes(db: Session, tenant_id: str, run_id: str | None = None) -> list[dict[str, Any]]:
    query = select(QuickScanFix).where(QuickScanFix.tenant_id == tenant_id)
    if run_id:
        query = query.where(QuickScanFix.run_id == run_id)
    return [fix_view(f) for f in db.scalars(query.order_by(QuickScanFix.applied_at.desc()).limit(200)).all()]


# ---- The report ------------------------------------------------------------------------------------------------------


def report(db: Session, run: QuickScanRun, *, tenant_name: str = "") -> dict[str, Any]:
    if run.status != "completed":
        raise QuickScanError("The report is ready once the run has completed.", 409)
    return {
        "report": "Hawk AI — AI Exposure QuickScan",
        "tenant": tenant_name,
        **run_view(run),
        "comparison": compare(db, run),
        "fixes": list_fixes(db, run.tenant_id, run.id),
        "method": {
            "windowDays": WINDOW_DAYS, "staleHours": STALE_HOURS,
            "scoring": "Each check that ran earns 100 (pass), 50 (warn) or 0 (fail), weighted by its weight; a pillar is the weighted mean of its checks that ran; the overall score is the pillars' mean weighted 35/35/30. Checks whose source is not connected are not scored.",
            "privacy": "The scan stores categories, counts and names of apps, hosts and devices only; never the content of prompts, files or secrets.",
        },
    }


_STATUS_TEXT = {"pass": "Pass", "warn": "Warn", "fail": "Fail", "not_checked": "Not checked"}


def report_html(data: dict[str, Any]) -> str:
    e = lambda v: html.escape(str(v if v is not None else "—"), quote=True)  # noqa: E731
    pillars = "".join(
        f"<div class='pillar'><div class='lbl'>{e(p['label'])}</div><div class='num'>{e(p['score'] if p['score'] is not None else '—')}</div><div class='sub'>{e(p['checked'])} of {e(p['total'])} checks ran · weight {e(p['weight'])}</div></div>"
        for p in (data.get("pillars") or {}).values()
    )
    rows = []
    for c in data.get("checks") or []:
        connect = c.get("connect") or {}
        extra = f"<div class='cta'>Connect: {e(connect.get('label'))}</div>" if c["status"] == "not_checked" else ""
        remediation = c.get("remediation") or {}
        rows.append(
            f"<tr><td><span class='chip {e(c['status'])}'>{e(_STATUS_TEXT.get(c['status'], c['status']))}</span></td>"
            f"<td><b>{e(c['title'])}</b><div class='sub'>{e(PILLARS.get(c['pillar'] or '', {}).get('label', 'Informational'))} · {e(c['severity'])}</div></td>"
            f"<td>{e(c['summary'])}{extra}<div class='sub'>Source: {e(c['source']['label'])}</div></td>"
            f"<td>{e(remediation.get('text', ''))}</td></tr>"
        )
    comparison = data.get("comparison") or {}
    compare_rows = "".join(
        f"<tr><td>{e(r['title'])}</td><td>{e(_STATUS_TEXT.get(r['before'] or '', r['before'] or '—'))}</td><td>{e(_STATUS_TEXT.get(r['after'], r['after']))}</td><td>{e(r['change'])}</td></tr>"
        for r in comparison.get("checks") or [] if comparison.get("against")
    )
    compare_html = (
        f"<h2>Before and after</h2><p>Score {e(comparison.get('scoreBefore'))} → {e(comparison.get('scoreAfter'))}</p><table><thead><tr><th>Check</th><th>Before</th><th>After</th><th>Change</th></tr></thead><tbody>{compare_rows}</tbody></table>"
        if comparison.get("against") else ""
    )
    fixes = "".join(f"<li>{e(f['appliedAt'])}: {e(f['action'])} {e(f['target'])} (finding {e(f['checkId'])}, by {e(f['appliedBy'])})</li>" for f in data.get("fixes") or [])
    summary = data.get("summary") or {}
    method = data.get("method") or {}
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Exposure QuickScan</title>
<style>
:root{{--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--pass:#047857;--warn:#b45309;--fail:#b91c1c;--nc:#475569}}
body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:#fff;margin:0;padding:24px;max-width:1100px}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}} .sub{{color:var(--muted);font-size:12px}}
.score{{display:flex;gap:16px;flex-wrap:wrap;margin:16px 0}} .pillar,.overall{{border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:180px}}
.num{{font-size:28px;font-weight:700}} .lbl{{font-weight:600}}
table{{border-collapse:collapse;width:100%}} th,td{{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}}
.chip{{display:inline-block;border-radius:999px;padding:2px 8px;font-size:12px;font-weight:600;color:#fff}}
.chip.pass{{background:var(--pass)}} .chip.warn{{background:var(--warn)}} .chip.fail{{background:var(--fail)}} .chip.not_checked{{background:var(--nc)}}
.cta{{margin-top:4px;font-weight:600}}
@media print{{body{{padding:0}} tr{{page-break-inside:avoid}}}}
</style></head><body>
<h1>AI Exposure QuickScan</h1>
<div class="sub">{e(data.get('tenant'))} · run {e(data.get('id'))} · finished {e(data.get('finishedAt'))} · last {e(method.get('windowDays'))} days</div>
<div class="score"><div class="overall"><div class="lbl">Overall</div><div class="num">{e(data.get('score') if data.get('score') is not None else '—')}</div><div class="sub">{e(data.get('grade'))} · {e(summary.get('coverage'))}% of checks ran</div></div>{pillars}</div>
<h2>Findings</h2>
<table><thead><tr><th>Status</th><th>Check</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
{compare_html}
{f'<h2>Fixes applied from this run</h2><ul>{fixes}</ul>' if fixes else ''}
<h2>Method</h2><p class="sub">{e(method.get('scoring'))}</p><p class="sub">{e(method.get('privacy'))}</p>
</body></html>"""
