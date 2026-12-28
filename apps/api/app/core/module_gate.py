"""The module gate (app/services/activation_service.py MODULES, https://docs.cyquake.com/t/licence).

A v3 licence turns each of Hawk AI's six modules on or off. A request to a route of a module the licence does not
include is refused here with 403 ``{"module_not_licensed": "<module>", "detail": "..."}``, before any route runs.
Everything else stays open whatever the licence: signing in, people and settings, the licence itself, health, the
audit log, the shared inventory of AI systems, findings and the dashboards (see CORE below: a path that matches no
module is core). With a v2 licence every module is on except the paid modules added after v2 (deceive); without a licence in force none is (app/core/licence_gate.py refuses everything then). Nothing is deleted when a module is off.

MODULE_ROUTES maps each module to the API paths it owns (a prefix: the path itself or anything under it). A few paths
are listed in ALWAYS_OPEN although they sit under a module's prefix, because something outside the module needs them:
the extension's policy sync says the extension should go inert when the browser module is off, so it must answer.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.services import activation_service


#: Each module and the API paths it owns. A path matches a prefix when it is the prefix or lies under it.
MODULE_ROUTES: dict[str, tuple[str, ...]] = {
    # Shadow AI discovery and inventory, QuickScan, AI tools usage, the people seen using AI.
    "discover": (
        "/discovery",
        "/ai-discovery",
        "/shadow-ai",
        "/quickscan",
        "/ai-tools-usage",
        "/scans",
        "/external-risk",
        "/endpoint-agent",
        "/user-visibility",
    ),
    # The browser extension's protection: monitor / mask / block, account policies, connector blocking, topic
    # policies in the browser, and its telemetry.
    "browser": (
        "/extension",
        "/telemetry",
        "/account-boundary",
        "/account-identity",
        "/ai-connector-policy",
    ),
    # Policies, compliance packs, evidence export and reports.
    "govern": (
        "/policies",
        "/compliance",
        "/policy-pack-platform",
        "/maturity-curve",
        "/evidence-signing",
        "/auditor",
        "/trust-center",
        "/ai-system-approvals",
        "/guardian-contracts",
        "/controls",
        "/coverage",
        "/frameworks",
        "/executive-mcp",
        "/mcp/executive",
    ),
    # The LLM gateway, output guardrails, MCP proxy and agent controls, application keys.
    "gateway": (
        "/llm-gateway",
        "/openai-compatible",
        "/gateway",
        "/output-guardrails",
        "/ai-iam",
        "/agents",
        "/agui",
        "/action-integrity",
        "/ai-orchestration",
    ),
    # Red team, simulations and continuous assurance.
    "redteam": (
        "/simulations",
        "/simulation-policies",
        "/validation",
        "/continuous-assurance",
    ),
    # Hawk AI Deceive (HK-00.03.81): decoy MCP tools and decoy AI credentials, their hits and the allowlist.
    "deceive": (
        "/deception",
    ),
}

#: Paths matched by a pattern rather than a prefix: an AI system's application keys belong to the gateway.
MODULE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^/ai-systems/[^/]+/app-keys(?:/.*)?$"), "gateway"),
)

#: Reads under a module's prefix that are core all the same. Opening the evidence a notification or the Overview (core)
#: links to is core, so a licence without Govern does not turn those links into a refusal: GET one evidence node, and
#: GET the node list narrowed to a finding, a set of ids or a correlation id. The whole graph (the unfiltered list, the
#: edges), exporting, signing and auditing evidence stay Govern.
CORE_GET_PATTERNS: tuple[re.Pattern[str], ...] = (re.compile(r"^/trust-center/evidence/nodes/[^/]+$"),)
CORE_GET_FILTERED: dict[str, tuple[str, ...]] = {"/trust-center/evidence/nodes": ("finding_id", "ids", "correlation_id")}

#: Paths under a module's prefix that stay open whatever the licence.
ALWAYS_OPEN: frozenset[str] = frozenset(
    {
        # The extension learns from its policy sync that it is not licensed, or that the browser module is off.
        "/extension/policy-sync",
        # Its health heartbeat (devices keep reporting that the extension is installed and inert).
        "/extension/status",
    }
)

#: The paths that are never a module's (documentation for people reading this file; anything unmatched is core).
CORE: tuple[str, ...] = (
    "/auth", "/iam", "/licence", "/health", "/setup", "/terms", "/settings", "/branding", "/backups", "/updates",
    "/integrity", "/diagnostics", "/logs", "/support", "/hands-off", "/https", "/network", "/trust", "/downloads", "/system",
    "/ops", "/monitoring", "/dashboard", "/audit", "/activity", "/activity-audit", "/connector-activity", "/ai-systems",
    "/findings", "/deployments", "/endpoints", "/users", "/kb", "/brain", "/investigations", "/detection", "/records",
    "/integrations", "/onprem", "/runtime", "/runtime-control", "/runtime-intelligence", "/enforcement",
    "/native-controls", "/control-capabilities", "/control-points", "/control-selections", "/.well-known",
    "/surface-coverage", "/checkmarx", "/control-coverage",
)

MODULE_LABELS: dict[str, str] = {
    "discover": "Discover",
    "browser": "Browser protection",
    "govern": "Govern",
    "gateway": "AI gateway",
    "redteam": "Red team & assurance",
    "deceive": "Deceive",
}


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def _core_read(clean: str, method: str, query: Any) -> bool:
    if str(method or "").upper() not in ("GET", "HEAD"):
        return False
    if any(pattern.match(clean) for pattern in CORE_GET_PATTERNS):
        return True
    filters = CORE_GET_FILTERED.get(clean)
    if not filters or query is None:
        return False
    getter = getattr(query, "getlist", None)
    for name in filters:
        values = getter(name) if getter else ([query.get(name)] if hasattr(query, "get") else [])
        if any(str(value or "").strip() for value in values):
            return True
    return False


def module_for_path(path: str, method: str = "GET", query: Any = None) -> str | None:
    """The module that owns an API request, or None for a core one (always open)."""
    clean = "/" + str(path or "").strip("/") if path and path != "/" else "/"
    if clean in ALWAYS_OPEN:
        return None
    if _core_read(clean, method, query):
        return None
    for pattern, module in MODULE_PATTERNS:
        if pattern.match(clean):
            return module
    for module, prefixes in MODULE_ROUTES.items():
        if any(_under(clean, prefix) for prefix in prefixes):
            return module
    return None


def not_licensed_message(module: str) -> str:
    label = MODULE_LABELS.get(module, module)
    return f"{label} is not included in this installation's Hawk AI licence. Ask your administrator, or see Settings → Licence."


def module_not_licensed_response(module: str) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"module_not_licensed": module, "detail": not_licensed_message(module)},
        headers={"Cache-Control": "no-store"},
    )


async def module_gate(request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
    module = module_for_path(request.url.path, request.method, request.query_params)
    if module is None:
        return await call_next(request)
    modules = await run_in_threadpool(activation_service.licensed_modules)
    if modules.get(module, False):
        return await call_next(request)
    return module_not_licensed_response(module)
