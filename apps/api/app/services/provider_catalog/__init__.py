from __future__ import annotations

import re
from dataclasses import asdict
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse


SOURCE_SURFACES = (
    "browser",
    "gateway",
    "connector",
    "aiiam",
    "endpoint",
    "dns",
    "proxy",
    "monitoring",
    "foundry",
    "copilot",
)
ENFORCEMENT_CAPABLE_SURFACES = ("browser", "gateway", "aiiam")
MONITORING_ONLY_SURFACES = ("connector", "endpoint", "dns", "proxy", "monitoring", "foundry", "copilot")
PROVIDER_TYPES = ("saas_ai", "model_api", "local_model", "agent_framework", "embedded_copilot", "agentic_platform")


from app.services.provider_catalog.catalog_data import CATALOG  # noqa: E402
from app.services.provider_catalog.model import ProviderCatalogObject  # noqa: E402,F401


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _extract_domain(value: Any) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = parsed.netloc or parsed.path
        host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in host:
            host = host.split(":", 1)[0]
        host = host.strip().strip(".").lower()
        return host or None
    except Exception:
        return None


@lru_cache(maxsize=2048)
def _pattern_regex(pattern: str) -> re.Pattern[str] | None:
    # A "*" inside a pattern stands for exactly one DNS label (bedrock-runtime.*.amazonaws.com).
    if "*" not in pattern:
        return None
    parts = [re.escape(part) for part in pattern.split("*")]
    return re.compile("^" + "[a-z0-9-]+".join(parts) + "$")


def _domain_matches(pattern: str, domain: str) -> bool:
    """Catalogue domain matching. ``*.x.com`` matches ``x.com`` itself and any subdomain of it;
    ``*-x.com`` matches any host ending in ``-x.com``; any other ``*`` matches a single label."""
    p = _norm(pattern)
    d = _norm(domain).strip(".")
    if not p or not d:
        return False
    if p.startswith("*."):
        apex = p[2:]
        return d == apex or d.endswith("." + apex)
    if p.startswith("*-") and "*" not in p[1:]:
        return d.endswith(p[1:]) and len(d) > len(p) - 1
    regex = _pattern_regex(p)
    if regex is not None:
        return bool(regex.match(d))
    return d == p


def _path_text(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlparse(raw)
            return (parsed.path or "") + (("?" + parsed.query) if parsed.query else "")
        except ValueError:
            return ""
    if raw.startswith("/") or raw.startswith(":"):
        return raw
    # host/path without a scheme
    return "/" + raw.split("/", 1)[1] if "/" in raw else ""


def _contains_any(haystack: str, needles: tuple[str, ...]) -> bool:
    h = _norm(haystack)
    if not h:
        return False
    for needle in needles:
        n = _norm(needle)
        if n and n in h:
            return True
    return False


def _model_family(model_name: str | None) -> str | None:
    name = _norm(model_name)
    if not name:
        return None
    if "gpt" in name or name.startswith("o1") or name.startswith("o3"):
        return "gpt_family"
    if "claude" in name:
        return "claude_family"
    if "gemini" in name:
        return "gemini_family"
    if "mistral" in name or "mixtral" in name:
        return "mistral_family"
    if "llama" in name:
        return "llama_family"
    if "qwen" in name:
        return "qwen_family"
    if "gemma" in name:
        return "gemma_family"
    return "other_family"


def _candidate_score(
    entry: ProviderCatalogObject,
    *,
    domain: str | None,
    api_endpoint: str | None,
    process_name: str | None,
    command_line: str | None,
    model_name: str | None,
    tool_name: str | None,
    provider_raw: str | None,
    source_surface: str | None = None,
) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    if domain and any(_domain_matches(pattern, domain) for pattern in entry.known_domains):
        score += 60
        reasons.append("domain_match")
    elif domain and entry.shared_domains and any(_domain_matches(pattern, domain) for pattern in entry.shared_domains):
        # A shared host (slack.com, notion.so, m365.cloud.microsoft ...) identifies the AI feature only with an
        # AI-specific path, or on the browser surface where the extension observed the AI interaction itself.
        path = _path_text(api_endpoint)
        if path and entry.ai_paths and _contains_any(path, entry.ai_paths):
            score += 60
            reasons.append("domain_match")
            reasons.append("shared_host_ai_path_match")
        elif _norm(source_surface) == "browser":
            score += 40
            reasons.append("shared_host_browser_match")
    endpoint_text = f"{api_endpoint or ''} {domain or ''}"
    if entry.known_api_endpoints and _contains_any(endpoint_text, entry.known_api_endpoints):
        score += 30
        reasons.append("api_endpoint_match")
    process_text = f"{process_name or ''} {command_line or ''}"
    if entry.known_process_names and _contains_any(process_text, entry.known_process_names):
        score += 20
        reasons.append("process_match")
    if entry.known_model_names and _contains_any(model_name or "", entry.known_model_names):
        score += 25
        reasons.append("model_match")
    if entry.known_tool_names and _contains_any(tool_name or "", entry.known_tool_names):
        score += 25
        reasons.append("tool_match")
    alias_text = f"{provider_raw or ''} {tool_name or ''} {process_name or ''}"
    if entry.aliases and _contains_any(alias_text, entry.aliases):
        score += 20
        reasons.append("alias_match")
    return score, reasons


def _entry_dict(entry: ProviderCatalogObject) -> dict[str, Any]:
    row = asdict(entry)
    row["shared_host"] = entry.shared_host
    row["ai_only"] = entry.ai_only
    return row


@lru_cache(maxsize=1)
def _catalog_rows() -> tuple[dict[str, Any], ...]:
    return tuple(_entry_dict(entry) for entry in CATALOG)


def list_catalog_entries() -> list[dict[str, Any]]:
    return [dict(row) for row in _catalog_rows()]


def list_catalog() -> list[dict[str, Any]]:
    return list_catalog_entries()


def catalog_provider_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in CATALOG:
        counts[row.provider_type] = counts.get(row.provider_type, 0) + 1
    return counts


def supported_surface_map() -> dict[str, Any]:
    return {
        "supported_source_surfaces": list(SOURCE_SURFACES),
        "enforcement_capable_surfaces": list(ENFORCEMENT_CAPABLE_SURFACES),
        "monitoring_only_surfaces": list(MONITORING_ONLY_SURFACES),
    }


def _surface_policy_mode(surface: str | None) -> str:
    s = _norm(surface)
    if s in ENFORCEMENT_CAPABLE_SURFACES:
        return "enforceable"
    if s in MONITORING_ONLY_SURFACES:
        return "monitoring_only"
    return "unsupported"


def _surface_behavior_profile(*, surface: str | None, provider_type: str | None) -> str:
    s = _norm(surface)
    ptype = _norm(provider_type)
    if s == "browser":
        if ptype in {"saas_ai", "embedded_copilot"}:
            return "browser_prompt_and_data_movement_control"
        return "browser_discovery_and_policy_overlay"
    if s == "gateway":
        if ptype in {"model_api", "local_model", "agent_framework"}:
            return "gateway_request_response_and_tool_control"
        return "gateway_generic_enforcement"
    if s == "aiiam":
        return "agent_identity_and_action_scope_enforcement"
    if s in {"connector", "endpoint", "dns", "proxy", "monitoring"}:
        return "monitoring_and_retroactive_policy_only"
    return "unsupported_surface"


def provider_surface_capability(provider_id: str, *, source_surface: str | None = None) -> dict[str, Any]:
    wanted_id = _norm(provider_id)
    entry = next((item for item in CATALOG if _norm(item.provider_id) == wanted_id), None)
    surface = _norm(source_surface)
    if entry is None:
        mode = _surface_policy_mode(surface)
        return {
            "provider_id": provider_id,
            "provider_name": provider_id,
            "provider_type": "unknown",
            "deployment_surfaces": [],
            "enforcement_capable_surfaces": [],
            "monitoring_only_surfaces": [],
            "source_surface": surface or None,
            "surface_policy_mode": mode,
            "enforcement_supported_for_source": mode == "enforceable",
            "monitoring_only_for_source": mode == "monitoring_only",
            "behavior_profile": _surface_behavior_profile(surface=surface, provider_type="unknown"),
        }

    enforcement_surfaces = sorted(
        [item for item in entry.deployment_surfaces if _norm(item) in ENFORCEMENT_CAPABLE_SURFACES]
    )
    monitoring_surfaces = sorted(
        [item for item in entry.deployment_surfaces if _norm(item) in MONITORING_ONLY_SURFACES]
    )
    mode = _surface_policy_mode(surface)
    is_supported_on_surface = bool(surface and surface in {_norm(item) for item in entry.deployment_surfaces})
    if surface and not is_supported_on_surface:
        mode = "unsupported"
    return {
        "provider_id": entry.provider_id,
        "provider_name": entry.canonical_name,
        "provider_type": entry.provider_type,
        "deployment_surfaces": list(entry.deployment_surfaces),
        "enforcement_capable_surfaces": enforcement_surfaces,
        "monitoring_only_surfaces": monitoring_surfaces,
        "source_surface": surface or None,
        "surface_policy_mode": mode,
        "enforcement_supported_for_source": bool(mode == "enforceable" and is_supported_on_surface),
        "monitoring_only_for_source": bool(mode == "monitoring_only" and is_supported_on_surface),
        "behavior_profile": _surface_behavior_profile(surface=surface, provider_type=entry.provider_type),
    }


def resolve_provider(signal: dict[str, Any], *, source_surface: str | None = None) -> dict[str, Any]:
    domain = (
        _extract_domain(signal.get("domain"))
        or _extract_domain(signal.get("destination_domain"))
        or _extract_domain(signal.get("request_domain"))
        or _extract_domain(signal.get("queried_domain"))
        or _extract_domain(signal.get("api_endpoint"))
        or _extract_domain(signal.get("full_url"))
        or _extract_domain(signal.get("app_id"))
    )
    api_endpoint = str(signal.get("api_endpoint") or signal.get("full_url") or "").strip() or None
    process_name = str(signal.get("process_name") or "").strip() or None
    command_line = str(signal.get("command_line") or "").strip() or None
    model_name = str(signal.get("model_name") or "").strip() or None
    tool_name = str(signal.get("tool_name") or signal.get("app_name") or "").strip() or None
    provider_raw = str(signal.get("provider") or signal.get("model_provider") or "").strip() or None
    surface = _norm(source_surface or signal.get("source_surface")) or None

    best: ProviderCatalogObject | None = None
    best_score = 0
    best_reasons: list[str] = []
    for row in CATALOG:
        if surface and row.deployment_surfaces and surface not in row.deployment_surfaces:
            continue
        score, reasons = _candidate_score(
            row,
            domain=domain,
            api_endpoint=api_endpoint,
            process_name=process_name,
            command_line=command_line,
            model_name=model_name,
            tool_name=tool_name,
            provider_raw=provider_raw,
            source_surface=surface,
        )
        if score > best_score:
            best = row
            best_score = score
            best_reasons = reasons

    if not best:
        unknown_capability = provider_surface_capability("unknown_provider", source_surface=surface)
        return {
            "catalog_match": False,
            "provider_id": "unknown_provider",
            "provider_name": provider_raw or "Unknown Provider",
            "provider_type": "unknown",
            "canonical_tool_name": tool_name or domain or "unknown_tool",
            "normalized_model_family": _model_family(model_name),
            "confidence_hint": "low",
            "matched_on": [],
            "domain": domain,
            "source_surface": surface,
            "default_risk_hint": "HIGH",
            "trust_level": "unknown",
            "surface_policy_mode": unknown_capability.get("surface_policy_mode"),
            "enforcement_supported_for_source": bool(unknown_capability.get("enforcement_supported_for_source")),
            "monitoring_only_for_source": bool(unknown_capability.get("monitoring_only_for_source")),
            "behavior_profile": unknown_capability.get("behavior_profile"),
            "provider_capability": unknown_capability,
        }

    confidence_hint = "low"
    if best_score >= 80:
        confidence_hint = "high"
    elif best_score >= 40:
        confidence_hint = "medium"

    canonical_tool_name = tool_name or (best.known_tool_names[0] if best.known_tool_names else best.canonical_name)
    capability = provider_surface_capability(best.provider_id, source_surface=surface)
    return {
        "catalog_match": True,
        "provider_id": best.provider_id,
        "provider_name": best.canonical_name,
        "provider_type": best.provider_type,
        "canonical_tool_name": canonical_tool_name,
        "normalized_model_family": _model_family(model_name),
        "confidence_hint": confidence_hint,
        "matched_on": best_reasons,
        "domain": domain,
        "source_surface": surface,
        "default_risk_hint": best.default_risk_hint,
        "trust_level": best.trust_level,
        "surface_policy_mode": capability.get("surface_policy_mode"),
        "enforcement_supported_for_source": bool(capability.get("enforcement_supported_for_source")),
        "monitoring_only_for_source": bool(capability.get("monitoring_only_for_source")),
        "behavior_profile": capability.get("behavior_profile"),
        "provider_capability": capability,
    }



# ---------------------------------------------------------------------------------------------------------------
# Network classification and catalogue lookups: the single server-side source of truth for "is this host AI?".
# ---------------------------------------------------------------------------------------------------------------

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # nosec B104 - a set of loopback names to recognise, not a bind address

# Request paths that are specific to LLM / generative-AI APIs (OpenAI-compatible, Anthropic, Gemini, Azure OpenAI).
AI_API_PATH_MARKERS: tuple[str, ...] = (
    "/v1/chat/completions",
    "/chat/completions",
    "/v1/completions",
    "/v1/messages",
    "/v1/responses",
    "/v1/embeddings",
    "/v1/images/generations",
    "/v1/audio/transcriptions",
    "/v1/audio/speech",
    ":generatecontent",
    ":streamgeneratecontent",
    "/openai/deployments/",
    "/backend-api/conversation",
)
# Hostname fragments that are explicit AI indicators on their own (substring of a label).
AI_HOST_STRONG_FRAGMENTS: tuple[str, ...] = ("llm", "gpt", "openai", "anthropic", "genai", "chatbot")
# Whole hostname labels (split on "." and "-") that make a host look AI-related, without being conclusive.
AI_HOST_WEAK_TOKENS = frozenset(
    {"ai", "copilot", "assistant", "inference", "agent", "agents", "gemini", "claude", "mistral", "llama", "bot"}
)
# Secure-web-gateway / proxy URL categories that vendors use for generative AI.
AI_PROXY_CATEGORIES = frozenset(
    {
        "generative ai",
        "generative_ai",
        "generative-ai",
        "genai",
        "gen_ai",
        "ai_chat",
        "ai chat",
        "ai chatbot",
        "ai_ml_apps",
        "artificial intelligence",
        "artificial_intelligence",
        "chatbot",
        "llm",
        "model_api",
    }
)
# Keyword hints the browser extension may use for domains outside the catalogue (sent through policy sync).
EXTENSION_AI_DOMAIN_HINTS: tuple[str, ...] = (
    "openai",
    "chatgpt",
    "anthropic",
    "claude",
    "gemini",
    "copilot",
    "perplexity",
    "mistral",
    "huggingface",
    "deepseek",
    "llm",
    "gpt",
    "genai",
)


def _is_browser_matchable(pattern: str) -> bool:
    p = _norm(pattern)
    if not p or p in LOCAL_HOSTS:
        return False
    body = p[2:] if p.startswith("*.") else p
    return "*" not in body


def _apex(pattern: str) -> str:
    p = _norm(pattern)
    return p[2:] if p.startswith("*.") else p


def catalog_entry(provider_id: str | None) -> ProviderCatalogObject | None:
    wanted = _norm(provider_id)
    if not wanted:
        return None
    return next((entry for entry in CATALOG if entry.provider_id == wanted), None)


def entry_ai_domains(entry: ProviderCatalogObject) -> list[str]:
    """The AI-only domains of one entry in the suffix-match form the browser extension uses
    (``*.chatgpt.com`` -> ``chatgpt.com``). Shared hosts, local hosts and label wildcards are left out."""
    out: list[str] = []
    for pattern in entry.known_domains:
        if _is_browser_matchable(pattern):
            domain = _apex(pattern)
            if domain not in out:
                out.append(domain)
    return out


@lru_cache(maxsize=1)
def _all_ai_domains() -> tuple[str, ...]:
    out: set[str] = set()
    for entry in CATALOG:
        out.update(entry_ai_domains(entry))
    return tuple(sorted(out))


def ai_domains() -> list[str]:
    """Every AI-only domain in the catalogue (suffix-match form); the extension's discovery list."""
    return list(_all_ai_domains())


@lru_cache(maxsize=1)
def _all_shared_domains() -> tuple[str, ...]:
    out: set[str] = set()
    for entry in CATALOG:
        out.update(_apex(pattern) for pattern in entry.shared_domains if _is_browser_matchable(pattern))
    return tuple(sorted(out))


def shared_host_domains() -> list[str]:
    """Hosts that carry AI features but also non-AI traffic; never AI evidence on their own."""
    return list(_all_shared_domains())


def _best_known_match(domain: str) -> tuple[ProviderCatalogObject, str] | None:
    best: tuple[ProviderCatalogObject, str] | None = None
    best_rank = (-1, -1)
    for entry in CATALOG:
        for pattern in entry.known_domains:
            if _norm(pattern) in LOCAL_HOSTS:
                continue
            if _domain_matches(pattern, domain):
                # Exact hosts beat wildcards; longer patterns beat shorter ones.
                rank = (0 if "*" in pattern else 1, len(pattern))
                if rank > best_rank:
                    best, best_rank = (entry, pattern), rank
    return best


def _shared_match(domain: str) -> tuple[ProviderCatalogObject, str] | None:
    for entry in CATALOG:
        for pattern in entry.shared_domains:
            if _domain_matches(pattern, domain):
                return entry, pattern
    return None


def is_shared_host(domain: str | None) -> bool:
    host = _extract_domain(domain)
    if not host:
        return False
    return _best_known_match(host) is None and _shared_match(host) is not None


def _host_tokens(host: str) -> list[str]:
    return [token for token in re.split(r"[.\-_]", host) if token]


def ai_host_heuristic(host: str | None) -> str | None:
    """'strong' / 'weak' / None for a host outside the catalogue."""
    h = _norm(host)
    if not h or h in LOCAL_HOSTS:
        return None
    labels = h.split(".")
    registrable = labels[:-1] if len(labels) > 1 else labels
    if any(fragment in label for label in registrable for fragment in AI_HOST_STRONG_FRAGMENTS):
        return "strong"
    # api.<something with "ai">.<tld>: e.g. api.someai.com, api.models.ai
    if len(labels) >= 3 and labels[0] == "api" and ("ai" in labels[1] or labels[-1] == "ai"):
        return "strong"
    if labels[-1] == "ai" and len(labels) >= 2:
        return "weak"
    if any(token in AI_HOST_WEAK_TOKENS for token in _host_tokens(".".join(registrable))):
        return "weak"
    return None


def ai_path_heuristic(url_or_path: str | None) -> bool:
    path = _path_text(url_or_path)
    return bool(path) and any(marker in path for marker in AI_API_PATH_MARKERS)


def classify_destination(
    domain: str | None,
    url_or_path: str | None = None,
    *,
    category_hint: str | None = None,
) -> dict[str, Any]:
    """Classify one network destination (DNS query, proxy request, exported connection).

    verdict:
      ``catalog_ai``   - an AI-only catalogue domain, or a shared host with an AI-specific path: promote.
      ``ai_heuristic`` - not in the catalogue, but explicit AI evidence (LLM API path, llm/gpt host, AI proxy
                         category): promote as an unknown AI application.
      ``ai_candidate`` - AI-looking but inconclusive (.ai TLD, "assistant"/"ai" labels): review queue, low severity.
      ``shared_host``  - slack.com, notion.so, salesforce.com, m365.cloud.microsoft ... without AI evidence: ignore.
      ``non_ai``       - nothing AI about it: ignore.
    """
    host = _extract_domain(domain) or _extract_domain(url_or_path)
    path = _path_text(url_or_path)
    result: dict[str, Any] = {
        "domain": host,
        "verdict": "non_ai",
        "provider_id": None,
        "provider_name": None,
        "vendor": None,
        "category": None,
        "matched_pattern": None,
        "shared_host": False,
        "reasons": [],
    }
    if not host:
        return result

    def _with_entry(entry: ProviderCatalogObject, pattern: str, verdict: str, reason: str) -> dict[str, Any]:
        result.update(
            verdict=verdict,
            provider_id=entry.provider_id,
            provider_name=entry.canonical_name,
            vendor=entry.vendor,
            category=entry.category,
            matched_pattern=pattern,
        )
        result["reasons"].append(reason)
        return result

    known = _best_known_match(host)
    if known is not None:
        return _with_entry(known[0], known[1], "catalog_ai", "catalog_ai_domain")

    shared = _shared_match(host)
    if shared is not None:
        entry, pattern = shared
        result["shared_host"] = True
        if path and entry.ai_paths and _contains_any(path, entry.ai_paths):
            return _with_entry(entry, pattern, "catalog_ai", "shared_host_ai_path")
        result.update(verdict="shared_host", matched_pattern=pattern, vendor=entry.vendor)
        result["reasons"].append("shared_host_without_ai_evidence")
        return result

    if ai_path_heuristic(path):
        result.update(verdict="ai_heuristic")
        result["reasons"].append("ai_api_path")
        return result
    if host in LOCAL_HOSTS:
        return result
    host_signal = ai_host_heuristic(host)
    if host_signal == "strong":
        result.update(verdict="ai_heuristic")
        result["reasons"].append("ai_hostname")
        return result
    if _norm(category_hint) in AI_PROXY_CATEGORIES:
        result.update(verdict="ai_heuristic")
        result["reasons"].append("ai_proxy_category")
        return result
    if host_signal == "weak":
        result.update(verdict="ai_candidate")
        result["reasons"].append("ai_looking_hostname")
    return result


def name_key(value: Any) -> str:
    """Normalized product-name key ("Anthropic Claude" -> "anthropic_claude")."""
    return re.sub(r"[^a-z0-9]+", "_", _norm(value)).strip("_")


@lru_cache(maxsize=1)
def _name_index() -> dict[str, tuple[str, ...]]:
    index: dict[str, list[str]] = {}
    for entry in CATALOG:
        for key in sorted(names_for_entry(entry)):
            if entry.provider_id not in index.setdefault(key, []):
                index[key].append(entry.provider_id)
    return {key: tuple(values) for key, values in index.items()}


def names_for_entry(entry: ProviderCatalogObject) -> set[str]:
    """Normalized names (provider id, canonical name, aliases, tool names) a registered AI system may use."""
    names = (entry.provider_id, entry.canonical_name, *entry.aliases, *entry.known_tool_names)
    return {key for key in (name_key(name) for name in names) if key}


def entries_for_name(name: str | None) -> list[ProviderCatalogObject]:
    """Catalogue entries a free-text product name refers to ("Claude", "ChatGPT", "Microsoft Copilot")."""
    key = name_key(name)
    if not key:
        return []
    return [entry for entry in (catalog_entry(pid) for pid in _name_index().get(key, ())) if entry is not None]
