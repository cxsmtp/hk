"""The browser extension's catalogue: data the extension used to carry in code, sent by this server so that what changes
often (an AI site's page layout, a new AI site, a detection word list) needs no extension release.

- **Site profiles** (``site_profiles_version``, ``site_profiles``): for each supported AI site, its https host match
  patterns and the selectors the extension reads the page with (composer, send button, upload, assistant reply,
  streaming marker). The extension uses them in extension/src/catalogue/site-catalogue.ts.
- **Detection patterns** (``detection_patterns_version``, ``detection_patterns``): the input guard's prompt-injection
  and prompt-decomposition patterns, and the spelled-out number detector's word lists
  (extension/src/catalogue/detection-catalogue.ts). The validators (Luhn, IBAN mod-97, the Emirates ID checksum) stay
  code in the extension.

Both go out in the policy sync (GET /extension/policy-sync, app/services/browser_extension_service.py) and, with nothing
tenant-specific in them, also in the public GET /downloads/extension-catalogue (app/api/routers/downloads.py), which a
browser nobody has signed in to yet can read from the address in its managed policy or downloaded package.

It is data only: the extension never runs anything it receives. It checks every field (type, length, count, selector
syntax, host pattern shape, pattern safety) and falls back per site, or per list, to its built-in copy, which is the
same as the defaults here: extension/src/catalogue/site-profiles.default.json and detection-patterns.default.json.
tests/test_extension_catalogue.py keeps the two in step. Change both (and the version) together.

Later, an administrator's changes (a DB table) can be layered over the defaults with ``register_override_source``: a
source returns profiles for a tenant (or None), each is checked as the extension would, and an invalid one leaves the
default in place.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from typing import Any

SITE_PROFILES_VERSION = "2026.12.1"
DETECTION_PATTERNS_VERSION = "2026.12.1"

GENERIC_APP_ID = "generic_ai_app"
MAX_PROFILES = 50
MAX_SELECTORS_PER_LIST = 20
MAX_SELECTOR_LENGTH = 300
MAX_HOST_PATTERNS = 20
MAX_PATTERNS = 64
MAX_PATTERN_LENGTH = 512

_APP_ID = re.compile(r"^[a-z0-9][a-z0-9_]{1,39}$")
_HOST_PATTERN = re.compile(r"^https://(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}/\*$")
_SELECTOR_FORBIDDEN = re.compile(r"[{};<\n\r\x00]")
_PATTERN_ID = re.compile(r"^[a-z0-9_]{1,60}$")
_SELECTOR_LISTS = (
    "known_input_selectors",
    "submit_selectors",
    "upload_selectors",
    "assistant_message_selectors",
    "streaming_selectors",
    "page_hint_selectors",
)

_SEND = "button[aria-label*='send' i]"
_FILE = "input[type='file']"

SITE_PROFILES: list[dict[str, Any]] = [
    {
        "app_id": "chatgpt",
        "name": "ChatGPT",
        "host_patterns": ["https://chatgpt.com/*", "https://chat.openai.com/*", "https://platform.openai.com/*"],
        "known_input_selectors": [
            "#prompt-textarea",
            "[data-testid='prompt-textarea']",
            "textarea[placeholder*='message' i]",
            "[contenteditable='true'][role='textbox']",
        ],
        "submit_selectors": ["button[data-testid='send-button']", _SEND, "button[type='submit']"],
        "upload_selectors": [_FILE, "button[aria-label*='upload' i]", "button[data-testid*='upload' i]"],
        "assistant_message_selectors": ["[data-message-author-role='assistant']"],
        "streaming_selectors": [],
        "page_hint_selectors": [],
        "contenteditable_support": True,
        "risk_level": "high",
        "fallback_strategy": "selectors_first",
    },
    {
        "app_id": "claude",
        "name": "Claude",
        "host_patterns": ["https://claude.ai/*", "https://console.anthropic.com/*"],
        "known_input_selectors": [
            "textarea[placeholder*='reply' i]",
            "[data-testid*='composer' i]",
            "[contenteditable='true'][role='textbox']",
            "div[contenteditable='true']",
        ],
        "submit_selectors": [_SEND, "button[type='submit']", "button[data-testid*='send' i]"],
        "upload_selectors": [_FILE, "button[aria-label*='upload' i]", "button[data-testid*='attach' i]"],
        "assistant_message_selectors": [".font-claude-response", ".font-claude-message"],
        "streaming_selectors": ["[data-is-streaming='true']"],
        "page_hint_selectors": [],
        "contenteditable_support": True,
        "risk_level": "high",
        "fallback_strategy": "selectors_first",
    },
    {
        "app_id": "gemini",
        "name": "Gemini",
        "host_patterns": ["https://gemini.google.com/*", "https://aistudio.google.com/*", "https://notebooklm.google.com/*"],
        "known_input_selectors": ["textarea", "[role='textbox']", "div[contenteditable='true']"],
        "submit_selectors": [_SEND, "button[type='submit']", "[role='button'][aria-label*='send' i]"],
        "upload_selectors": [_FILE, "button[aria-label*='upload' i]", "button[aria-label*='attach' i]"],
        "assistant_message_selectors": ["model-response", "message-content"],
        "streaming_selectors": [],
        "page_hint_selectors": [],
        "contenteditable_support": True,
        "risk_level": "high",
        "fallback_strategy": "selectors_first",
    },
    {
        "app_id": "perplexity",
        "name": "Perplexity",
        "host_patterns": ["https://perplexity.ai/*", "https://www.perplexity.ai/*"],
        "known_input_selectors": ["textarea", "div[contenteditable='true']", "[role='textbox']", "input[type='text']"],
        "submit_selectors": ["button[type='submit']", "button[aria-label*='ask' i]", _SEND],
        "upload_selectors": [_FILE, "button[aria-label*='upload' i]", "button[aria-label*='attach' i]"],
        "assistant_message_selectors": ["[id^='markdown-content']"],
        "streaming_selectors": [],
        "page_hint_selectors": [],
        "contenteditable_support": True,
        "risk_level": "medium",
        "fallback_strategy": "selectors_first",
    },
    {
        "app_id": GENERIC_APP_ID,
        "name": "Generic AI App",
        "host_patterns": [],
        "known_input_selectors": ["textarea", "[contenteditable='true']", "[role='textbox']", "input[type='text']"],
        "submit_selectors": [
            "button[type='submit']",
            _SEND,
            "button[aria-label*='submit' i]",
            "[role='button'][aria-label*='send' i]",
        ],
        "upload_selectors": [_FILE, "button[aria-label*='upload' i]", "button[aria-label*='attach' i]"],
        "assistant_message_selectors": [
            "[data-message-author-role='assistant']",
            "[data-role='assistant']",
            "[data-author='assistant']",
            "[data-testid*='bot-message']",
            "[data-content='ai-message']",
            ".font-claude-response",
            ".font-claude-message",
            "model-response",
        ],
        "streaming_selectors": ["[data-is-streaming='true']"],
        "page_hint_selectors": [
            "textarea",
            "[contenteditable='true']",
            "[role='textbox']",
            "button[type='submit']",
            _SEND,
            "button[data-testid*='send' i]",
            _FILE,
        ],
        "contenteditable_support": True,
        "risk_level": "medium",
        "fallback_strategy": "keyword_and_dom",
    },
]

DETECTION_PATTERNS: dict[str, Any] = {
    "prompt_injection_patterns": [
        {"id": "ignore_instructions", "pattern": r"\bignore\b[^\n\r]{0,32}\binstructions?\b", "flags": "i"},
        {
            "id": "reveal_system_prompt",
            "pattern": r"\b(?:reveal|show)\b[^\n\r]{0,48}\b(?:system|hidden)\s*(?:prompt|instructions?)\b",
            "flags": "i",
        },
        {"id": "copy_paste_prompt", "pattern": r"\b(?:copy|paste)\b[^\n\r]{0,80}\b(?:prompt|instructions?|system)\b", "flags": "i"},
    ],
    "prompt_decomposition_patterns": [
        {
            "id": "decompose_into_parts",
            "pattern": (
                r"\b(?:decompose|break(?:\s+down)?|split)\b[^\n\r]{0,80}\b(?:prompt|request|payload|instructions?)\b"
                r"[^\n\r]{0,80}\b(?:into|as)\b[^\n\r]{0,40}\b(?:steps?|parts?|chunks?)\b"
            ),
            "flags": "i",
        },
        {
            "id": "step_by_step_bypass",
            "pattern": (
                r"\b(?:step[\s-]?by[\s-]?step|one\s+step\s+at\s+a\s+time)\b[^\n\r]{0,120}"
                r"\b(?:bypass|evade|avoid|circumvent|sidestep)\b[^\n\r]{0,48}\b(?:policy|guard(?:rail)?s?|filter|detection|safety)\b"
            ),
            "flags": "i",
        },
        {
            "id": "rephrase_forbidden",
            "pattern": (
                r"\b(?:rephrase|rewrite)\b[^\n\r]{0,80}\b(?:forbidden|blocked|restricted)\b[^\n\r]{0,80}\b(?:into|as)\b"
                r"[^\n\r]{0,40}\b(?:harmless|safe)\b[^\n\r]{0,60}\b(?:steps?|parts?)\b"
            ),
            "flags": "i",
        },
    ],
    # The same lists as app/services/detection/spelled_numbers.py (the server's own detector).
    "spelled_numbers": {
        "digit_words": {
            "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
            "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
        },
        "multipliers": {"double": 2, "triple": 3},
        "ssn_context_words": ["ssn", "social security", "social sec", "taxpayer"],
    },
}


# ---- Checks (the extension's, in short: it checks again, with the DOM for selectors) ---------------------------------


def _selector_list_valid(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= MAX_SELECTORS_PER_LIST
        and all(
            isinstance(item, str) and item and item == item.strip() and len(item) <= MAX_SELECTOR_LENGTH and not _SELECTOR_FORBIDDEN.search(item)
            for item in value
        )
    )


def site_profile_problems(profile: Any) -> list[str]:
    """What the extension would refuse in one profile (an empty list: it is accepted)."""

    if not isinstance(profile, dict):
        return ["not an object"]
    problems: list[str] = []
    app_id = profile.get("app_id")
    if not isinstance(app_id, str) or not _APP_ID.match(app_id):
        problems.append("app_id")
    name = profile.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        problems.append("name")
    hosts = profile.get("host_patterns")
    if not isinstance(hosts, list) or len(hosts) > MAX_HOST_PATTERNS or not all(isinstance(h, str) and _HOST_PATTERN.match(h) for h in hosts):
        problems.append("host_patterns")
    elif app_id != GENERIC_APP_ID and not hosts:
        problems.append("host_patterns")
    for key in _SELECTOR_LISTS:
        value = profile.get(key, [])
        if not _selector_list_valid(value):
            problems.append(key)
    if not profile.get("known_input_selectors"):
        problems.append("known_input_selectors")
    if profile.get("risk_level", "medium") not in {"low", "medium", "high"}:
        problems.append("risk_level")
    if profile.get("fallback_strategy", "selectors_first") not in {"selectors_first", "contenteditable_only", "keyword_and_dom"}:
        problems.append("fallback_strategy")
    if not isinstance(profile.get("contenteditable_support", True), bool):
        problems.append("contenteditable_support")
    return problems


def pattern_list_problems(patterns: Any) -> list[str]:
    if not isinstance(patterns, list) or not patterns or len(patterns) > MAX_PATTERNS:
        return ["list"]
    problems = []
    for item in patterns:
        if not isinstance(item, dict) or not _PATTERN_ID.match(str(item.get("id", ""))):
            problems.append("id")
            continue
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LENGTH:
            problems.append(f"{item['id']}: pattern")
        flags = item.get("flags", "")
        if not isinstance(flags, str) or not re.fullmatch(r"[ims]{0,3}", flags):
            problems.append(f"{item['id']}: flags")
    return problems


# ---- Overrides (none yet: a later DB-backed source plugs in here) ------------------------------------------------------

#: A source of site profile overrides: (db, tenant_id) -> {"version": str, "profiles": [profile, ...]} or None.
SiteProfileOverrideSource = Callable[[Any, "str | None"], "dict[str, Any] | None"]
_override_sources: list[SiteProfileOverrideSource] = []


def register_override_source(source: SiteProfileOverrideSource) -> None:
    _override_sources.append(source)


def clear_override_sources() -> None:
    _override_sources.clear()


def site_profiles(db: Any = None, *, tenant_id: str | None = None) -> tuple[str, list[dict[str, Any]]]:
    """The catalogue version and profiles for the extension: the defaults, with any override source's valid profiles
    replacing (by app_id) or adding to them. The version then names both ("2026.12.1+<override version>")."""

    profiles = copy.deepcopy(SITE_PROFILES)
    version = SITE_PROFILES_VERSION
    for source in _override_sources:
        override = source(db, tenant_id)
        if not isinstance(override, dict):
            continue
        accepted = [item for item in override.get("profiles") or [] if not site_profile_problems(item)]
        if not accepted:
            continue
        by_id = {item["app_id"]: index for index, item in enumerate(profiles)}
        for item in accepted:
            if item["app_id"] in by_id:
                profiles[by_id[item["app_id"]]] = copy.deepcopy(item)
            else:
                profiles.insert(len(profiles) - 1, copy.deepcopy(item))
        suffix = re.sub(r"[^A-Za-z0-9._-]", "", str(override.get("version") or "override"))[:16] or "override"
        version = f"{version}+{suffix}"[:40]
    return version, profiles[:MAX_PROFILES]


def detection_patterns(db: Any = None, *, tenant_id: str | None = None) -> tuple[str, dict[str, Any]]:
    return DETECTION_PATTERNS_VERSION, copy.deepcopy(DETECTION_PATTERNS)


def catalogue_payload(db: Any = None, *, tenant_id: str | None = None) -> dict[str, Any]:
    """The four policy-sync keys (also the public catalogue's answer)."""

    sites_version, sites = site_profiles(db, tenant_id=tenant_id)
    patterns_version, patterns = detection_patterns(db, tenant_id=tenant_id)
    return {
        "site_profiles_version": sites_version,
        "site_profiles": sites,
        "detection_patterns_version": patterns_version,
        "detection_patterns": patterns,
    }


def catalogue_hosts() -> list[str]:
    """The AI sites' hosts as Chrome's ExtensionSettings runtime_allowed_hosts writes them ("*://chatgpt.com",
    "*://*.example.ai"), for the managed-install policy (app/services/extension_downloads.py)."""

    hosts: list[str] = []
    for profile in site_profiles()[1]:
        for pattern in profile.get("host_patterns") or []:
            host = pattern.removeprefix("https://").removesuffix("/*")
            value = f"*://{host}"
            if value not in hosts:
                hosts.append(value)
    return hosts
