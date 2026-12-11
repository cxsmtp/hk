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
same as the defaults here: extension/src/catalogue/site-profiles.default.json (app/catalogue/site_profiles.json is a
signed copy) and detection-patterns.default.json.
tests/test_extension_catalogue.py keeps the two in step. Change both (and the version) together.

The built-in site profiles are a signed file shipped with the server (app/catalogue/site_profiles.json, checked against
the pinned keys below). Administrators layer their own over it on Deployments → AI sites (extension_ai_sites, migration
0130; app/services/extension_ai_sites_service.py): server-wide rows, then the tenant's, each checked as the extension
would. A row adds a site (a custom AI site), or turns a site off (``site_profiles_disabled``).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

logger = logging.getLogger(__name__)

DETECTION_PATTERNS_VERSION = "2026.12.1"

GENERIC_APP_ID = "generic_ai_app"
MAX_PROFILES = 50
MAX_SELECTORS_PER_LIST = 20
MAX_SELECTOR_LENGTH = 300
MAX_HOST_PATTERNS = 20
MAX_PATTERNS = 64
MAX_PATTERN_LENGTH = 512

_APP_ID = re.compile(r"^[a-z0-9][a-z0-9_]{1,39}$")
# https only, two labels or more, an optional leading "*.", and the whole path ("/*") or a path prefix ("/chat*",
# "/playground/*") for an AI app under one path of a larger site. The same as the extension's (site-catalogue.ts).
_HOST_PATTERN = re.compile(
    r"^https://(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}/(?:[a-z0-9._~-]{1,40}/){0,5}(?:[a-z0-9._~-]{1,40})?\*$"
)
_VERSION = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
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

# ---- The built-in catalogue, signed, shipped with the server ---------------------------------------------------------
#
# app/catalogue/site_profiles.json is the extension's built-in copy (extension/src/catalogue/site-profiles.default.json),
# signed with Ed25519 (app/catalogue/site_profiles.sig.json, made by scripts/sign_site_catalogue.py). The server checks
# the signature against the keys pinned here before it serves the file; a file changed without a new signature (or a
# signature by an unknown key) is not served, and the extension keeps its own built-in copy. The private key is never in
# the repository: a release that changes the catalogue signs it with the release key, or makes a new key with
# ``--new-key`` and pins its public key here.

CATALOGUE_DIR = Path(__file__).resolve().parents[1] / "catalogue"
CATALOGUE_FILE = CATALOGUE_DIR / "site_profiles.json"
CATALOGUE_SIGNATURE_FILE = CATALOGUE_DIR / "site_profiles.sig.json"
CATALOGUE_SIGNATURE_FORMAT = "hawk-site-catalogue-signature/v1"
#: key id (first 16 hex of the SHA-256 of the raw public key) -> raw Ed25519 public key, base64url.
CATALOGUE_SIGNING_KEYS: dict[str, str] = {
    "135f0c5da87ccb1f": "j0FOZImuzbWaNGbZwv1isifGS3WiJYT_xUW3Q9ZvWdM",
}


class CatalogueSignatureError(ValueError):
    pass


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(document: Any) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_catalogue(document: Any, envelope: Any, keys: dict[str, str] | None = None) -> None:
    """Raise CatalogueSignatureError unless ``envelope`` is a valid signature of ``document`` by a pinned key."""

    keys = CATALOGUE_SIGNING_KEYS if keys is None else keys
    if not isinstance(envelope, dict) or envelope.get("format") != CATALOGUE_SIGNATURE_FORMAT or envelope.get("alg") != "EdDSA":
        raise CatalogueSignatureError("not a site catalogue signature")
    public = keys.get(str(envelope.get("kid") or ""))
    if not public:
        raise CatalogueSignatureError("signed by a key this server does not know")
    message = _canonical(document)
    if envelope.get("digest") != hashlib.sha256(message).hexdigest():
        raise CatalogueSignatureError("the catalogue does not match its signature")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_b64url_decode(public)).verify(_b64url_decode(str(envelope.get("signature") or "")), message)
    except (InvalidSignature, ValueError) as error:
        raise CatalogueSignatureError("bad signature") from error


@dataclass(frozen=True)
class BuiltinCatalogue:
    version: str
    profiles: list[dict[str, Any]]
    #: "verified", or why the shipped file is not used.
    status: str


def load_builtin_catalogue(path: Path = CATALOGUE_FILE, signature_path: Path = CATALOGUE_SIGNATURE_FILE) -> BuiltinCatalogue:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        envelope = json.loads(signature_path.read_text(encoding="utf-8"))
        verify_catalogue(document, envelope)
        profiles = document.get("profiles")
        version = document.get("version")
        if not isinstance(version, str) or not _VERSION.match(version) or not isinstance(profiles, list):
            raise CatalogueSignatureError("malformed catalogue")
        bad = [str(item.get("app_id")) for item in profiles if site_profile_problems(item)]
        if bad:
            raise CatalogueSignatureError(f"profiles the extension would refuse: {', '.join(bad)[:200]}")
        return BuiltinCatalogue(version=version, profiles=profiles, status="verified")
    except (OSError, ValueError) as error:
        logger.error("extension_site_catalogue_not_used reason=%s", str(error)[:200])
        # Nothing from the file: the extension keeps its own built-in copy (it keeps sites the server does not name).
        return BuiltinCatalogue(version="unverified", profiles=[], status=str(error)[:200] or "unreadable")


_builtin: BuiltinCatalogue | None = None


def builtin_catalogue() -> BuiltinCatalogue:
    global _builtin
    if _builtin is None:
        _builtin = load_builtin_catalogue()
    return _builtin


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


def is_valid_host_pattern(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 200 and bool(_HOST_PATTERN.fullmatch(value))


def is_valid_app_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_APP_ID.fullmatch(value))


def selector_list_valid(value: Any) -> bool:
    return _selector_list_valid(value)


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
    if not isinstance(app_id, str) or not _APP_ID.fullmatch(app_id):
        problems.append("app_id")
    name = profile.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        problems.append("name")
    hosts = profile.get("host_patterns")
    if not isinstance(hosts, list) or len(hosts) > MAX_HOST_PATTERNS or not all(isinstance(h, str) and _HOST_PATTERN.fullmatch(h) for h in hosts):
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


# ---- The built-in catalogue in use, and what administrators layer over it ----------------------------------------------

_BUILTIN = builtin_catalogue()
#: The shipped catalogue's version and profiles (empty when its signature does not check out).
SITE_PROFILES_VERSION = _BUILTIN.version
SITE_PROFILES: list[dict[str, Any]] = _BUILTIN.profiles


def _layers(db: Any, tenant_id: str | None) -> list[dict[str, Any]]:
    """The administrators' rows (app/services/extension_ai_sites_service.py): the server-wide ones, then the tenant's."""

    if db is None:
        return []
    from app.services import extension_ai_sites_service

    try:
        return extension_ai_sites_service.catalogue_layers(db, tenant_id)
    except Exception:  # noqa: BLE001 - the catalogue never fails a policy sync: the built-in one stays
        logger.exception("extension_ai_sites_layers_failed tenant=%s", tenant_id)
        return []


def resolve_site_catalogue(db: Any = None, *, tenant_id: str | None = None) -> dict[str, Any]:
    """The catalogue for the extension: the signed built-in profiles, then the server-wide rows, then the tenant's (a
    tenant row wins over a server-wide one for the same site). A row with a valid profile replaces (by app_id) or adds a
    site; a row that is turned off takes the site out (``disabled``: the extension falls back to the generic profile).
    The version names the built-in catalogue and a digest of the rows ("2026.12.2_3f9a0c1d2e"), in the characters the
    extension accepts."""

    builtin = builtin_catalogue()
    # An unusable shipped file gives no profiles: the extension keeps its own copy, and only the administrators' sites go.
    profiles = copy.deepcopy(builtin.profiles)
    rows = _layers(db, tenant_id)
    state: dict[str, dict[str, Any]] = {}
    for row in rows:  # server-wide first, then the tenant's: the later one wins
        state[row["app_id"]] = row
    disabled: list[str] = []
    for app_id, row in state.items():
        if app_id == GENERIC_APP_ID:
            continue
        if not row.get("enabled", True):
            disabled.append(app_id)
            continue
        profile = row.get("profile")
        if not profile or site_profile_problems(profile):
            continue
        by_id = {item["app_id"]: index for index, item in enumerate(profiles)}
        if app_id in by_id:
            profiles[by_id[app_id]] = copy.deepcopy(profile)
        else:
            generic_at = next((index for index, item in enumerate(profiles) if item["app_id"] == GENERIC_APP_ID), len(profiles))
            profiles.insert(generic_at, copy.deepcopy(profile))
    profiles = [item for item in profiles if item["app_id"] not in disabled]
    version = builtin.version if builtin.profiles else "server"
    if rows:
        digest = hashlib.sha256(_canonical([[row["app_id"], row.get("enabled", True), row.get("profile")] for row in rows])).hexdigest()[:10]
        version = f"{version}_{digest}"[:40]
    return {"version": version, "profiles": profiles[:MAX_PROFILES], "disabled": sorted(disabled), "builtin_status": builtin.status}


def site_profiles(db: Any = None, *, tenant_id: str | None = None) -> tuple[str, list[dict[str, Any]]]:
    """The catalogue version and profiles for the extension (resolve_site_catalogue)."""

    resolved = resolve_site_catalogue(db, tenant_id=tenant_id)
    return resolved["version"], resolved["profiles"]


def detection_patterns(db: Any = None, *, tenant_id: str | None = None) -> tuple[str, dict[str, Any]]:
    return DETECTION_PATTERNS_VERSION, copy.deepcopy(DETECTION_PATTERNS)


def catalogue_payload(db: Any = None, *, tenant_id: str | None = None) -> dict[str, Any]:
    """The four policy-sync keys (also the public catalogue's answer)."""

    sites = resolve_site_catalogue(db, tenant_id=tenant_id)
    patterns_version, patterns = detection_patterns(db, tenant_id=tenant_id)
    return {
        "site_profiles_version": sites["version"],
        "site_profiles": sites["profiles"],
        # Sites an administrator turned off (Deployments → AI sites): the extension uses the generic profile there.
        "site_profiles_disabled": sites["disabled"],
        "detection_patterns_version": patterns_version,
        "detection_patterns": patterns,
    }


def runtime_host(pattern: str) -> str:
    """"https://huggingface.co/chat*" -> "*://huggingface.co" (runtime_allowed_hosts takes hosts, not paths)."""

    return "*://" + pattern.removeprefix("https://").split("/", 1)[0]


def catalogue_hosts(db: Any = None, *, tenant_id: str | None = None) -> list[str]:
    """The AI sites' hosts as Chrome's ExtensionSettings runtime_allowed_hosts writes them ("*://chatgpt.com",
    "*://*.example.ai"), for the managed-install policy (app/services/extension_downloads.py). With a session, the
    administrators' sites too (server-wide, and the tenant's when one is named)."""

    hosts: list[str] = []
    for profile in site_profiles(db, tenant_id=tenant_id)[1]:
        for pattern in profile.get("host_patterns") or []:
            value = runtime_host(pattern)
            if value not in hosts:
                hosts.append(value)
    return hosts
