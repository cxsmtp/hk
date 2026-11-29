"""The platform's own default pattern for the sensitive-data guardian, and the keyword-only patterns it replaced.

Earlier defaults matched the *names* of data types ("credit card", "SSN", "API key", "secret", "confidential"), so a
question such as "What is a typical credit card APR?" was blocked, or sent as "What is a typical [CUSTOM-1] APR?". A
word is not sensitive data; a card number, an SSN, a key or a password is. The default now matches values only.

Policy versions saved before this change still carry the old keyword pattern in their guardian contracts. Those exact
strings were written by the platform, never by a tenant, so ``upgrade_platform_default_pattern`` swaps them for the
value pattern wherever a guardian condition is evaluated. Any other pattern, including a tenant's own keyword, is
returned unchanged and keeps working as configured.
"""

from __future__ import annotations

# Values, not words: an SSN, a 13-19 digit card-like number, a private-key block, well-known key prefixes, or a
# credential assignment ("api_key = ...", "password: ...").
SENSITIVE_VALUE_PATTERN = (
    r"(?i)(?:(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"
    r"|(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:sk|rk)-[A-Za-z0-9_-]{16,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36}\b"
    r"|\b(?:api[_-]?key|access[_-]?token|secret|token|password|passwd)\s*[:=]\s*['\"]?[^\s'\"]{8,})"
)

# Keyword-only patterns the platform itself shipped in default and pilot guardian contracts.
LEGACY_PLATFORM_KEYWORD_PATTERNS = frozenset(
    {
        r"(?i)(ssn|credit card|api key|secret)",
        r"(?i)(api[_\s-]?key|secret|private\s*key|token|ssn|credit\s*card)",
    }
)

# Platform-default patterns of the sensitive-data guardian. The browser extension does not need them in its synced
# policy: its built-in detectors (Luhn-checked cards, SSNs, keys, credentials) cover the same values more precisely.
PLATFORM_DEFAULT_SENSITIVE_PATTERNS = LEGACY_PLATFORM_KEYWORD_PATTERNS | {SENSITIVE_VALUE_PATTERN}


def upgrade_platform_default_pattern(value: object) -> object:
    """The value pattern in place of a legacy platform keyword pattern; anything else unchanged."""

    if isinstance(value, str) and value.strip() in LEGACY_PLATFORM_KEYWORD_PATTERNS:
        return SENSITIVE_VALUE_PATTERN
    return value


def is_platform_default_sensitive_pattern(value: object) -> bool:
    return isinstance(value, str) and value.strip() in PLATFORM_DEFAULT_SENSITIVE_PATTERNS
