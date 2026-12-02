"""The platform's own default condition for the sensitive-data guardian, and the keyword-only patterns (and blocked
keywords) it no longer uses.

Earlier defaults matched the *names* of data types ("credit card", "SSN", "API key", "secret", "confidential"), so a
question such as "What is a typical credit card APR?" was blocked, or sent as "What is a typical [CUSTOM-1] APR?". A
word is not sensitive data; a card number, an SSN, a key or a password is. The default now matches values only.

Payment cards are not in the regex: a bare 13-19 digit run is just as often an epoch-ms timestamp, an order id or a
reference number. ``contains_payment_card`` finds them in code instead (Luhn check plus a known card network prefix,
as the structured DLP detector does).

Policy versions saved before this change still carry the old keyword pattern in their guardian contracts. Those exact
strings were written by the platform, never by a tenant, so ``match_platform_default_pattern`` evaluates them (and the
current default) as the value check wherever a guardian condition is evaluated. Any other pattern, including a tenant's
own keyword, is left to the caller and keeps working as configured.
"""

from __future__ import annotations

import re

from app.services.detection.spelled_numbers import find_spelled_number_values
from app.services.detection.structured import card_brand, digits_of, luhn_valid

# Values, not words: an SSN, a private-key block, well-known key prefixes, or a credential assignment
# ("api_key = ...", "password: ..."). Cards: contains_payment_card.
SENSITIVE_VALUE_PATTERN = (
    r"(?i)(?:(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:sk|rk)-[A-Za-z0-9_-]{16,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36}\b"
    r"|\b(?:api[_-]?key|access[_-]?token|secret|token|password|passwd)\s*[:=]\s*['\"]?[^\s'\"]{8,})"
)
_SENSITIVE_VALUE_RE = re.compile(SENSITIVE_VALUE_PATTERN)

# Card-shaped candidates only; each one must still pass contains_payment_card's checks.
_CARD_CANDIDATE_RE = re.compile(r"(?<![\d\-.])(?:\d[ \-]?){12,18}\d(?!\d)")

# Keyword-only patterns the platform itself shipped in default and pilot guardian contracts.
LEGACY_PLATFORM_KEYWORD_PATTERNS = frozenset(
    {
        r"(?i)(ssn|credit card|api key|secret)",
        r"(?i)(api[_\s-]?key|secret|private\s*key|token|ssn|credit\s*card)",
    }
)

# Phrases the platform itself once added to every tenant's synced blocked keywords (browser_extension_service's
# DEFAULT_BLOCKED_KEYWORDS). Mentioning them ("is this internal only?", "what does 'do not disclose'
# mean in an NDA?") is not sharing anything, and a blocked keyword blocks the whole prompt, so they are no longer added.
# They were never stored in a policy version: every policy synced from then on, whenever it was created, leaves them
# out. A tenant that adds one of them to its own guardian keeps it, as configured.
LEGACY_PLATFORM_BLOCKED_KEYWORDS = frozenset({"internal only", "do not disclose"})

# Platform-default patterns of the sensitive-data guardian. The browser extension does not need them in its synced
# policy: its built-in detectors (Luhn-checked cards, SSNs, keys, credentials) cover the same values more precisely.
PLATFORM_DEFAULT_SENSITIVE_PATTERNS = LEGACY_PLATFORM_KEYWORD_PATTERNS | {SENSITIVE_VALUE_PATTERN}


def is_platform_default_sensitive_pattern(value: object) -> bool:
    return isinstance(value, str) and value.strip() in PLATFORM_DEFAULT_SENSITIVE_PATTERNS


def contains_payment_card(text: str) -> bool:
    """A Luhn-valid 13-19 digit number with a known card network prefix (not a timestamp, id or reference), written in
    digits or spelled out ("four one one one ...", spelled_numbers.py)."""

    for match in _CARD_CANDIDATE_RE.finditer(text or ""):
        digits = digits_of(match.group(0))
        if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and luhn_valid(digits) and card_brand(digits):
            return True
    return any(found.entity_type == "credit_card" for found in find_spelled_number_values(text or ""))


def contains_sensitive_value(text: str) -> bool:
    """A value from SENSITIVE_VALUE_PATTERN, a payment card, or a card, SSN, Emirates ID or IBAN spelled out in words
    or split up by filler (validated as the digits would be)."""

    value = text or ""
    return bool(_SENSITIVE_VALUE_RE.search(value)) or contains_payment_card(value) or bool(find_spelled_number_values(value))


def match_platform_default_pattern(expected: object, text: str) -> bool | None:
    """For the platform's own sensitive-data condition (current or legacy keyword form): whether ``text`` holds a
    sensitive value. ``None`` for any other pattern, which the caller evaluates as configured."""

    if not is_platform_default_sensitive_pattern(expected):
        return None
    return contains_sensitive_value(text)
