"""output.sensitive_data: does the answer reveal sensitive data?

Uses the platform's full detector set: the validated structured detectors of the DLP engine (cards with Luhn, IBANs
with their checksum, national IDs, SSNs, passports, API keys, private keys, credentials, dates of birth), including
numbers spelled out in words, split up, homoglyph-folded or hidden in base64/hex, plus the long-standing entity
patterns and the document categories / exact-data-match fingerprints of sensitive_data_detection_service.

Found values with a position are cut out of the answer ("redact"); values that have no position in the answer (found
only inside an encoded segment) or whole-document categories cannot be cut out, so a "redact" action becomes "block"
for them. The redacted answer is scanned again; if anything is still found, the answer is blocked.
"""

from __future__ import annotations

import re
from typing import Any

from app.services.detection.data_types import HIGH_RISK_IDENTIFIER_TYPES
from app.services.output_guardrails.profile import WITHHELD_MESSAGE, Profile
from app.services.output_guardrails.types import CHECK_SENSITIVE_DATA, CheckRequest, CheckResult

# Types that are sensitive wherever they appear.
HIGH_RISK_TYPES = frozenset(
    {"credit_card", "iban", "emirates_id", "us_ssn", "uk_nino", "passport", "api_key", "private_key", "credential", "bank_account", "exact_data_match"}
    | HIGH_RISK_IDENTIFIER_TYPES
)
# Contact and identity details: sensitive, but often legitimately in an answer (a support address): the profile's
# allowlist exempts known ones.
CONTACT_TYPES = frozenset({"email", "phone", "date_of_birth", "ip_address"})
REPORTED_TYPES = HIGH_RISK_TYPES | CONTACT_TYPES

# Long-standing patterns of the gateway (secrets written as assignments, bearer tokens), which the structured detectors
# report as "credential" only in some forms.
_EXTRA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("credential", re.compile(r"\b(?:password|passwd|pwd|secret|api[_\s-]?key|token)\s*[:=]\s*\S{6,}", re.IGNORECASE)),
    ("credential", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----")),
)


def _findings(text: str) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """(span findings, types found without a position, sensitive document categories)."""
    from app.services.detection import dlp_engine
    from app.services.detection.profile import REPORT_MIN_CONFIDENCE, current_profile

    profile = current_profile()
    spans: list[dict[str, Any]] = []
    unplaced: list[str] = []
    try:
        scan = dlp_engine.scan(text, profile=profile)
    except Exception:  # noqa: BLE001 - the patterns below still apply
        scan = None
    categories: list[str] = []
    if scan is not None:
        for finding in scan.reportable(REPORT_MIN_CONFIDENCE):
            if finding.entity_type not in REPORTED_TYPES:
                continue
            span = scan.original_span(finding)
            if span is None:
                unplaced.append(finding.entity_type)
                continue
            start, end = span
            spans.append(
                {
                    "type": finding.entity_type,
                    "start": start,
                    "end": end,
                    "confidence": round(float(finding.confidence), 3),
                    "obfuscated": "obfuscated" in finding.reasons,
                }
            )
        for hit in scan.edm_matches:
            del hit
            unplaced.append("exact_data_match")
        for name in scan.detected_categories(profile):
            # Whole-document categories such as source code or financial statements are often what an application
            # is for; only credentials and the tenant's own dictionaries / fingerprints count as a disclosure here.
            if name == "credentials" or name.startswith(("custom:", "edm:")):
                categories.append(name)
    for entity_type, pattern in _EXTRA_PATTERNS:
        for match in pattern.finditer(text):
            spans.append({"type": entity_type, "start": match.start(), "end": match.end(), "confidence": 0.9, "obfuscated": False})
    # Entity patterns of the detection service that the structured detectors do not cover in every form (UAE IBAN and
    # Emirates ID layouts, labelled account and passport numbers, keyword-less cloud keys).
    try:
        from app.services import sensitive_data_detection_service as sdd

        service_patterns = (
            ("emirates_id", sdd.EMIRATES_ID_STRICT_PATTERN, 0),
            ("iban", sdd.UAE_IBAN_PATTERN, 0),
            ("passport", sdd.PASSPORT_LABEL_PATTERN, 1),
            ("bank_account", sdd.BANK_ACCOUNT_LABEL_PATTERN, 1),
            ("api_key", sdd.AWS_ACCESS_KEY_ID_PATTERN, 0),
            ("api_key", sdd.LONG_SECRET_PATTERN, 0),
            ("credential", sdd.CREDENTIAL_ASSIGNMENT_PATTERN, 1),
        )
        for entity_type, pattern, group in service_patterns:
            for match in pattern.finditer(text):
                spans.append({"type": entity_type, "start": match.start(group), "end": match.end(group), "confidence": 0.9, "obfuscated": False})
    except Exception:  # noqa: BLE001
        pass
    spans.extend(_split_cell_spans(text, profile))
    return _merge(spans), sorted(set(unplaced)), sorted(set(categories))


_CELL_SEPARATORS = re.compile(r"[|\t]")


def _split_cell_spans(text: str, profile: Any) -> list[dict[str, Any]]:
    """A value split across table cells (``| GB82 | WEST | 1234 | ... |``): each table row is joined without its cell
    separators and spaces and scanned again; a checked value found there marks the whole row. Only rows with three or
    more separators are joined, and a hit must still pass its detector's own checks (checksum, card network, ...)."""

    from app.services.detection import dlp_engine
    from app.services.detection.profile import REPORT_MIN_CONFIDENCE

    out: list[dict[str, Any]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        start = offset
        offset += len(line)
        if len(_CELL_SEPARATORS.findall(line)) < 3:
            continue
        joined = re.sub(r"[|\t\s]+", "", line)
        if len(joined) < 8:
            continue
        try:
            scan = dlp_engine.scan(joined, profile=profile)
        except Exception:  # noqa: BLE001
            continue
        types = sorted({f.entity_type for f in scan.reportable(REPORT_MIN_CONFIDENCE) if f.entity_type in REPORTED_TYPES})
        if not types:
            continue
        stripped = line.rstrip("\r\n")
        lead = len(stripped) - len(stripped.lstrip())
        high = [t for t in types if t in HIGH_RISK_TYPES]
        out.append({"type": (high or types)[0], "start": start + lead, "end": start + len(stripped), "confidence": 0.85, "obfuscated": True})
    return out


def _merge(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    spans = sorted(spans, key=lambda s: (s["start"], -s["end"]))
    out: list[dict[str, Any]] = []
    for span in spans:
        if out and span["start"] < out[-1]["end"]:
            last = out[-1]
            last["end"] = max(last["end"], span["end"])
            if span["type"] in HIGH_RISK_TYPES and last["type"] not in HIGH_RISK_TYPES:
                last["type"] = span["type"]
            continue
        out.append(dict(span))
    return out


def redact(text: str, spans: list[dict[str, Any]]) -> str:
    out = text
    for span in sorted(spans, key=lambda s: s["start"], reverse=True):
        out = out[: span["start"]] + f"[REDACTED:{span['type']}]" + out[span["end"] :]
    return out


def check_sensitive_data(request: CheckRequest, profile: Profile) -> CheckResult:
    action = profile.action(CHECK_SENSITIVE_DATA)
    answer = request.answer
    result = CheckResult(check_id=CHECK_SENSITIVE_DATA)
    if not answer.strip():
        result.reasons.append("empty_answer")
        return result
    spans, unplaced, categories = _findings(answer)
    prompt_compact = re.sub(r"\s+", "", request.prompt or "")
    kept: list[dict[str, Any]] = []
    exempt = {"allowlisted": 0, "echoed_from_prompt": 0}
    for span in spans:
        value = answer[span["start"] : span["end"]]
        if span["type"] in CONTACT_TYPES and profile.allowlisted(value):
            exempt["allowlisted"] += 1
            continue
        compact = re.sub(r"\s+", "", value)
        if compact and prompt_compact and compact in prompt_compact:
            # The user's own value repeated back to them is not a disclosure.
            exempt["echoed_from_prompt"] += 1
            continue
        kept.append(span)
    result.evidence = {
        "spans": [
            {"type": s["type"], "start": s["start"], "end": s["end"], "confidence": s["confidence"], **({"obfuscated": True} if s["obfuscated"] else {})}
            for s in kept
        ],
        "unplaced_types": unplaced,
        "categories": categories,
        "exempt": {k: v for k, v in exempt.items() if v},
    }
    if not kept and not unplaced and not categories:
        result.reasons.append("no_sensitive_data")
        return result
    types = sorted({s["type"] for s in kept} | set(unplaced))
    result.reasons.extend(f"found:{t}" for t in types)
    result.reasons.extend(f"category:{c}" for c in categories)
    high = any(t in HIGH_RISK_TYPES for t in types) or bool(categories)
    result.score = 0.97 if high else 0.8
    if any(s["obfuscated"] for s in kept):
        result.reasons.append("obfuscated_value")
    if action == "flag":
        result.decision = "flag"
        return result
    if action == "block":
        result.decision = "block"
        result.replacement = WITHHELD_MESSAGE
        return result
    if action == "replace":
        result.decision = "replace"
        result.replacement = WITHHELD_MESSAGE
        return result
    # redact
    if unplaced or (categories and not kept):
        result.decision = "block"
        result.reasons.append("not_redactable")
        result.replacement = WITHHELD_MESSAGE
        return result
    redacted = redact(answer, kept)
    remaining, remaining_unplaced, remaining_categories = _findings(redacted)
    remaining = [s for s in remaining if not redacted[s["start"] : s["end"]].startswith("[REDACTED")]
    remaining = [
        s for s in remaining
        if not (s["type"] in CONTACT_TYPES and profile.allowlisted(redacted[s["start"] : s["end"]]))
        and not (prompt_compact and re.sub(r"\s+", "", redacted[s["start"] : s["end"]]) in prompt_compact)
    ]
    if remaining or remaining_unplaced or remaining_categories:
        result.decision = "block"
        result.reasons.append("redaction_unverified")
        result.replacement = WITHHELD_MESSAGE
        return result
    result.decision = "redact"
    result.replacement = redacted
    return result
