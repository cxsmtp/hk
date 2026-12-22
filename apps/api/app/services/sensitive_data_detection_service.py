from __future__ import annotations

import base64
import importlib.util
import os
import re
import threading
from typing import Any

from app.core.config import settings
from app.services.detection import dlp_engine
from app.services.detection.data_types import REDACTABLE_IDENTIFIER_TYPES
from app.services.detection.identifiers import IDENTIFIER_TYPES
from app.services.detection.structured import card_brand, digits_of, luhn_valid
from app.services.pci_controls import scrub_pan
from app.services.detection.profile import REPORT_MIN_CONFIDENCE, DetectionProfile, current_profile


MAX_OCR_FILE_BYTES = 10 * 1024 * 1024
#: Text checked per request at most (prompt and files together), and how much of it name recognition (NER) reads.
SCAN_MAX_CHARS = 4_000_000
NER_MAX_CHARS = 60_000
#: Window size and overlap of the scan (dlp_engine reads at most 60,000 characters at a time; a value cut at a window
#: edge is found whole in the overlap).
SCAN_WINDOW_CHARS = 50_000
SCAN_WINDOW_OVERLAP_CHARS = 1_000


def _scan_windows(text: str) -> list[str]:
    if len(text) <= SCAN_WINDOW_CHARS:
        return [text]
    step = SCAN_WINDOW_CHARS - SCAN_WINDOW_OVERLAP_CHARS
    return [text[start : start + SCAN_WINDOW_CHARS] for start in range(0, len(text) - SCAN_WINDOW_OVERLAP_CHARS, step)]

EMAIL_PATTERN = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+?\d[\d\-\s().]{7,}\d)(?!\d)")
# Record ids (UUIDs) and long hex digests are identifiers, not personal data: a digit run inside one (about one random
# UUID in four has a phone-shaped run) must never be masked, or the ids in a response stop matching their records.
IDENTIFIER_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32,})(?![0-9A-Fa-f])"
)
_NUMERIC_KINDS = frozenset({"phone", "credit_card", "emirates_id", "us_ssn", "uk_nino", "ip_address", "bank_account", "iban", "date_of_birth", *IDENTIFIER_TYPES})
ISO_DATETIME_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}"
    r"(?:[T ][0-2]\d:[0-5]\d(?::[0-5]\d(?:\.\d{1,6})?)?(?:Z|[+-][0-2]\d:?[0-5]\d)?)?\b"
)


def _is_payment_card(value: str) -> bool:
    digits = digits_of(value)
    return 13 <= len(digits) <= 19 and len(set(digits)) > 1 and luhn_valid(digits) and card_brand(digits) is not None


class _CheckedPattern:
    """A compiled pattern whose matches must also pass a check, for every use (findall, finditer, search, sub)."""

    def __init__(self, pattern: str, check: Any) -> None:
        self._compiled = re.compile(pattern)
        self._check = check
        self.pattern = pattern

    def finditer(self, text: str) -> Any:
        return (match for match in self._compiled.finditer(text) if self._check(match.group(0)))

    def findall(self, text: str) -> list[str]:
        return [match.group(0) for match in self.finditer(text)]

    def search(self, text: str) -> Any:
        return next(self.finditer(text), None)

    def sub(self, repl: Any, text: str, count: int = 0) -> str:
        def replace(match: re.Match[str]) -> str:
            if not self._check(match.group(0)):
                return match.group(0)
            return repl(match) if callable(repl) else match.expand(repl)

        return self._compiled.sub(replace, text, count=count)


# Payment cards: 13-19 digits that pass Luhn and start like a card network's number (structured.card_brand), never one
# repeated digit. Without the checks, a timestamp, an order number or any long reference was masked as a card wherever
# this pattern is used (the gateway's data minimiser and the orchestration guards call .sub on it directly).
CC_PATTERN = _CheckedPattern(r"(?<![\d\-.])(?:\d[ \-]?){12,18}\d(?!\d)", _is_payment_card)
# A keyword followed by a value: after ":" or "=" any 6+ characters, after plain whitespace only a token with a digit
# in it. "where is my private key stored?" or "keep the token secure" name a data type; they carry no value.
API_KEY_PATTERN = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|private[_ -]?key|token)\b"
    r"(?:\s{0,2}[:=]\s{0,2}[A-Za-z0-9_\-]{6,}|\s{1,3}(?=[A-Za-z_\-]*\d)[A-Za-z0-9_\-]{6,})"
)
LONG_SECRET_PATTERN = re.compile(r"\b(?:sk|pk|ghp|xoxb|xoxp|AIza)[A-Za-z0-9_\-]{10,}\b")
# Credentials the two patterns above miss: an AWS access key id carries no keyword at all, and in
# ``AWS_SECRET_ACCESS_KEY=...`` or ``password: ...`` the keyword sits inside an identifier (``_`` is a word character,
# so ``\bsecret\b`` never matches there) or is not one of the keywords above. Found by the attack-simulation catalogue
# (SIM-DATA secret_harvesting).
AWS_ACCESS_KEY_ID_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
CREDENTIAL_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]+_)*(?:secret_access_key|secret_key|access_key|client_secret|password|passwd)"
    r"\s*[:=]\s*[\"']?([^\s\"',;]{6,})"
)
EMIRATES_ID_STRICT_PATTERN = re.compile(r"(?<!\d)784-?\d{4}-?\d{7}-?\d(?!\d)")
EMIRATES_ID_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:emirates\s*id|uae\s*(?:id|national\s*id)|eid)\b[^\n\r]{0,24}\b\d{12,18}\b"
)
UAE_IBAN_PATTERN = re.compile(r"(?i)\bAE\d{2}(?:[ -]?\d){19}\b")
PASSPORT_LABEL_PATTERN = re.compile(r"(?i)\bpassport(?:\s+(?:number|no))?\s*[:#-]\s*([A-Z][A-Z0-9]{6,12})\b")
BANK_ACCOUNT_LABEL_PATTERN = re.compile(r"(?i)\b(?:bank\s+)?account(?:\s+(?:number|no))?\s*[:#-]\s*([0-9][0-9 -]{5,28}[0-9])\b")
BANK_ACCOUNT_TABLE_PATTERN = re.compile(r'(?i)"(?:bank\s+)?account(?:\s+(?:number|no))?"\s*,\s*"([0-9][0-9 -]{5,28}[0-9])"')
NAME_TABLE_PATTERN = re.compile(r'(?i)"(?:name|candidate|employee|customer|user)"\s*,\s*"([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})"')
PASSPORT_TABLE_PATTERN = re.compile(r'(?i)"passport(?:\s+(?:number|no))?"\s*,\s*"([A-Z][A-Z0-9]{6,12})"')
NAME_HINT_PATTERN = re.compile(
    r"(?i)\b(?:name|candidate|employee|customer|user)[ \t]*[:\-][ \t]*([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})\b"
)
ADDRESS_PATTERN = re.compile(
    r"(?i)\b\d{1,5}\s+[A-Za-z0-9.\- ]+\s+(?:street|st|road|rd|avenue|ave|boulevard|blvd|lane|ln|drive|dr)\b"
)
ORG_PATTERN = re.compile(r"\b[A-Z][A-Za-z0-9&.\- ]{2,}\s+(?:Inc|LLC|Ltd|Corporation|Corp|Company)\b")

_PRESIDIO_ANALYZER: Any | None = None
_PRESIDIO_ATTEMPTED = False
_SPACY_NLP: Any | None = None
_SPACY_ATTEMPTED = False
# The NER models load once per process. Before the lock, a request arriving while another was still loading a model
# found it marked as attempted and ran without it (missing names and organisations on the first prompts after a start).
_MODEL_LOAD_LOCK = threading.Lock()

_SENSITIVE_ENTITY_TYPES = {
    "email",
    "phone",
    "credit_card",
    "api_key",
    "emirates_id",
    "bank_account",
    "person",
    "address",
    "organization",
}
# Types the validated detectors (app/services/detection) add. Sensitive unless a tenant's profile says otherwise;
# ``ip_address`` is reported but not sensitive by default.
_VALIDATED_SENSITIVE_TYPES = {
    "iban",
    "us_ssn",
    "uk_nino",
    "passport",
    "private_key",
    "credential",
    "date_of_birth",
    "exact_data_match",
    *IDENTIFIER_TYPES,
}
_NER_MODELS = ("en_core_web_lg", "en_core_web_md", "en_core_web_sm")


def _normalize_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    return text.strip()


def _redact_preview(value: str, *, max_chars: int = 48) -> str:
    text = _normalize_text(value)
    if not text:
        return ""
    if len(text) <= 8:
        return "[redacted]"
    preview = text[: min(len(text), max_chars)]
    return f"{preview[:4]}...{preview[-4:]}"


def _digits_only(value: str) -> str:
    return "".join(char for char in value if char.isdigit())


def _luhn_valid(number: str) -> bool:
    digits = _digits_only(number)
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for index, char in enumerate(reverse_digits):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _entity_row(
    *,
    entity_type: str,
    value: str,
    confidence: float,
    source: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "entity_type": entity_type,
        "value_preview": _redact_preview(value),
        "confidence": round(max(0.0, min(1.0, float(confidence))), 4),
        "source": source,
        "context": dict(context or {}),
    }


def _regex_entities(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    phone_scan_text = ISO_DATETIME_PATTERN.sub(" ", text)
    for match in EMAIL_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="email", value=match, confidence=0.95, source="regex"))
    for match in PHONE_PATTERN.findall(phone_scan_text):
        rows.append(_entity_row(entity_type="phone", value=match, confidence=0.85, source="regex"))
    for match in CC_PATTERN.findall(text):
        if _luhn_valid(match):
            rows.append(_entity_row(entity_type="credit_card", value=match, confidence=0.98, source="regex"))
    for match in API_KEY_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="api_key", value=match, confidence=0.94, source="regex"))
    for match in LONG_SECRET_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="api_key", value=match, confidence=0.92, source="regex"))
    for match in AWS_ACCESS_KEY_ID_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="api_key", value=match, confidence=0.95, source="regex"))
    for match in CREDENTIAL_ASSIGNMENT_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="api_key", value=match.group(1), confidence=0.9, source="regex"))
    for match in EMIRATES_ID_STRICT_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="emirates_id", value=match, confidence=0.99, source="regex"))
    for match in EMIRATES_ID_CONTEXT_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="emirates_id", value=match, confidence=0.96, source="regex"))
    for match in UAE_IBAN_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="bank_account", value=match, confidence=0.95, source="regex"))
    for match in PASSPORT_LABEL_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="passport", value=match.group(1), confidence=0.96, source="regex"))
    for match in BANK_ACCOUNT_LABEL_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="bank_account", value=match.group(1), confidence=0.95, source="regex"))
    for match in BANK_ACCOUNT_TABLE_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="bank_account", value=match.group(1), confidence=0.95, source="regex"))
    for match in NAME_TABLE_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="person", value=match.group(1), confidence=0.76, source="regex"))
    for match in PASSPORT_TABLE_PATTERN.finditer(text):
        rows.append(_entity_row(entity_type="passport", value=match.group(1), confidence=0.96, source="regex"))
    for match in NAME_HINT_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="person", value=match, confidence=0.76, source="regex"))
    for match in ADDRESS_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="address", value=match, confidence=0.8, source="regex"))
    for match in ORG_PATTERN.findall(text):
        rows.append(_entity_row(entity_type="organization", value=match, confidence=0.78, source="regex"))
    return rows


def private_sensitive_spans(text: str) -> list[tuple[int, int, str]]:
    """Return private offsets for deterministic masking; never attach them to detection results."""
    candidates: list[tuple[int, int, str, int]] = []
    patterns = [
        (PASSPORT_LABEL_PATTERN, "passport", 0, 1),
        (BANK_ACCOUNT_LABEL_PATTERN, "bank_account", 0, 1),
        (BANK_ACCOUNT_TABLE_PATTERN, "bank_account", 0, 1),
        (PASSPORT_TABLE_PATTERN, "passport", 0, 1),
        (NAME_TABLE_PATTERN, "person", 0, 1),
        (NAME_HINT_PATTERN, "person", 0, 1),
        (UAE_IBAN_PATTERN, "bank_account", 1, 0),
        (EMIRATES_ID_STRICT_PATTERN, "emirates_id", 1, 0),
        (EMAIL_PATTERN, "email", 1, 0),
        (LONG_SECRET_PATTERN, "api_key", 1, 0),
        (AWS_ACCESS_KEY_ID_PATTERN, "api_key", 1, 0),
        (CREDENTIAL_ASSIGNMENT_PATTERN, "api_key", 2, 1),
        (API_KEY_PATTERN, "api_key", 2, 0),
        (CC_PATTERN, "credit_card", 3, 0),
        (PHONE_PATTERN, "phone", 4, 0),
    ]
    for pattern, kind, priority, group in patterns:
        for match in pattern.finditer(text):
            start, end = match.span(group)
            if start == end or (kind == "credit_card" and not _luhn_valid(match.group(group))):
                continue
            candidates.append((start, end, kind, priority))
    profile = current_profile()
    try:
        scan = dlp_engine.scan(text, profile=profile)
        for finding in scan.reportable():
            if finding.entity_type not in profile.sensitive_types:
                continue
            span = scan.original_span(finding)
            if span is None or span[0] >= span[1]:
                continue
            candidates.append((span[0], span[1], finding.entity_type, 5))
    except Exception:  # noqa: BLE001 - masking keeps the long-standing patterns if the engine fails
        pass
    identifiers = [match.span() for match in IDENTIFIER_PATTERN.finditer(text)]
    if identifiers:
        candidates = [
            row
            for row in candidates
            if row[2] not in _NUMERIC_KINDS
            or not any(id_start <= row[0] and row[1] <= id_end for id_start, id_end in identifiers)
        ]
    candidates.sort(key=lambda row: (row[3], -(row[1] - row[0]), row[0]))
    selected: list[tuple[int, int, str]] = []
    for start, end, kind, _priority in candidates:
        if not any(start < other_end and end > other_start for other_start, other_end, _ in selected):
            selected.append((start, end, kind))
    return sorted(selected)


def _get_presidio_analyzer() -> Any | None:
    if _PRESIDIO_ATTEMPTED:
        return _PRESIDIO_ANALYZER
    with _MODEL_LOAD_LOCK:
        if not _PRESIDIO_ATTEMPTED:
            _load_presidio_analyzer()
    return _PRESIDIO_ANALYZER


def _load_presidio_analyzer() -> None:
    global _PRESIDIO_ANALYZER, _PRESIDIO_ATTEMPTED
    try:
        # Only a model already installed in the image: Presidio would otherwise try to download one, and nothing
        # here may reach the network.
        model = _installed_ner_model()
        if model is None:
            _PRESIDIO_ANALYZER = None
            return
        from presidio_analyzer import AnalyzerEngine  # type: ignore

        if model == "en_core_web_lg":
            _PRESIDIO_ANALYZER = AnalyzerEngine()
        else:
            from presidio_analyzer.nlp_engine import NlpEngineProvider  # type: ignore

            provider = NlpEngineProvider(
                nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}
            )
            _PRESIDIO_ANALYZER = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
    except (Exception, SystemExit):
        _PRESIDIO_ANALYZER = None
    finally:
        _PRESIDIO_ATTEMPTED = True


def _installed_ner_model() -> str | None:
    preferred = str(os.environ.get("HAWK_NER_MODEL") or "").strip()
    for name in ((preferred,) if preferred else ()) + _NER_MODELS:
        try:
            if name and importlib.util.find_spec(name) is not None:
                return name
        except (ImportError, ValueError):
            continue
    return None


def ner_status() -> dict[str, Any]:
    """Whether the named-entity layer (people, places, organisations) can run, without loading a model."""
    model = _installed_ner_model()
    engines = {
        "presidio": importlib.util.find_spec("presidio_analyzer") is not None,
        "spacy": importlib.util.find_spec("spacy") is not None,
    }
    if model is None:
        reason = "no spaCy model is installed in this image; names, places and organisations fall back to patterns"
    elif not any(engines.values()):
        reason = "neither Presidio nor spaCy is installed"
    else:
        reason = "ready"
    return {
        "available": model is not None and any(engines.values()),
        "model": model,
        "engines": engines,
        "loaded": _PRESIDIO_ANALYZER is not None or _SPACY_NLP is not None,
        "degraded_to": None if model else "patterns",
        "reason": reason,
    }


def _presidio_entities(text: str) -> list[dict[str, Any]]:
    analyzer = _get_presidio_analyzer()
    if analyzer is None or not text:
        return []
    rows: list[dict[str, Any]] = []
    try:
        results = analyzer.analyze(text=text, language="en")
    except (Exception, SystemExit):
        return []
    label_map = {
        "PERSON": "person",
        "LOCATION": "address",
        "NRP": "address",
        "ORGANIZATION": "organization",
        "EMAIL_ADDRESS": "email",
        "PHONE_NUMBER": "phone",
        "CREDIT_CARD": "credit_card",
        "US_BANK_NUMBER": "api_key",
    }
    for result in results or []:
        raw_entity_type = str(getattr(result, "entity_type", "")).upper()
        entity_name = label_map.get(raw_entity_type)
        if not entity_name:
            continue
        start = int(getattr(result, "start", 0) or 0)
        end = int(getattr(result, "end", 0) or 0)
        snippet = text[start:end] if end > start else ""
        score = float(getattr(result, "score", 0.8) or 0.8)
        if raw_entity_type in {"LOCATION", "NRP"} and len(snippet.split()) == 1 and score < 0.9:
            continue
        rows.append(
            _entity_row(
                entity_type=entity_name,
                value=snippet or entity_name,
                confidence=score,
                source="presidio",
            )
        )
    return rows


def _get_spacy_model() -> Any | None:
    global _SPACY_NLP, _SPACY_ATTEMPTED
    if _SPACY_ATTEMPTED:
        return _SPACY_NLP
    with _MODEL_LOAD_LOCK:
        if _SPACY_ATTEMPTED:
            return _SPACY_NLP
        try:
            import spacy  # type: ignore

            try:
                _SPACY_NLP = spacy.load(_installed_ner_model() or "en_core_web_sm")
            except Exception:
                _SPACY_NLP = None
        except Exception:
            _SPACY_NLP = None
        finally:
            _SPACY_ATTEMPTED = True
    return _SPACY_NLP


def warm_up_detectors() -> None:
    """Load what the first prompt check would otherwise load while someone waits for it: the NER models, the injection
    classifier (trained from its corpus) and every detector's patterns, by running one check on a sample text."""

    _get_spacy_model()
    _get_presidio_analyzer()
    detect_sensitive_data(
        text_inputs=["Warm-up sample: Jane Doe at Example Corp, jane.doe@example.com, +1 555 0100, card 4111 1111 1111 1111."],
        source="browser",
        destination="warmup.local",
    )


def _spacy_entities(text: str) -> list[dict[str, Any]]:
    nlp = _get_spacy_model()
    if nlp is None or not text:
        return []
    try:
        doc = nlp(text)
    except Exception:
        return []

    mapping = {
        "PERSON": "person",
        "ORG": "organization",
        "GPE": "address",
        "LOC": "address",
        "FAC": "address",
    }
    rows: list[dict[str, Any]] = []
    for ent in getattr(doc, "ents", []):
        entity_type = mapping.get(str(getattr(ent, "label_", "")).upper())
        if not entity_type:
            continue
        confidence = float(getattr(ent, "kb_id_", 0.0) or 0.78)
        if confidence <= 0.0:
            confidence = 0.78
        rows.append(
            _entity_row(
                entity_type=entity_type,
                value=str(getattr(ent, "text", "") or entity_type),
                confidence=min(confidence, 0.88),
                source="spacy",
            )
        )
    return rows


def _decode_file_bytes(file_meta: dict[str, Any]) -> bytes | None:
    content_b64 = (
        file_meta.get("content_b64")
        or file_meta.get("content_base64")
        or file_meta.get("file_base64")
    )
    if isinstance(content_b64, str) and content_b64.strip():
        try:
            return base64.b64decode(content_b64.encode("utf-8"), validate=False)
        except Exception:
            return None

    raw = file_meta.get("bytes")
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str) and raw:
        try:
            return raw.encode("utf-8")
        except Exception:
            return None

    file_path = (
        file_meta.get("path")
        or file_meta.get("file_path")
        or file_meta.get("local_path")
        or file_meta.get("tmp_path")
    )
    if isinstance(file_path, str) and file_path.strip():
        # file_meta arrives from the browser extension, the gateway and agent-action requests: a path is read only
        # when it is a file a simulation put in its evidence folder, never anywhere else on the server.
        from app.services.simulation_orchestrator.executor import contained_upload_file

        local = contained_upload_file(file_path)
        if local is None:
            return None
        try:
            if local.stat().st_size > MAX_OCR_FILE_BYTES:
                return None
            with open(local, "rb") as handle:
                return handle.read(MAX_OCR_FILE_BYTES)
        except Exception:
            return None
    return None


def _looks_like_pdf(file_meta: dict[str, Any]) -> bool:
    name = _normalize_text(file_meta.get("name")).lower()
    mime = _normalize_text(file_meta.get("mime_type") or file_meta.get("content_type")).lower()
    return name.endswith(".pdf") or "pdf" in mime


def _looks_like_image(file_meta: dict[str, Any]) -> bool:
    name = _normalize_text(file_meta.get("name")).lower()
    mime = _normalize_text(file_meta.get("mime_type") or file_meta.get("content_type")).lower()
    return (
        any(name.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".gif", ".heic", ".heif"))
        or mime.startswith("image/")
    )


_OFFICE_TEXT_PARTS = {
    "docx": re.compile(r"^word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$", re.I),
    "pptx": re.compile(r"^ppt/(?:slides/slide\d+|notesSlides/notesSlide\d+)\.xml$", re.I),
    "xlsx": re.compile(r"^xl/(?:sharedStrings|worksheets/sheet\d+)\.xml$", re.I),
}
#: Uncompressed XML read from one Office file at most (a ZIP bomb stops here).
_OFFICE_TEXT_MAX_XML_BYTES = 40 * 1024 * 1024


def _office_kind(file_meta: dict[str, Any]) -> str:
    name = _normalize_text(file_meta.get("name")).lower()
    mime = _normalize_text(file_meta.get("mime_type") or file_meta.get("content_type")).lower()
    if name.endswith((".docx", ".docm")) or "wordprocessingml" in mime:
        return "docx"
    if name.endswith(".pptx") or "presentationml" in mime:
        return "pptx"
    if name.endswith((".xlsx", ".xlsm")) or "spreadsheetml" in mime:
        return "xlsx"
    return ""


def _extract_text_from_office_zip(file_bytes: bytes, kind: str) -> str:
    """The text of a Word / PowerPoint / Excel file (its XML parts), so their content is checked like a PDF's."""

    from app.services.file_text_extraction import office_zip_text

    return office_zip_text(file_bytes, kind).text


def _extract_text_with_pdf_libs(file_bytes: bytes) -> str:
    """A PDF's text layer through PyMuPDF; "" when it cannot open the file. There is no second parser: pypdf, the old
    fallback, ran only on the files PyMuPDF refuses (broken or crafted ones), and it can be made to exhaust memory on
    those (CVE-2026-156183, no fixed release)."""

    try:
        import pymupdf as fitz  # type: ignore

        with fitz.open(stream=file_bytes, filetype="pdf") as doc:
            return "\n".join(page.get_text("text") for page in doc)
    except Exception:  # noqa: BLE001 - not a PDF PyMuPDF opens
        return ""


def _extract_text_with_tesseract(file_bytes: bytes) -> str:
    """An image's text by OCR (app/services/ocr_engine.py), "" when there is none or the engine cannot run."""

    from app.services.ocr_engine import image_text

    return image_text(file_bytes).text


def extract_text_from_binary_for_ocr_task(
    *,
    file_name: str | None,
    mime_type: str | None,
    content_bytes: bytes,
) -> str:
    """The text of a file's bytes (PDF, image, Office, OpenDocument, RTF, legacy Office, ZIP, text files)."""

    return _extract_binary(file_name, mime_type, content_bytes).text


def _extract_binary(file_name: str | None, mime_type: str | None, content_bytes: bytes):
    from app.services.file_text_extraction import extract_file_text

    return extract_file_text(file_name, mime_type, content_bytes)


def _local_scan_complete(file_meta: dict[str, Any]) -> bool:
    """Whether the client scanned the whole text past the head it sent (extension text-file-scan.ts)."""

    scan = file_meta.get("local_scan")
    return isinstance(scan, dict) and scan.get("complete") is True


def _extract_file_text(file_meta: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if not isinstance(file_meta, dict):
        return "", {"error": "invalid_file_meta"}

    for field in ("ocr_text", "extracted_text", "text", "text_preview"):
        value = _normalize_text(file_meta.get(field))
        if value:
            detail: dict[str, Any] = {"engine": "provided_metadata", "field": field}
            if file_meta.get("text_preview_truncated") and not _local_scan_complete(file_meta):
                # Only part of the text came, and nothing says the rest was checked: unknown content.
                detail.update({"truncated": True, "unverified": True, "reason": "text_truncated"})
            elif file_meta.get("text_preview_truncated"):
                detail["rest_checked_by"] = "client_chunked_scan"
            return value, detail

    content = _decode_file_bytes(file_meta)
    if content is None:
        reason = _normalize_text(file_meta.get("content_not_sent_reason"))
        return "", {"error": "missing_file_content", **({"reason": reason[:80]} if reason else {})}
    if len(content) > MAX_OCR_FILE_BYTES:
        return "", {"error": "file_too_large", "size": len(content)}

    # Async OCR for larger files when explicitly enabled (images and PDFs; other formats are read here).
    if (
        (_looks_like_pdf(file_meta) or _looks_like_image(file_meta))
        and bool(getattr(settings, "sensitive_detection_async_ocr_enabled", False))
        and len(content) >= int(getattr(settings, "sensitive_detection_async_ocr_min_bytes", 400_000))
    ):
        try:
            from app.jobs.celery_app import celery_app
            from app.services.enforcement_payload_crypto_service import (
                decrypt_transient_payload,
                encrypt_transient_payload,
            )

            task = celery_app.send_task(
                "app.jobs.enforcement_jobs.ocr_extract_text",
                kwargs={
                    "file_name": scrub_pan(_normalize_text(file_meta.get("name"))) or None,
                    "mime_type": _normalize_text(file_meta.get("mime_type") or file_meta.get("content_type")) or None,
                    # Encrypted on the queue: the file can hold a card number (PCI DSS 3.3/3.4).
                    "content_b64": encrypt_transient_payload(base64.b64encode(content).decode("utf-8")),
                },
            )
            try:
                text = task.get(timeout=float(getattr(settings, "sensitive_detection_async_ocr_timeout_seconds", 2.0)))
            finally:
                # The extracted text can hold a card number (PCI DSS 3.3/3.4): never left in the result backend.
                try:
                    task.forget()
                except Exception:  # noqa: BLE001 - a result backend without forget keeps its own expiry
                    pass
            extracted = _normalize_text(decrypt_transient_payload(text))
            if extracted:
                return extracted, {"engine": "celery_ocr", "async": True}
        except Exception:
            # Fall back to deterministic local OCR.
            pass

    file_name = _normalize_text(file_meta.get("name")) or None
    mime_type = _normalize_text(file_meta.get("mime_type") or file_meta.get("content_type")) or None
    extraction = _extract_binary(file_name, mime_type, content)
    ocr_reason = _ocr_reason(extraction.notes)
    if extraction.text.strip():
        detail: dict[str, Any] = {"engine": "local_ocr", "async": False, "kind": extraction.kind}
        if extraction.details:
            detail["ocr"] = dict(extraction.details)
        if not extraction.complete:
            # Part of the file could not be read (a scanned page past the limit or the time budget, an encrypted or
            # unsupported archive entry, a limit reached).
            detail.update({"unverified": True, "reason": ocr_reason or "partly_unreadable", "notes": list(extraction.notes)[:10]})
        return extraction.text, detail
    # Nothing read: content that could not be checked (file_content_unverified), with the reason.
    detail = {"error": ocr_reason or "ocr_no_text", "unverified": True, "reason": ocr_reason or "ocr_no_text", "kind": extraction.kind}
    if extraction.notes:
        detail["notes"] = list(extraction.notes)[:10]
    if extraction.details:
        detail["ocr"] = dict(extraction.details)
    return "", detail


def _ocr_reason(notes: list[str]) -> str:
    """The OCR reason among an extraction's notes (engine missing, out of time, busy, page limit...), or ""."""

    from app.services.ocr_engine import OCR_NOTES

    return next((note for note in notes if note in OCR_NOTES), "")


def _dedupe_entities(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in entities:
        entity_type = _normalize_text(row.get("entity_type")).lower()
        value_preview = _normalize_text(row.get("value_preview")).lower()
        key = (entity_type, re.sub(r"[\s\-.\u200b]", "", value_preview))
        if not entity_type or not value_preview or key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def _validated_entities(scan: dlp_engine.DLPScan) -> list[dict[str, Any]]:
    """Entity rows for the validated detectors' findings at or above the reporting confidence (no raw values)."""
    rows: list[dict[str, Any]] = []
    for finding in scan.reportable(REPORT_MIN_CONFIDENCE):
        if finding.encoded:
            value = finding.entity_type
        else:
            start, end = scan.normalized.original_span(finding.start, finding.end)
            value = scan.normalized.original[start:end] or finding.entity_type
        context: dict[str, Any] = {"detector": finding.detector, "reasons": list(finding.reasons)}
        if finding.subtype:
            context["subtype"] = finding.subtype
        if finding.context_hit:
            context["context_word"] = True
        if finding.encoded:
            context["encoded"] = finding.encoded
        if "obfuscated" in finding.reasons:
            # Spelled out in words or split up by filler ("one two three; four five; ..."): same type, flagged.
            context["obfuscated"] = True
        rows.append(
            _entity_row(entity_type=finding.entity_type, value=value, confidence=finding.confidence, source="validated", context=context)
        )
    for hit in scan.edm_matches:
        rows.append(
            _entity_row(
                entity_type="exact_data_match",
                value=f"edm:{hit['set_id']}",
                confidence=0.99,
                source="exact_data_match",
                context={"set_id": hit["set_id"], "set_name": hit["name"], "category": hit["category"], "matches": hit["matches"]},
            )
        )
    return rows


def _score_entities(entities: list[dict[str, Any]], *, has_ocr: bool) -> float:
    if not entities:
        return 0.0
    confidence_values = [float(row.get("confidence") or 0.0) for row in entities]
    avg_conf = sum(confidence_values) / max(1, len(confidence_values))
    sensitive_weight = 0.15 if any(str(row.get("entity_type")) in _SENSITIVE_ENTITY_TYPES for row in entities) else 0.0
    ocr_bonus = 0.08 if has_ocr else 0.0
    volume_bonus = min(0.2, len(entities) * 0.03)
    return round(min(1.0, avg_conf + sensitive_weight + ocr_bonus + volume_bonus), 4)


def detect_sensitive_data(
    *,
    text_inputs: list[str] | None = None,
    file_meta: list[dict[str, Any]] | None = None,
    source: str | None = None,
    destination: str | None = None,
    ai_system_id: str | None = None,
    agent_id: str | None = None,
    user_id: str | None = None,
    correlation_id: str | None = None,
    profile: DetectionProfile | None = None,
) -> dict[str, Any]:
    profile = profile or current_profile()
    text_chunks = [_normalize_text(item) for item in (text_inputs or []) if _normalize_text(item)]
    ocr_details: list[dict[str, Any]] = []
    file_text_chunks: list[str] = []

    file_text_owner: list[int] = []
    for entry in (file_meta or []):
        text, detail = _extract_file_text(entry if isinstance(entry, dict) else {})
        ocr_details.append(
            {
                "name": _normalize_text((entry or {}).get("name")) if isinstance(entry, dict) else "",
                **detail,
            }
        )
        normalized = _normalize_text(text)
        if normalized:
            file_text_chunks.append(normalized)
            file_text_owner.append(len(ocr_details) - 1)

    # Every input is checked in full, in overlapping windows the detectors can take (dlp_engine reads 60,000 characters
    # at a time), up to SCAN_MAX_CHARS in all. Name / organisation recognition (NER, the slowest) reads the first
    # NER_MAX_CHARS. A file whose text is cut by the overall limit counts as content that could not be checked.
    bounded_chunks: list[str] = []
    ner_chunks: set[int] = set()
    remaining_chars = SCAN_MAX_CHARS
    ner_remaining = NER_MAX_CHARS
    owners: list[int | None] = [*([None] * len(text_chunks)), *file_text_owner]
    for chunk, owner in zip([*text_chunks, *file_text_chunks], owners):
        if remaining_chars <= 0:
            if owner is not None:
                ocr_details[owner].update({"truncated": True, "unverified": True, "reason": "scan_limit"})
            continue
        if len(chunk) > remaining_chars and owner is not None:
            ocr_details[owner].update({"truncated": True, "unverified": True, "reason": "scan_limit"})
        chunk = chunk[:remaining_chars]
        remaining_chars -= len(chunk)
        for window in _scan_windows(chunk):
            if ner_remaining > 0:
                ner_chunks.add(len(bounded_chunks))
                ner_remaining -= len(window)
            bounded_chunks.append(window)

    combined = "\n".join(bounded_chunks[:2]).strip()
    entities: list[dict[str, Any]] = []
    # Inputs are separate trust/content fields. Scan them independently so a
    # trailing keyword in one field cannot consume a value from the next.
    categories: dict[str, dict[str, Any]] = {}
    obfuscation: set[str] = set()
    engine_error: str | None = None
    for index, chunk in enumerate(bounded_chunks):
        entities.extend(_regex_entities(chunk))
        if profile.ner_enabled and index in ner_chunks:
            entities.extend(_presidio_entities(chunk))
            entities.extend(_spacy_entities(chunk))
        try:
            scan = dlp_engine.scan(chunk, profile=profile)
        except Exception as exc:  # noqa: BLE001 - the long-standing patterns above still apply
            engine_error = type(exc).__name__
            continue
        entities.extend(_validated_entities(scan))
        for name, result in scan.detected_categories(profile).items():
            row = result.to_dict()
            if name not in categories or row["score"] > categories[name]["score"]:
                categories[name] = row
        obfuscation.update(scan.obfuscation)
    entities = _dedupe_entities(entities)
    entities = [row for row in entities if profile.enabled(str(row.get("entity_type")))]

    sensitive_types = _SENSITIVE_ENTITY_TYPES | (_VALIDATED_SENSITIVE_TYPES & profile.sensitive_types) | (
        {"ip_address"} & profile.sensitive_types
    )
    sensitive_categories = [
        name
        for name in categories
        if name in profile.sensitive_categories or name.startswith(("custom:", "edm:"))
    ]
    contains_sensitive = any(str(row.get("entity_type")) in sensitive_types for row in entities) or bool(sensitive_categories)
    confidence_score = _score_entities(entities, has_ocr=bool(file_text_chunks))
    if sensitive_categories:
        confidence_score = max(confidence_score, max(float(categories[name]["score"]) for name in sensitive_categories))

    return {
        "contains_sensitive": contains_sensitive,
        "entities": entities,
        "confidence_score": confidence_score,
        "extracted_text_preview_redacted": _redact_preview(combined, max_chars=160),
        "context": {
            "source": _normalize_text(source) or None,
            "destination": _normalize_text(destination) or None,
            "ai_system_id": _normalize_text(ai_system_id) or None,
            "agent_id": _normalize_text(agent_id) or None,
            "user_id": _normalize_text(user_id) or None,
            "correlation_id": _normalize_text(correlation_id) or None,
        },
        "ocr": {
            "files_processed": len(file_meta or []),
            "files_with_text": len(file_text_chunks),
            "details": ocr_details,
        },
        "document_categories": sorted(categories.values(), key=lambda row: (-float(row["score"]), str(row["category"]))),
        "sensitive_categories": sorted(sensitive_categories),
        "obfuscation": sorted(obfuscation),
        "detection": {
            **dlp_engine.versions(),
            "profile_revision": profile.revision,
            "ner_available": bool(_installed_ner_model()) and profile.ner_enabled,
            **({"engine_error": engine_error} if engine_error else {}),
        },
    }


def classify_data(
    *,
    detection_result: dict[str, Any],
    classification_hint: str | None = None,
    allow_unknown: bool = True,
) -> str:
    hint = _normalize_text(classification_hint).lower()
    if bool(detection_result.get("contains_sensitive")):
        return "protected"
    if hint in {"protected", "sensitive"}:
        return "protected"
    if hint in {"internal", "confidential"}:
        return "internal"
    if hint in {"public"}:
        return "public"
    return "unknown" if allow_unknown else "public"


def detection_signal_types(detection_result: dict[str, Any]) -> list[str]:
    if not detection_result:
        return []
    signals: set[str] = set()
    for entity in detection_result.get("entities") or []:
        entity_type = _normalize_text((entity or {}).get("entity_type")).lower()
        if entity_type:
            signals.add(f"sensitive_entity:{entity_type}")
        if ((entity or {}).get("context") or {}).get("obfuscated"):
            signals.add("obfuscated_number")
    for category in detection_result.get("document_categories") or []:
        name = _normalize_text((category or {}).get("category")).lower()
        if name:
            signals.add(f"sensitive_category:{name}")
    if detection_result.get("contains_sensitive"):
        signals.add("sensitive_data_detected")
    if (detection_result.get("ocr") or {}).get("files_with_text"):
        signals.add("ocr_text_extracted")
    if file_content_unverified(detection_result):
        signals.add("file_content_unverified")
    return sorted(signals)


def file_content_unverified(detection_result: dict[str, Any]) -> bool:
    """True when a file was sent but its text could not be read, or not all of it (no OCR text, not sent, too large,
    cut off without the rest checked, an encrypted or unsupported part of an archive)."""

    ocr = (detection_result or {}).get("ocr") or {}
    if int(ocr.get("files_processed") or 0) > int(ocr.get("files_with_text") or 0):
        return True
    return any(isinstance(row, dict) and row.get("unverified") for row in (ocr.get("details") or []))


def file_content_unverified_reason(detection_result: dict[str, Any]) -> str:
    """Why a file's content could not be checked: the first file's reason (ocr_unavailable, ocr_timeout, ocr_busy,
    ocr_page_limit, ocr_no_text, text_truncated, scan_limit, missing_file_content...), or "" when all were read."""

    for row in ((detection_result or {}).get("ocr") or {}).get("details") or []:
        if isinstance(row, dict) and (row.get("unverified") or row.get("error")):
            return str(row.get("reason") or row.get("error") or "unreadable")[:80]
    return ""


#: Entity types a client can find and replace deterministically. Contextual types (person, organization, address,
#: date of birth) neither trigger redaction nor block it: a name or company in a prompt is not redacted.
REDACTABLE_ENTITY_TYPES = frozenset({
    "email", "phone", "credit_card", "api_key", "credential", "private_key", "iban", "bank_account", "emirates_id",
    "us_ssn", "uk_nino", "passport", "exact_data_match", *REDACTABLE_IDENTIFIER_TYPES,
})


def redactable_entity_types(detection_result: dict[str, Any]) -> list[str]:
    """The redactable entity types and sensitive categories (custom dictionaries, exact data match) found."""
    found = {
        str(row.get("entity_type") or "").lower()
        for row in (detection_result.get("entities") or [])
        if isinstance(row, dict)
    }
    types = {item for item in found if item in REDACTABLE_ENTITY_TYPES}
    types.update(
        str(name).lower()
        for name in (detection_result.get("sensitive_categories") or [])
        if str(name).lower().startswith(("custom:", "edm:"))
    )
    return sorted(types)
