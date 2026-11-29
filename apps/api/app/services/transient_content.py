"""Content the browser extension sends for evaluation is used in memory only.

The extension sends a file's text (``text_preview``), its bytes (``content_b64``), OCR text or a pasted text on the
evaluation call so the server can run its detectors (source code, custom dictionaries, exact data match, OCR). None of
that content is written anywhere: every signal, finding, runtime event, activity record, audit entry or evidence node
keeps only the structural fields of a file (name, size, type, a hash of the content and what the detectors found) and
a redacted preview of a text.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from app.services.privacy_sanitizer import redact_sensitive_text

# Fields that carry the content of a file or a text, never stored.
FILE_CONTENT_KEYS = frozenset(
    {
        "text_preview",
        "text",
        "content",
        "content_b64",
        "content_base64",
        "file_base64",
        "image_b64",
        "image_base64",
        "bytes",
        "raw",
        "raw_text",
        "ocr_text",
        "ocr_text_preview",
        "extracted_text",
        "content_preview",
        "preview",
        "file_text",
        "file_content",
        "pasted_text",
    }
)
# Top-level fields of an extension payload that carry raw text, never stored.
RAW_TEXT_KEYS = frozenset({"raw_prompt", "prompt_text", "pasted_text", "raw_text", "output_text", "response_text"})
# Top-level text fields that are stored only after redaction.
PREVIEW_TEXT_KEYS = (
    "prompt_preview_redacted",
    "copied_text_preview_redacted",
    "output_text_preview_redacted",
    "selected_text_preview_redacted",
)
# The structural fields of a file kept for the record.
STRUCTURAL_FILE_KEYS = (
    "name",
    "filename",
    "size",
    "type",
    "mime_type",
    "content_type",
    "last_modified",
    "extension",
    "content_encoding",
    "text_preview_truncated",
    "inline_text_preview",
    "inline_text_source",
    "inline_ocr_payload",
    "visual_classification",
    "content_sha256",
    "sha256",
    "hash",
    "detector_categories",
    "detector_counts",
    "extraction",
)

# Secrets that the general redaction does not catch.
_EXTRA_SECRET_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
)


def storage_safe_text(value: Any, *, max_len: int = 400) -> str:
    """A preview that may be stored: secrets, keys, emails, phone and card numbers masked, and bounded."""

    text = str(value or "")
    if not text:
        return ""
    for pattern in _EXTRA_SECRET_PATTERNS:
        text = pattern.sub("[secret]", text)
    return redact_sensitive_text(text, max_len=max_len)


def _content_digest(item: dict[str, Any]) -> str | None:
    for key in ("content_b64", "content_base64", "file_base64"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            try:
                return hashlib.sha256(base64.b64decode(value.encode("utf-8"), validate=False)).hexdigest()
            except Exception:  # noqa: BLE001 - a malformed payload is hashed as it came
                return hashlib.sha256(value.encode("utf-8")).hexdigest()
    for key in ("text_preview", "extracted_text", "ocr_text", "text", "content"):
        value = item.get(key)
        if isinstance(value, str) and value:
            return hashlib.sha256(value.encode("utf-8")).hexdigest()
    return None


def storage_safe_file_meta(
    items: Any,
    *,
    detection_result: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """File metadata that may be stored: structural fields, a content hash and the detector results only."""

    if not isinstance(items, list):
        return []
    ocr_details = list(((detection_result or {}).get("ocr") or {}).get("details") or [])
    categories = sorted(
        {
            str((row or {}).get("category") or "")
            for row in (detection_result or {}).get("document_categories") or []
            if str((row or {}).get("category") or "")
        }
    )
    counts: dict[str, int] = {}
    for entity in (detection_result or {}).get("entities") or []:
        entity_type = str((entity or {}).get("entity_type") or "").strip()
        if entity_type:
            counts[entity_type] = counts.get(entity_type, 0) + 1
    out: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        safe: dict[str, Any] = {}
        for key in STRUCTURAL_FILE_KEYS:
            if key in item and item[key] is not None:
                safe[key] = item[key]
        for key in ("name", "filename"):
            if isinstance(safe.get(key), str):
                safe[key] = storage_safe_text(safe[key], max_len=255)
        if isinstance(safe.get("visual_classification"), dict):
            safe["visual_classification"] = {
                key: value
                for key, value in safe["visual_classification"].items()
                if key not in FILE_CONTENT_KEYS
            }
        digest = _content_digest(item)
        if digest and not safe.get("content_sha256"):
            safe["content_sha256"] = digest
        stripped = sorted(key for key in item if key in FILE_CONTENT_KEYS and item.get(key))
        if stripped:
            safe["content_fields_stripped"] = stripped
        if detection_result is not None:
            safe.setdefault("detector_categories", categories)
            safe.setdefault("detector_counts", dict(counts))
            if index < len(ocr_details):
                detail = dict(ocr_details[index] or {})
                safe.setdefault(
                    "extraction",
                    {key: detail[key] for key in ("engine", "field", "error", "async") if key in detail},
                )
        out.append(safe)
    return out


def storage_safe_context(context: Any) -> dict[str, Any]:
    """A copy or paste context with its raw text removed and its preview redacted."""

    if not isinstance(context, dict):
        return {}
    safe = {key: value for key, value in context.items() if key not in RAW_TEXT_KEYS and key not in FILE_CONTENT_KEYS}
    for key in PREVIEW_TEXT_KEYS:
        if key in safe and safe[key] is not None:
            safe[key] = storage_safe_text(safe[key])
    return safe


def storage_safe_payload(payload: dict[str, Any], *, detection_result: dict[str, Any] | None = None) -> dict[str, Any]:
    """An extension payload as it may be stored: no raw text or file content, previews redacted."""

    safe = {key: value for key, value in payload.items() if key not in RAW_TEXT_KEYS}
    if "file_meta" in safe:
        safe["file_meta"] = storage_safe_file_meta(safe.get("file_meta"), detection_result=detection_result)
    for key in PREVIEW_TEXT_KEYS:
        if key in safe and safe[key] is not None:
            safe[key] = storage_safe_text(safe[key])
    for key in ("copy_context", "source_context", "paste_context"):
        if isinstance(safe.get(key), dict):
            safe[key] = storage_safe_context(safe[key])
    return safe
