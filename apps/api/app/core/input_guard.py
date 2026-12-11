"""Input that the database cannot hold is a 422, never a 500.

* The NUL character (U+0000): PostgreSQL refuses it in text and in JSON, and psycopg2 raises ValueError before the
  statement is even sent. ``nul_refusal`` finds it in a JSON body, the query string or the path, and the request is
  answered 422 before any route runs (app/main.py, the request size middleware).
* A value the column cannot hold (too long for a VARCHAR, a number out of range, text where a number belongs):
  ``is_input_data_error`` recognises the database's DataError, which app/main.py answers with 422 invalid_input.
* ``column_max_length`` gives a request model the length of the column it is stored in, so the limit is checked when
  the request is read: ``name: str = Field(max_length=column_max_length(AISystem.name))``.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote_to_bytes

from sqlalchemy.exc import DataError, StatementError

NUL_DETAIL = [
    {
        "type": "string_nul_character",
        "loc": ["body"],
        "msg": "Text cannot contain the NUL character (U+0000).",
    }
]
INVALID_INPUT_MESSAGE = "A value is too long, out of range or not in the right form. Check the values sent and try again."

_JSON_NUL_ESCAPES = (b"\\u0000",)


def _has_nul(value: Any) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_has_nul(key) or _has_nul(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_has_nul(item) for item in value)
    return False


def body_has_nul(body: bytes, content_type: str) -> bool:
    """True when a JSON body holds the NUL character in a key or a value (a raw 0x00 byte, or the \\u0000 escape)."""

    if not body or "json" not in (content_type or "").lower():
        # Files (multipart, octet-stream) hold binary on purpose; only JSON is checked.
        return False
    if b"\x00" in body:
        return True
    lowered = body.lower()
    if not any(escape in lowered for escape in _JSON_NUL_ESCAPES):
        return False
    try:
        return _has_nul(json.loads(body))
    except (ValueError, RecursionError):
        # Not JSON the route could read either; the route answers that itself.
        return False


def query_or_path_has_nul(raw_path: bytes | str, query: bytes | str) -> bool:
    for part in (raw_path, query):
        raw = part.encode("latin-1") if isinstance(part, str) else (part or b"")
        if b"\x00" in raw or b"\x00" in unquote_to_bytes(raw):
            return True
    return False


def nul_refusal(*, method: str, raw_path: bytes | str, query: bytes | str, body: bytes, content_type: str) -> bool:
    if query_or_path_has_nul(raw_path, query):
        return True
    if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        return body_has_nul(body, content_type)
    return False


def is_input_data_error(exc: BaseException) -> bool:
    """The database refused a value because of the value itself (DataError: too long, out of range, wrong form)."""

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, DataError):
            return True
        if isinstance(current, StatementError) and isinstance(getattr(current, "orig", None), ValueError):
            # psycopg2's "A string literal cannot contain NUL (0x00) characters".
            return "NUL" in str(current.orig)
        current = current.__cause__ or current.__context__
    return False


def column_max_length(column: Any) -> int | None:
    """The length of a String column (``Model.attribute``), for ``Field(max_length=...)``; None when unbounded."""

    prop = getattr(column, "property", None)
    columns = getattr(prop, "columns", None) or [column]
    length = getattr(getattr(columns[0], "type", None), "length", None)
    return int(length) if length else None
