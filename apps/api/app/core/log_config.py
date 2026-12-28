"""One logging set-up for the API, the Celery worker and beat: one line per event on stdout.

LOG_FORMAT=json (deploy/compose.yaml) writes one JSON object a line, for Docker's log files and whatever reads them:

    {"timestamp": "2026-11-26T09:14:03.512Z", "level": "INFO", "logger": "app.access", "message": "GET /ai-systems/{ai_system_id} 200 12.4ms",
     "service": "api", "request_id": "6f1c…", "tenant_id": "…", "user_id": "…", "method": "GET",
     "route": "/ai-systems/{ai_system_id}", "status": 200, "duration_ms": 12.4, "client_ip": "10.0.0.7"}

LOG_FORMAT=text writes the same, easier to read on a laptop. LOG_LEVEL sets the level (INFO by default).

Context: what happens during a request or a Celery task carries its request_id / task_id / tenant_id / user_id with
no help from the code that logs (``bind_log_context``; app/main.py and app/jobs/task_logging.py bind them).

Never a secret: every line goes through ``redact_text`` / ``redact_fields`` (Authorization and Cookie headers, bearer
tokens, JWTs, passwords, API keys, connector secrets, prompt text), which reuse app/services/privacy_sanitizer.py, and
never a full card number (``scrub_pan``, app/services/pci_controls.py).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
from collections import deque
from contextvars import ContextVar, Token
from datetime import UTC, datetime, timezone
from typing import Any

from app.services.privacy_sanitizer import (
    BEARER_RE,
    EMAIL_RE,
    SECRET_ASSIGNMENT_RE,
    SENSITIVE_KEYWORDS,
    TOKEN_KEYS,
    _is_raw_material_key,
    _normalized_key,
    redact_sensitive_text,
)
from app.services.pci_controls import scrub_pan, scrub_pan_value

# ---------------------------------------------------------------------------------------------------------------------
# Context: request_id, task_id, tenant_id, user_id on every line
# ---------------------------------------------------------------------------------------------------------------------

_log_context: ContextVar[dict[str, Any] | None] = ContextVar("hawk_log_context", default=None)

#: A request id we accept from the caller (X-Request-ID / X-Correlation-Id): short, plain characters only, so it can
#: never forge a log line or carry anything but an identifier.
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def safe_id(value: Any) -> str | None:
    text = str(value or "").strip()
    return text if SAFE_ID_RE.fullmatch(text) else None


def bind_log_context(**fields: Any) -> Token[dict[str, Any] | None]:
    """Start a new context (a request, a task) on top of the current one. Returns the token for reset_log_context."""

    current = _log_context.get() or {}
    merged = {**current, **{key: value for key, value in fields.items() if value is not None and value != ""}}
    return _log_context.set(merged)


def reset_log_context(token: Token[dict[str, Any] | None]) -> None:
    try:
        _log_context.reset(token)
    except ValueError:  # reset in another context (a signal handler on another thread): start afresh there
        _log_context.set(None)


def update_log_context(**fields: Any) -> None:
    """Add to the context already bound (the tenant and user, once a request's dependencies know them). The context is
    shared with the copies FastAPI's thread pool makes of it, so what a dependency adds is seen by the request's
    access line and by the endpoint's own lines."""

    current = _log_context.get()
    if current is None:
        return
    for key, value in fields.items():
        if value is not None and value != "":
            current[key] = value


def get_log_context() -> dict[str, Any]:
    return dict(_log_context.get() or {})


# ---------------------------------------------------------------------------------------------------------------------
# Redaction: never a secret in a log line
# ---------------------------------------------------------------------------------------------------------------------

REDACTED = "[redacted]"
OMITTED = "[omitted]"

_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|api-key|x-auth-token)(\"?'?\s*[:=]\s*)([^\r\n]+)"
)
_QUOTED_SECRET_RE = re.compile(
    r"(?i)([\"']?(?:password|passwd|secret|client_secret|token|access_token|refresh_token|api[_-]?key|authorization|cookie)[\"']?\s*[:=]\s*)([\"'])(.*?)\2"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
_URL_SECRET_PARAM_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|code|key|api_key|apikey|password|secret|client_secret|sig|sv|se|signature|ticket"
    r"|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential)=)[^&\s\"']+"
)
#: user:password@ in any URL (postgresql://u:p@host, redis://:pw@host, https://u:p@host): the password goes.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^/@\s:'\"]*):([^/@\s'\"]+)@")
#: A PEM private key block, whole (or cut off at the end of the text).
_PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?(?:-----END \1-----|$)", re.DOTALL)
#: key=value / "key": "value" where the key ends in a secret word, also after an underscore or a dash
#: (db_password, AWS_SECRET_ACCESS_KEY, client_secret, x_api_token): the \b of the older rules misses these.
_SUFFIX_SECRET_RE = re.compile(
    r"(?i)(\b[a-z0-9][a-z0-9_-]*[_-](?:password|passwd|pwd|secret|token|key|apikey|credential|credentials)\b|\bclient_secret\b|\baccountkey\b|\bsharedaccesskey\b)"
    r"([\"']?\s*[:=]\s*)([\"']?)([^\s\"',;&}]+)"
)
#: Azure connection strings: AccountKey=…; SharedAccessKey=…; (the value is base64 and may end in =).
_AZURE_KEY_RE = re.compile(r"(?i)\b(AccountKey|SharedAccessKey|SharedAccessSignature)=([^;\s\"']+)")
#: A long run of base64 / hex with letters and digits mixed (40+ characters) is treated as a secret: ids (uuids,
#: sha-256 hex digests of 64 lowercase hex) are left alone.
_LONG_SECRET_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{40,}={0,2}(?![A-Za-z0-9+/=_-])")
_KNOWN_KEY_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9_-]{8,})"
)
#: A Hawk AI licence (``HK3.<payload>.<signature>``, app/services/activation_service.py).
_LICENCE_RE = re.compile(r"\bHK\d\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_SECRET_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
    "recovery_code",
    "otp",
    "totp",
    "mfa_code",
    "signature",
)
# Numbers that only describe a secret (how many tokens, when it expires) are kept.
_HARMLESS_SUFFIXES = ("_count", "_tokens", "_ttl", "_seconds", "_expires_at", "_at", "_id", "_ids", "_type", "_kind")

MAX_MESSAGE_CHARS = 8000
MAX_FIELD_CHARS = 2000


def redact_text(value: Any, *, max_len: int = MAX_MESSAGE_CHARS) -> str:
    """A message (or an exception's text) with every secret replaced. Names, ids, dates and addresses are kept."""

    text = str(value if value is not None else "")
    if not text:
        return text
    text = _PEM_RE.sub("[private key]", text)
    text = _HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}:{REDACTED}@", text)
    text = _AZURE_KEY_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text = _SUFFIX_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", text)
    text = _QUOTED_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(2)}", text)
    text = BEARER_RE.sub("Bearer [token]", text)
    text = _JWT_RE.sub("[jwt]", text)
    text = _URL_SECRET_PARAM_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _KNOWN_KEY_RE.sub("[secret]", text)
    text = _LICENCE_RE.sub("[licence]", text)
    text = SECRET_ASSIGNMENT_RE.sub("[secret]", text)
    text = _LONG_SECRET_RE.sub("[secret]", text)
    # A card number is never written to a log line in full (PCI DSS 3.4, 10): [card ending 1111].
    text = scrub_pan(text, boundary="logs")
    if len(text) > max_len:
        return f"{text[:max_len]}...[truncated]"
    return text


def _secret_key(key: str) -> bool:
    normalized = _normalized_key(key)
    if normalized in TOKEN_KEYS:
        return True
    if normalized.endswith(_HARMLESS_SUFFIXES):
        return False
    return any(part in normalized for part in _SECRET_KEY_PARTS)


def _raw_material_key(key: str) -> bool:
    normalized = _normalized_key(key)
    return _is_raw_material_key(normalized) or normalized in SENSITIVE_KEYWORDS or normalized in {
        "body",
        "content",
        "messages",
        "payload",
        "headers",
        "completion",
    }


def mask_email(value: Any) -> str:
    """An email address for a log line: the first letter and the domain (j***@example.com), never the whole address."""

    def mask(match: re.Match[str]) -> str:
        local, _, domain = match.group(0).partition("@")
        return f"{local[:1]}***@{domain}"

    return EMAIL_RE.sub(mask, str(value or ""))


def redact_value(key: str, value: Any, *, depth: int = 0) -> Any:
    if _secret_key(key):
        return REDACTED
    if _raw_material_key(key):
        return OMITTED
    if isinstance(value, int) and not isinstance(value, bool):
        return scrub_pan_value(value, boundary="logs")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= 4:
        return "[omitted:max_depth]"
    if isinstance(value, dict):
        return {str(k): redact_value(str(k), v, depth=depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact_value(key, item, depth=depth + 1) for item in list(value)[:50]]
    return redact_text(value, max_len=MAX_FIELD_CHARS)


def redact_fields(fields: dict[str, Any]) -> dict[str, Any]:
    return {str(key): redact_value(str(key), value) for key, value in fields.items()}


_failure_logger = logging.getLogger("app.failure")


def logged_failure(exc: BaseException, *, what: str, logger: logging.Logger | None = None) -> str:
    """For an error that is shown to a caller or kept in a record they can read: the whole exception (message and trace)
    goes to the server log, redacted like every line, and what is returned is only its class name. An exception's own
    text can carry an upstream answer body, a URL, a host name, a path or a database statement."""

    (logger or _failure_logger).warning("%s", what, exc_info=exc, extra={"error_type": exc.__class__.__name__})
    return exc.__class__.__name__


# ---------------------------------------------------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------------------------------------------------

#: What every LogRecord has; anything else on a record came from ``extra=`` and is written as a field.
_STANDARD_ATTRS = frozenset(
    vars(logging.LogRecord("x", logging.INFO, "x", 0, "x", None, None)).keys()
    | {"message", "asctime", "hawk_context", "taskName"}
)
#: Fields only the bound context may set (see ``bind_log_context``/``update_log_context``).
_CONTEXT_OWNED = ("tenant_id", "user_id", "request_id", "task_id")
_RESERVED = {"timestamp", "level", "logger", "message", "service", "exc_type", "exc_info", "stack_info"}


def _utc_iso(created: float) -> str:
    return datetime.fromtimestamp(created, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _record_fields(record: logging.LogRecord) -> tuple[str, dict[str, Any]]:
    """The message and the fields of one record: its context, then its ``extra=``, every one redacted."""

    try:
        message = record.getMessage()
    except Exception:  # noqa: BLE001 - a bad format string still gives a line
        message = f"{record.msg!r} {record.args!r}"
    fields: dict[str, Any] = {}
    context = getattr(record, "hawk_context", None)
    if isinstance(context, dict):
        fields.update(context)
    for key, value in record.__dict__.items():
        if key not in _STANDARD_ATTRS and not key.startswith("_"):
            fields[key] = value
    # app/core/observability.py's log_structured writes one JSON object as the message: its fields become the line's.
    structured_line = False
    if record.name == "app.request" and message.startswith("{") and message.endswith("}"):
        try:
            structured = json.loads(message)
        except ValueError:
            structured = None
        if isinstance(structured, dict):
            event = structured.pop("event", None)
            structured.pop("level", None)
            if structured.get("correlation_id") and "request_id" not in fields:
                fields["request_id"] = structured["correlation_id"]
            fields.update(structured)
            structured_line = True
            message = str(event or "")
    # The context is the server's own (the tenant and user resolved from the session, the request and task ids): a
    # field of the same name from ``extra=`` or a structured message never overrides it (it could come from a header).
    # A structured request line (app.request) carries only the tenant and user the context holds, never its own.
    context = context if isinstance(context, dict) else {}
    for key in _CONTEXT_OWNED:
        if key in context:
            fields[key] = context[key]
        elif structured_line and key in ("tenant_id", "user_id"):
            fields.pop(key, None)
    safe_fields = {}
    for key, value in redact_fields(fields).items():
        safe_fields[f"field_{key}" if key in _RESERVED else key] = value
    return redact_text(message), safe_fields


class JsonFormatter(logging.Formatter):
    """One JSON object a line: timestamp (UTC, ISO 8601), level, logger, message, service, then the context fields."""

    def __init__(self, *, service: str | None = None) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        message, fields = _record_fields(record)
        payload: dict[str, Any] = {
            "timestamp": _utc_iso(record.created),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        if self.service:
            payload["service"] = self.service
        payload.update(fields)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exc_type"] = record.exc_info[0].__name__
            payload["exc_info"] = redact_text(self.formatException(record.exc_info), max_len=16000)
        elif record.exc_text:
            payload["exc_info"] = redact_text(record.exc_text, max_len=16000)
        if record.stack_info:
            payload["stack_info"] = redact_text(self.formatStack(record.stack_info), max_len=16000)
        return json.dumps(payload, default=str, ensure_ascii=False)


_LINE_BREAKS = re.compile(r"[\r\n\u0085\u2028\u2029]")


def one_line(text: str) -> str:
    """``text`` with its line breaks written as \\r and \\n, so it cannot start a log line of its own."""

    return _LINE_BREAKS.sub(lambda m: {"\r": "\\r", "\n": "\\n"}.get(m.group(0), "\\u%04x" % ord(m.group(0))), str(text))


def _text_value(value: Any) -> str:
    plain = isinstance(value, str) and " " not in value and not _LINE_BREAKS.search(value)
    return value if plain else one_line(json.dumps(value, default=str, ensure_ascii=False))


class TextFormatter(logging.Formatter):
    """For a laptop: ``2026-11-26T09:14:03.512Z INFO  app.access  GET /x 200 12.4ms  request_id=… route=…``."""

    def format(self, record: logging.LogRecord) -> str:
        message, fields = _record_fields(record)
        # One record, one line: a value that came from outside (an email's subject, a header, an error's text) can
        # hold CR or LF, and would otherwise start a line that looks like a record of its own.
        message = one_line(message)
        extra = " ".join(f"{one_line(key)}={_text_value(value)}" for key, value in fields.items())
        line = f"{_utc_iso(record.created)} {record.levelname:<7} {record.name}  {message}"
        if extra:
            line = f"{line}  {extra}"
        if record.exc_info and record.exc_info[0] is not None:
            line = f"{line}\n{redact_text(self.formatException(record.exc_info), max_len=16000)}"
        if record.stack_info:
            line = f"{line}\n{redact_text(self.formatStack(record.stack_info), max_len=16000)}"
        return line


class StdoutHandler(logging.StreamHandler):
    """Writes to whatever sys.stdout is at the time (never a stream that was closed or swapped since)."""

    _hawk_handler = True

    def __init__(self) -> None:
        super().__init__(sys.stdout)

    @property  # type: ignore[override]
    def stream(self):  # noqa: ANN201
        return sys.stdout

    @stream.setter
    def stream(self, _value) -> None:  # noqa: ANN001
        pass


# ---------------------------------------------------------------------------------------------------------------------
# The last errors, for the troubleshooting report (app/services/self_check.py)
# ---------------------------------------------------------------------------------------------------------------------


class RecentErrorsHandler(logging.Handler):
    """The last ERROR lines of this process, kept in memory (no personal data: emails and phone numbers removed)."""

    _hawk_handler = True

    def __init__(self, capacity: int = 50) -> None:
        super().__init__(level=logging.ERROR)
        self._lines: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._lines_lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < self.level:
            return
        try:
            message, fields = _record_fields(record)
            line = {
                "at": _utc_iso(record.created),
                "level": record.levelname,
                "logger": record.name,
                "message": redact_sensitive_text(message, max_len=300),
            }
            for key in ("request_id", "task_id", "task_name", "error_type"):
                if fields.get(key):
                    line[key] = str(fields[key])[:128]
            if record.exc_info and record.exc_info[0] is not None:
                line["error_type"] = record.exc_info[0].__name__
            with self._lines_lock:
                self._lines.append(line)
        except Exception:  # noqa: BLE001 - keeping a copy never breaks logging
            pass

    def lines(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lines_lock:
            items = list(self._lines)
        return items[-limit:] if limit > 0 else []


recent_errors = RecentErrorsHandler()


def recent_error_lines(limit: int = 20) -> list[dict[str, Any]]:
    return recent_errors.lines(limit)


# ---------------------------------------------------------------------------------------------------------------------
# The error journal: the last ERROR lines of the API, the worker and beat, on disk, for self-recovery and the
# diagnostics bundle (app/services/self_recovery.py, app/services/diagnostics_bundle.py)
# ---------------------------------------------------------------------------------------------------------------------

#: Under the data folder (HAWK_DATA_DIR, shared by api, worker and beat): one file per service, kept small.
JOURNAL_DIR = "logs"
JOURNAL_MAX_BYTES = 1_000_000
JOURNAL_MESSAGE_CHARS = 500
JOURNAL_TRACE_CHARS = 3000


def journal_dir(data_dir: Any = None) -> Any:
    from pathlib import Path

    if data_dir is None:
        from app.core.config import settings

        data_dir = settings.hawk_data_dir
    return Path(str(data_dir)) / JOURNAL_DIR


class ErrorJournalHandler(logging.Handler):
    """ERROR lines (and worse) as JSON, one a line, in ``<data>/logs/errors-<service>.jsonl``. Redacted twice: the
    secrets as every log line (``redact_text``), then emails and phone numbers (``redact_sensitive_text``); never a
    prompt (the raw-material fields are omitted). At JOURNAL_MAX_BYTES the file moves to ``.1`` (one kept)."""

    _hawk_handler = True

    def __init__(self, *, service: str, data_dir: Any = None, max_bytes: int = JOURNAL_MAX_BYTES) -> None:
        super().__init__(level=logging.ERROR)
        self.service = re.sub(r"[^a-z0-9_-]", "", str(service or "api").lower()) or "api"
        self.directory = journal_dir(data_dir)
        self.max_bytes = max_bytes
        self._file_lock = threading.Lock()

    @property
    def file(self) -> Any:
        return self.directory / f"errors-{self.service}.jsonl"

    def line_for(self, record: logging.LogRecord) -> dict[str, Any]:
        message, fields = _record_fields(record)
        line: dict[str, Any] = {
            "at": _utc_iso(record.created),
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "message": redact_sensitive_text(message, max_len=JOURNAL_MESSAGE_CHARS),
        }
        for key in ("request_id", "task_id", "task_name", "tenant_id", "error_type", "route", "status"):
            if fields.get(key) not in (None, ""):
                line[key] = str(fields[key])[:128]
        if record.exc_info and record.exc_info[0] is not None:
            line["error_type"] = record.exc_info[0].__name__
            try:
                trace = logging.Formatter().formatException(record.exc_info)
            except Exception:  # noqa: BLE001
                trace = ""
            # The last lines of the trace are where it failed; they are what is kept.
            line["trace"] = redact_sensitive_text(redact_text(trace, max_len=100_000)[-JOURNAL_TRACE_CHARS:], max_len=JOURNAL_TRACE_CHARS)
        return line

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < self.level:
            return
        try:
            text = json.dumps(self.line_for(record), default=str, ensure_ascii=False) + "\n"
            with self._file_lock:
                self.directory.mkdir(parents=True, exist_ok=True)
                try:
                    if self.file.stat().st_size > self.max_bytes:
                        os.replace(self.file, self.file.with_name(self.file.name + ".1"))
                except OSError:
                    pass
                with open(self.file, "a", encoding="utf-8") as out:
                    out.write(text)
        except Exception:  # noqa: BLE001 - the journal never breaks logging
            pass


# ---------------------------------------------------------------------------------------------------------------------
# The activity log files: every line the service writes on stdout, also on the data volume, for the console's Logs
# download (app/services/log_export.py). The root filesystem is read-only; the data folder is the one place every
# service can write.
#
#   <service>-<day>[.<n>].jsonl          the service's lines, in numbered segments of ACTIVITY_SEGMENT_BYTES
#   <service>-access-<day>[.<n>].jsonl   its access lines (one per request) below WARNING, on a budget of their own,
#                                        so a flood of unauthenticated requests never pushes the service's own lines out
#
# Budgets: each stream keeps at most its cap (oldest segments deleted first); INFO lines of the service's own stream stop
# for the day at ACTIVITY_INFO_DAY_BYTES (one ERROR line says so), WARNING and above are always written; the whole
# folder stays under ACTIVITY_TOTAL_BYTES (oldest segments of any service first, including services that stopped
# writing), and nothing is kept past ACTIVITY_KEEP_DAYS. Each line is one os.write on an O_APPEND descriptor, so lines
# from several processes never interleave; files are opened with O_NOFOLLOW and must be regular files.
# ---------------------------------------------------------------------------------------------------------------------

ACTIVITY_KEEP_DAYS = 15
ACTIVITY_SEGMENT_BYTES = 16_000_000
ACTIVITY_STREAM_CAP = {"main": 400_000_000, "access": 200_000_000}
ACTIVITY_INFO_DAY_BYTES = 150_000_000
ACTIVITY_TOTAL_BYTES = 2_000_000_000
ACCESS_LOGGER = "app.access"
_ACTIVITY_NAME = re.compile(r"^(?P<service>[a-z0-9_-]+?)-(?P<day>\d{4}-\d{2}-\d{2})(?:\.(?P<seg>\d{1,4}))?\.jsonl$")
_OPEN_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def activity_file_parts(name: str) -> tuple[str, str, int] | None:
    """(stream, YYYY-MM-DD, segment) for an activity log file's name, None for any other file."""

    match = _ACTIVITY_NAME.fullmatch(name)
    return (match.group("service"), match.group("day"), int(match.group("seg") or 0)) if match else None


def activity_file_day(name: str) -> tuple[str, str] | None:
    parts = activity_file_parts(name)
    return (parts[0], parts[1]) if parts else None


def open_regular_for_append(path: Any) -> int:
    """An O_APPEND descriptor on a regular file (never through a symbolic link, never a fifo or device)."""

    import stat

    fd = os.open(str(path), _OPEN_FLAGS, 0o640)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


class _Stream:
    __slots__ = ("day", "day_base", "fd", "segment")

    def __init__(self) -> None:
        self.day = ""
        self.segment = 0
        self.fd: int | None = None
        self.day_base = 0


class ActivityFileHandler(logging.Handler):
    """Every record's JSON line (the same, already redacted, line as stdout's) in the files described above."""

    _hawk_handler = True

    def __init__(
        self,
        *,
        service: str,
        data_dir: Any = None,
        keep_days: int = ACTIVITY_KEEP_DAYS,
        segment_bytes: int = ACTIVITY_SEGMENT_BYTES,
        stream_caps: dict[str, int] | None = None,
        info_day_bytes: int = ACTIVITY_INFO_DAY_BYTES,
        total_bytes: int = ACTIVITY_TOTAL_BYTES,
    ) -> None:
        super().__init__(level=logging.INFO)
        self.service = re.sub(r"[^a-z0-9_]", "", str(service or "api").lower()) or "api"
        self.directory = journal_dir(data_dir)
        self.keep_days = max(1, int(keep_days))
        self.segment_bytes = max(1024, int(segment_bytes))
        self.stream_caps = dict(stream_caps or ACTIVITY_STREAM_CAP)
        self.info_day_bytes = int(info_day_bytes)
        self.total_bytes = int(total_bytes)
        self.setFormatter(JsonFormatter(service=self.service))
        self._file_lock = threading.Lock()
        self._streams = {"main": _Stream(), "access": _Stream()}
        self._budget_noted_day = ""

    def stream_name(self, kind: str) -> str:
        return self.service if kind == "main" else f"{self.service}-access"

    def file_for(self, kind: str, day: str, segment: int = 0) -> Any:
        suffix = f".{segment}" if segment else ""
        return self.directory / f"{self.stream_name(kind)}-{day}{suffix}.jsonl"

    # -- housekeeping ---------------------------------------------------------------------------------------------

    def _files(self) -> list[tuple[str, str, int, Any, int]]:
        found = []
        try:
            entries = list(os.scandir(self.directory))
        except OSError:
            return found
        for entry in entries:
            parts = activity_file_parts(entry.name)
            if not parts:
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            found.append((parts[0], parts[1], parts[2], entry.path, size))
        return found

    def prune(self, today: str) -> None:
        """Days past keep_days (every service's, so one that stopped writing goes too), then the stream caps, then the
        folder's total cap: oldest segments first, never a segment this handler is writing."""

        from datetime import date, timedelta

        cutoff = (date.fromisoformat(today) - timedelta(days=self.keep_days - 1)).isoformat()
        current = {str(self.file_for(kind, s.day, s.segment)) for kind, s in self._streams.items() if s.day}
        files = self._files()
        kept = []
        for item in files:
            if item[1] < cutoff and item[3] not in current:
                self._unlink(item[3])
            else:
                kept.append(item)
        for kind, cap in self.stream_caps.items():
            name = self.stream_name(kind)
            mine = sorted((f for f in kept if f[0] == name), key=lambda f: (f[1], f[2]))
            total = sum(f[4] for f in mine)
            for item in mine:
                if total <= cap:
                    break
                if item[3] in current:
                    continue
                self._unlink(item[3])
                total -= item[4]
                kept.remove(item)
        total = sum(f[4] for f in kept)
        for item in sorted(kept, key=lambda f: (f[1], f[2])):
            if total <= self.total_bytes:
                break
            if item[3] in current:
                continue
            self._unlink(item[3])
            total -= item[4]

    @staticmethod
    def _unlink(path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    # -- writing --------------------------------------------------------------------------------------------------

    def _close(self, stream: _Stream) -> None:
        if stream.fd is not None:
            try:
                os.close(stream.fd)
            except OSError:
                pass
            stream.fd = None

    def _open(self, kind: str, stream: _Stream, day: str) -> None:
        """The newest segment of today that still has room (another process may have started it), else the next."""

        self._close(stream)
        name = self.stream_name(kind)
        segments = sorted((f for f in self._files() if f[0] == name and f[1] == day), key=lambda f: f[2])
        segment = 0
        base = 0
        if segments:
            last = segments[-1]
            segment = last[2] if last[4] < self.segment_bytes else last[2] + 1
            base = sum(f[4] for f in segments if f[2] < segment)
        stream.fd = open_regular_for_append(self.file_for(kind, day, segment))
        stream.day = day
        stream.segment = segment
        stream.day_base = base

    def _write(self, kind: str, data: bytes, day: str) -> int:
        stream = self._streams[kind]
        if stream.fd is None or stream.day != day:
            day_changed = stream.day != day
            self._open(kind, stream, day)
            if day_changed:
                self.prune(day)
        os.write(stream.fd, data)
        size = os.fstat(stream.fd).st_size
        if size >= self.segment_bytes:
            stream.day_base += size
            self._close(stream)
            stream.segment += 1
            stream.fd = open_regular_for_append(self.file_for(kind, day, stream.segment))
            self.prune(day)
            size = 0
        return stream.day_base + size

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < self.level:
            return
        try:
            data = (self.format(record) + "\n").encode("utf-8", "replace")
            day = datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%d")
            kind = "access" if record.name == ACCESS_LOGGER and record.levelno < logging.WARNING else "main"
            with self._file_lock:
                self.directory.mkdir(parents=True, exist_ok=True)
                stream = self._streams["main"]
                if kind == "main" and record.levelno < logging.WARNING and stream.day == day and stream.fd is not None:
                    used = stream.day_base + os.fstat(stream.fd).st_size
                    if used >= self.info_day_bytes:
                        if self._budget_noted_day != day:
                            self._budget_noted_day = day
                            note = {"timestamp": _utc_iso(record.created), "level": "ERROR", "logger": "app.logs", "service": self.service, "message": f"Today's log budget for {self.service} is used up ({self.info_day_bytes} bytes): INFO lines stop in the log files until tomorrow; WARNING and worse are still written, and stdout has every line."}
                            self._write("main", (json.dumps(note) + "\n").encode("utf-8"), day)
                        return
                self._write(kind, data, day)
        except Exception:  # noqa: BLE001, S110 - the log file never breaks logging
            pass

    def close(self) -> None:
        with self._file_lock:
            for stream in self._streams.values():
                self._close(stream)
        super().close()


def read_error_journal(data_dir: Any = None, *, since: datetime | None = None, limit: int = 500) -> list[dict[str, Any]]:
    """The journal's lines, every service's, oldest first: at most ``limit``, the newest kept, none before ``since``."""

    directory = journal_dir(data_dir)
    lines: list[dict[str, Any]] = []
    try:
        files = sorted(directory.glob("errors-*.jsonl*"))
    except OSError:
        return []
    for file in files:
        try:
            raw = file.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for text in raw[-5000:]:
            try:
                value = json.loads(text)
            except ValueError:
                continue
            if isinstance(value, dict) and value.get("at"):
                lines.append(value)
    if since is not None:
        cutoff = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        lines = [line for line in lines if str(line.get("at")) >= cutoff]
    lines.sort(key=lambda line: str(line.get("at")))
    return lines[-limit:] if limit > 0 else []


# ---------------------------------------------------------------------------------------------------------------------
# Set-up
# ---------------------------------------------------------------------------------------------------------------------

_base_factory = logging.getLogRecordFactory()
_factory_installed = False
_configure_lock = threading.Lock()


def _record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = _base_factory(*args, **kwargs)
    context = _log_context.get()
    if context:
        record.hawk_context = dict(context)
    return record


def install_context_factory() -> None:
    """Every record made from now on carries the current context (also those pytest's caplog sees)."""

    global _factory_installed, _base_factory
    if _factory_installed:
        return
    _base_factory = logging.getLogRecordFactory()
    logging.setLogRecordFactory(_record_factory)
    _factory_installed = True


def _under_tests() -> bool:
    from app.core.config import settings

    return str(settings.env or "").strip().lower() == "test" or bool(os.getenv("TEST_PROFILE")) or "pytest" in sys.modules


def build_handler(*, fmt: str, service: str | None) -> logging.Handler:
    handler = StdoutHandler()
    handler.setFormatter(JsonFormatter(service=service) if fmt == "json" else TextFormatter())
    return handler


def configure_logging(*, service: str | None = None, level: str | None = None, fmt: str | None = None, force: bool = False) -> None:
    """Set logging up once per process: the API (app/main.py), the worker and beat (app/jobs/celery_app.py).

    Under the tests only the context factory is installed (pytest keeps its own handlers), unless ``force``."""

    from app.core.config import settings

    install_context_factory()
    if _under_tests() and not force:
        return
    service = service or str(settings.component_type or "api")
    level_name = (level or settings.log_level or "INFO").upper()
    fmt = (fmt or settings.log_format or "json").lower()
    with _configure_lock:
        root = logging.getLogger()
        for handler in list(root.handlers):
            root.removeHandler(handler)
        root.addHandler(build_handler(fmt=fmt, service=service))
        root.addHandler(recent_errors)
        # The error journal on disk (self-recovery and the diagnostics bundle read it); never when it cannot be written.
        if str(os.environ.get("ERROR_JOURNAL") or "on").strip().lower() != "off":
            root.addHandler(ErrorJournalHandler(service=service))
        # Every line also in a daily file on the data volume, kept 15 days (Logs → Download); LOG_FILES=off turns it off.
        if str(os.environ.get("LOG_FILES") or "on").strip().lower() != "off":
            root.addHandler(ActivityFileHandler(service=service))
        root.setLevel(getattr(logging, level_name, logging.INFO))

        # Uvicorn: its lines through the same handler, and its own access line off (app/main.py writes one per
        # request, with the route and the request id).
        for name in ("uvicorn", "uvicorn.error"):
            uvicorn_logger = logging.getLogger(name)
            uvicorn_logger.handlers.clear()
            uvicorn_logger.propagate = True
        access = logging.getLogger("uvicorn.access")
        access.handlers.clear()
        access.propagate = False
        access.disabled = True

        # Celery: our own start / finish / failure lines (app/jobs/task_logging.py) replace its per-task ones.
        for name in ("celery", "celery.task", "celery.worker", "celery.beat", "celery.app.trace", "celery.worker.strategy"):
            celery_logger = logging.getLogger(name)
            celery_logger.handlers.clear()
            celery_logger.propagate = True
        logging.getLogger("celery.app.trace").setLevel(logging.CRITICAL)
        logging.getLogger("celery.worker.strategy").setLevel(logging.WARNING)

        # Libraries that would otherwise fill the log at INFO.
        for name in ("httpx", "httpcore", "urllib3", "multipart", "passlib", "asyncio"):
            logging.getLogger(name).setLevel(max(logging.WARNING, root.level))
        logging.captureWarnings(True)
