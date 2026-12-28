"""Logs → Download: the last 1, 3, 7 or 15 days of Hawk AI's logs as one .zip, streamed, for troubleshooting.

What is in it (``manifest.json`` lists every file with its size and SHA-256, and every part that was not there):

  api/, worker/, beat/, migrations/   the services' own log lines and their access lines, one JSON object a line
                                      (app/core/log_config.py ActivityFileHandler writes them to <data>/logs in daily
                                      numbered segments, kept 15 days); only lines of the chosen window (1 day = the
                                      last 24 hours, so yesterday's file too);
  errors/                             the error journal of the API, the worker and beat;
  updater/                            the updater's events and the installer's log; watchdog/ the self-check's state;
  audit/audit-log.jsonl               the tenant's audit log for the same days, only for those who may also read or
                                      export the audit log (audit.view / audit.export); else the manifest says so.

Who it is about: lines and audit entries carry people's e-mail addresses and client IP addresses (the installation's
export carries every tenant's); a secret never.

Who gets what: the installation's admins (app/core/installation.py) get every service's lines; another tenant's
admins get only the lines that carry their own tenant id, and their own audit log. The web console and the proxy log
to stdout only (``podman logs``): the manifest says so instead of failing.

Never in it: a secret, a token, a password, a cookie, an Authorization header or a licence key. Every line goes
through the log redaction again (``redact_line``), even though it was redacted when it was written.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from app.core.log_config import (
    REDACTED,
    activity_file_parts,
    journal_dir,
    redact_text,
    redact_value,
)
from app.version import APP_VERSION, PACKAGE_VERSION

FORMAT = "hawk-logs/v1"
DAY_CHOICES = (1, 3, 7, 15)
MAX_DAYS = 15
DEFAULT_DAYS = 15
#: Services whose activity files are collected, and the folder each goes in.
SERVICES = ("api", "worker", "beat", "migrations")
#: Parts that are never on the data volume, and where to find them instead.
STDOUT_ONLY = {
    "web": "The web console logs to stdout only: podman logs hawk-web (or kubectl logs deploy/hawk-ai-web).",
    "proxy": "The proxy (Caddy) logs to stdout only: podman logs hawk-proxy (or kubectl logs deploy/hawk-ai-proxy).",
}
#: A licence (``HK3.<payload>.<signature>``), however it got into a line.
LICENCE_RE = re.compile(r"\bHK\d\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
#: Cookie values that a line may carry outside a header (``hawk_session=…``).
COOKIE_RE = re.compile(r"(?i)\b(hawk_[a-z_]*session[a-z_]*|hawk_csrf|session|csrftoken)=([^;\s\"']+)")
AUDIT_LIMIT = 200_000
#: Traces keep their length (the trace is what a support engineer reads); every other field is cut at 2000 characters.
LONG_FIELDS = {"exc_info": 16_000, "stack_info": 16_000, "trace": 16_000}
#: The zip is handed out in pieces of about this size while a file is still being added.
FLUSH_BYTES = 256 * 1024


def clamp_days(value: Any) -> int:
    """1, 3, 7 or 15; anything else becomes the nearest allowed choice not above 15 (15 when it can't be read)."""

    try:
        days = int(value)
    except (TypeError, ValueError):
        return DEFAULT_DAYS
    if days <= 1:
        return 1
    if days >= MAX_DAYS:
        return MAX_DAYS
    return max(choice for choice in DAY_CHOICES if choice <= days)


def redact_line(text: str) -> str:
    """One log line made safe again: the log redaction, licences, cookie values; JSON keys that name a secret."""

    raw = text.rstrip("\n")
    try:
        value = json.loads(raw)
    except ValueError:
        value = None
    if isinstance(value, dict):
        cleaned = {key: _redact_field(str(key), item) for key, item in value.items()}
        raw = json.dumps(cleaned, ensure_ascii=False, default=str)
    return _finish(raw)


def _redact_field(key: str, item: Any) -> Any:
    if key in LONG_FIELDS and isinstance(item, str):
        return redact_text(item, max_len=LONG_FIELDS[key])
    return redact_value(key, item)


def redact_payload(payload: Any) -> Any:
    """An audit entry's payload with each value redacted by its own key: a secret goes, the rest of what happened stays
    (``redact_value("payload", …)`` would drop the whole entry as raw material)."""

    if isinstance(payload, dict):
        return {str(key): redact_value(str(key), item) for key, item in list(payload.items())[:200]}
    if isinstance(payload, list):
        return [redact_payload(item) for item in payload[:200]]
    return redact_value("value", payload)


def _finish(raw: str) -> str:
    raw = redact_text(raw, max_len=64_000)
    raw = LICENCE_RE.sub("[licence]", raw)
    raw = COOKIE_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", raw)
    return raw


def _iso(moment: dt.datetime) -> str:
    return moment.astimezone(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class _Sink:
    """A write-only stream the zip writes into; what it holds is handed out in pieces as the zip is built."""

    def __init__(self) -> None:
        self.parts: list[bytes] = []
        self.offset = 0
        self.handed = 0

    def write(self, data: bytes) -> int:
        if data:
            self.parts.append(bytes(data))
            self.offset += len(data)
        return len(data)

    def tell(self) -> int:
        return self.offset

    def flush(self) -> None:
        return None

    def take(self) -> bytes:
        out = b"".join(self.parts)
        self.parts = []
        self.handed = self.offset
        return out


def _line_tenant(text: str) -> str:
    try:
        value = json.loads(text)
    except ValueError:
        return ""
    return str(value.get("tenant_id") or "") if isinstance(value, dict) else ""


def _line_time(text: str) -> str:
    """The line's timestamp (ISO 8601, UTC, as JsonFormatter writes it), "" when it has none."""

    try:
        value = json.loads(text)
    except ValueError:
        return ""
    return str(value.get("timestamp") or value.get("at") or "") if isinstance(value, dict) else ""


def _activity_files(directory: Path, first_day: str) -> list[tuple[str, str, int, Path]]:
    """(stream, day, segment, path) of every activity file from first_day on, in order; never a link or a non-file."""

    found: list[tuple[str, str, int, Path]] = []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return found
    for path in entries:
        parsed = activity_file_parts(path.name)
        if not parsed or parsed[1] < first_day:
            continue
        try:
            if path.is_symlink() or not path.is_file():
                continue
        except OSError:
            continue
        found.append((parsed[0], parsed[1], parsed[2], path))
    found.sort(key=lambda item: (item[0], item[1], item[2]))
    return found


def _open_regular(path: Path) -> Any:
    """A text handle on a regular file, opened without following a symbolic link (a link put in the logs folder could
    otherwise point the export at any file the API can read)."""

    import os
    import stat

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path.name}")
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, encoding="utf-8", errors="replace")


def _audit_rows(db: Any, *, tenant_id: str, since: dt.datetime) -> Iterator[bytes]:
    from sqlalchemy import select

    from app.db.models.audit import AuditLog

    query = (
        select(AuditLog)
        .where(AuditLog.tenant_id == tenant_id, AuditLog.created_at >= since)
        .order_by(AuditLog.created_at.asc())
        .limit(AUDIT_LIMIT)
    )
    for row in db.scalars(query):
        line = {
            "at": row.created_at.isoformat() if row.created_at else None,
            "action": row.action,
            "actor_type": getattr(row, "actor_type", None),
            "actor_user_id": getattr(row, "actor_user_id", None),
            "resource_type": getattr(row, "resource_type", None),
            "resource_id": getattr(row, "resource_id", None),
            "payload": redact_payload(getattr(row, "payload", None) or {}),
        }
        yield (_finish(json.dumps(line, ensure_ascii=False, default=str)) + "\n").encode("utf-8")


def stream_zip(
    db: Any,
    *,
    days: int,
    tenant_id: str,
    installation: bool,
    data_dir: Path | str | None = None,
    updater_dir: Path | str | None = None,
    requested_by: str = "",
    now: dt.datetime | None = None,
    manifest_out: dict[str, Any] | None = None,
    include_audit: bool = True,
    session_factory: Any = None,
) -> Iterator[bytes]:
    """The zip, piece by piece, as it is built (never all of it in memory or on disk). ``manifest_out`` (when given) is
    filled with the manifest once the zip is done. The audit log is read with a session of its own from
    ``session_factory`` (opened and closed around that part) when given, else with ``db``."""

    from app.core.config import settings

    now = now or dt.datetime.now(dt.UTC)
    days = clamp_days(days)
    since = now - dt.timedelta(days=days)
    # A rolling window: 1 day is the last 24 hours (yesterday's file too, its lines from this time yesterday on).
    first_day = since.astimezone(dt.UTC).date().isoformat()
    since_iso = _iso(since)
    data_dir = Path(data_dir or settings.hawk_data_dir)
    manifest: dict[str, Any] = {
        "format": FORMAT,
        "product": "Hawk AI",
        "version": APP_VERSION,
        "packageVersion": PACKAGE_VERSION,
        "generated_at": _iso(now),
        "range": {"days": days, "from": _iso(since), "to": _iso(now)},
        "scope": "installation" if installation else "tenant",
        "tenant_id": tenant_id,
        "requested_by": requested_by,
        "files": [],
        "missing": [],
    }
    sink = _Sink()
    archive = zipfile.ZipFile(sink, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6)

    def add_stream(name: str, component: str, chunks: Iterator[bytes]) -> Iterator[bytes]:
        digest = hashlib.sha256()
        size = 0
        with archive.open(name, mode="w", force_zip64=True) as out:
            for chunk in chunks:
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
                if sink.offset - sink.handed >= FLUSH_BYTES:
                    yield sink.take()
        manifest["files"].append({"name": name, "component": component, "bytes": size, "sha256": digest.hexdigest()})
        yield sink.take()

    def lines_of(path: Path, *, only_tenant: str | None, windowed: bool = True) -> Iterator[bytes]:
        try:
            handle = _open_regular(path)
        except OSError:
            return
        with handle:
            for text in handle:
                if not text.strip():
                    continue
                if windowed:
                    stamp = _line_time(text)
                    if stamp and stamp < since_iso:
                        continue
                if only_tenant is not None and _line_tenant(text) != only_tenant:
                    continue
                yield (redact_line(text) + "\n").encode("utf-8")

    only_tenant = None if installation else tenant_id
    logs = journal_dir(data_dir)
    files = _activity_files(logs, first_day)
    for service in SERVICES:
        mine = [path for name, _day, _seg, path in files if name in (service, f"{service}-access")]
        if not mine:
            manifest["missing"].append({"component": service, "reason": f"No {service} log files for these days in {logs} (the service has not written any, or LOG_FILES=off)."})
            continue
        for path in mine:
            yield from add_stream(f"{service}/{path.name}", service, lines_of(path, only_tenant=only_tenant))

    # The error journal (ERROR lines, kept small): the installation's admins only, like the diagnostics bundle.
    if installation:
        journals = sorted(logs.glob("errors-*.jsonl*")) if logs.exists() else []
        if journals:
            for path in journals:
                if path.is_symlink():
                    continue
                yield from add_stream(f"errors/{path.name}", "errors", lines_of(path, only_tenant=None))
        else:
            manifest["missing"].append({"component": "errors", "reason": "The error journal is empty: no errors were recorded."})
        yield sink.take()

        # The updater and the watchdog: their state as the diagnostics bundle reads it.
        from app.services import diagnostics_bundle
        from app.services.updates import companion

        updater = Path(updater_dir) if updater_dir else companion.updater_dir()
        for name, component, make in (
            ("updater/updates.json", "updater", lambda: diagnostics_bundle._updates(data_dir, updater)),
            ("updater/install.json", "updater", lambda: diagnostics_bundle._install(updater)),
            ("watchdog/watchdog.json", "watchdog", lambda: diagnostics_bundle._watchdog(data_dir)),
        ):
            try:
                value = make()
            except Exception as error:  # noqa: BLE001 - a part that cannot be read is noted, never fatal
                manifest["missing"].append({"component": component, "reason": f"{name} could not be read: {redact_text(str(error), max_len=300)}"})
                continue
            yield from add_stream(name, component, iter([(redact_line(json.dumps(value, ensure_ascii=False, default=str, indent=2)) + "\n").encode("utf-8")]))
        yield sink.take()
    else:
        manifest["missing"].append({"component": "errors, updater, watchdog", "reason": "Installation-wide; only the owners and admins of the installation's first tenant download them."})

    for component, reason in STDOUT_ONLY.items():
        manifest["missing"].append({"component": component, "reason": reason})

    if not include_audit:
        manifest["missing"].append({"component": "audit", "reason": "The audit log is left out: it needs the audit.view or audit.export permission as well."})
    else:
        audit_db = session_factory() if session_factory is not None else db
        try:
            yield from add_stream("audit/audit-log.jsonl", "audit", _audit_rows(audit_db, tenant_id=tenant_id, since=since))
        except Exception as error:  # noqa: BLE001
            try:
                audit_db.rollback()
            except Exception:  # noqa: BLE001, S110 - the note below is what matters
                pass
            manifest["missing"].append({"component": "audit", "reason": f"The audit log could not be read: {redact_text(str(error), max_len=300)}"})
        finally:
            if session_factory is not None:
                audit_db.close()

    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    archive.writestr("manifest.json", manifest_bytes)
    archive.close()
    if manifest_out is not None:
        manifest_out.update(manifest)
    yield sink.take()


def file_name(now: dt.datetime, days: int) -> str:
    return f"hawk-ai-logs-{now.astimezone(dt.UTC).strftime('%Y%m%dT%H%M%SZ')}-{clamp_days(days)}d.zip"
