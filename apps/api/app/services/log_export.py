"""Logs → Download: the last 1, 3, 7 or 15 days of Hawk AI's logs as one .zip, streamed, for troubleshooting.

What is in it (``manifest.json`` lists every file with its size and SHA-256, and every part that was not there):

  api/, worker/, beat/, migrations/   the services' own log lines, one JSON object a line (app/core/log_config.py
                                      ActivityFileHandler writes them to <data>/logs, one file a day, kept 15 days);
  errors/                             the error journal of the API, the worker and beat;
  updater/                            the updater's events and the installer's log; watchdog/ the self-check's state;
  audit/audit-log.jsonl               the tenant's audit log for the same days.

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
    activity_file_day,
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
        cleaned = {key: redact_value(str(key), item) for key, item in value.items()}
        raw = json.dumps(cleaned, ensure_ascii=False, default=str)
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
        return out


def _line_tenant(text: str) -> str:
    try:
        value = json.loads(text)
    except ValueError:
        return ""
    return str(value.get("tenant_id") or "") if isinstance(value, dict) else ""


def _activity_files(directory: Path, first_day: str) -> list[tuple[str, str, Path]]:
    found: list[tuple[str, str, Path]] = []
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return found
    for path in entries:
        parsed = activity_file_day(path.name)
        if parsed and parsed[1] >= first_day:
            found.append((parsed[0], parsed[1], path))
    return found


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
            "payload": redact_value("payload", getattr(row, "payload", None) or {}),
        }
        yield (redact_line(json.dumps(line, ensure_ascii=False, default=str)) + "\n").encode("utf-8")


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
) -> Iterator[bytes]:
    """The zip, piece by piece. ``manifest_out`` (when given) is filled with the manifest once the zip is done."""

    from app.core.config import settings

    now = now or dt.datetime.now(dt.UTC)
    days = clamp_days(days)
    since = now - dt.timedelta(days=days)
    first_day = (now.date() - dt.timedelta(days=days - 1)).isoformat()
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

    def add_stream(name: str, component: str, chunks: Iterator[bytes]) -> None:
        digest = hashlib.sha256()
        size = 0
        with archive.open(name, mode="w", force_zip64=True) as out:
            for chunk in chunks:
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
        manifest["files"].append({"name": name, "component": component, "bytes": size, "sha256": digest.hexdigest()})

    def lines_of(path: Path, *, only_tenant: str | None) -> Iterator[bytes]:
        try:
            handle = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115 - closed by the with below
        except OSError:
            return
        with handle:
            for text in handle:
                if not text.strip():
                    continue
                if only_tenant is not None and _line_tenant(text) != only_tenant:
                    continue
                yield (redact_line(text) + "\n").encode("utf-8")

    only_tenant = None if installation else tenant_id
    logs = journal_dir(data_dir)
    files = _activity_files(logs, first_day)
    for service in SERVICES:
        mine = [(day, path) for name, day, path in files if name == service]
        if not mine:
            manifest["missing"].append({"component": service, "reason": f"No {service} log files for these days in {logs} (the service has not written any, or LOG_FILES=off)."})
            continue
        for day, path in mine:
            add_stream(f"{service}/{service}-{day}.jsonl", service, lines_of(path, only_tenant=only_tenant))
        yield sink.take()

    # The error journal (ERROR lines, kept small): the installation's admins only, like the diagnostics bundle.
    if installation:
        journals = sorted(logs.glob("errors-*.jsonl*")) if logs.exists() else []
        if journals:
            for path in journals:
                add_stream(f"errors/{path.name}", "errors", lines_of(path, only_tenant=None))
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
            add_stream(name, component, iter([(redact_line(json.dumps(value, ensure_ascii=False, default=str, indent=2)) + "\n").encode("utf-8")]))
        yield sink.take()
    else:
        manifest["missing"].append({"component": "errors, updater, watchdog", "reason": "Installation-wide; only the owners and admins of the installation's first tenant download them."})

    for component, reason in STDOUT_ONLY.items():
        manifest["missing"].append({"component": component, "reason": reason})

    try:
        add_stream("audit/audit-log.jsonl", "audit", _audit_rows(db, tenant_id=tenant_id, since=since))
    except Exception as error:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:  # noqa: BLE001, S110 - the note below is what matters
            pass
        manifest["missing"].append({"component": "audit", "reason": f"The audit log could not be read: {redact_text(str(error), max_len=300)}"})
    yield sink.take()

    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    archive.writestr("manifest.json", manifest_bytes)
    archive.close()
    if manifest_out is not None:
        manifest_out.update(manifest)
    yield sink.take()


def file_name(now: dt.datetime, days: int) -> str:
    return f"hawk-ai-logs-{now.astimezone(dt.UTC).strftime('%Y%m%dT%H%M%SZ')}-{clamp_days(days)}d.zip"
