"""Logs → Download (app/api/routers/logs.py, app/services/log_export.py, app/core/log_config.py ActivityFileHandler)."""

from __future__ import annotations

import io
import json
import logging
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core import tenant as tenant_module
from app.core.config import settings
from app.core.log_config import ActivityFileHandler, journal_dir, redact_text
from app.core.permissions import ADMIN_ONLY, default_permissions
from app.db.models.audit import AuditLog
from app.services import log_export
from tests.test_extension_browser_telemetry import (  # noqa: F401
    _headers,
    _register_owner,
    test_env,
)

LICENCE = "HK3.eyJpbnN0YWxsYXRpb24iOiJhYmMifQ.c2lnbmF0dXJlLXNpZ25hdHVyZQ"


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    folder = tmp_path / "data"
    monkeypatch.setattr(settings, "hawk_data_dir", str(folder))
    return folder


def _write_day(folder, service: str, day: str, lines: list[dict]) -> None:
    logs = journal_dir(folder)
    logs.mkdir(parents=True, exist_ok=True)
    with open(logs / f"{service}-{day}.jsonl", "w", encoding="utf-8") as out:
        out.writelines(json.dumps(line) + "\n" for line in lines)


def _zip(response) -> zipfile.ZipFile:
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    return zipfile.ZipFile(io.BytesIO(response.content))


def test_the_permission_is_for_owners_and_admins_and_any_role_given_it() -> None:
    assert "logs.download" in default_permissions("owner")
    assert "logs.download" in default_permissions("admin")
    for role in ("auditor", "operator", "viewer"):
        assert "logs.download" not in default_permissions(role)
    assert "logs.download" not in ADMIN_ONLY
    assert ("GET", "/logs/download") in tenant_module.DELEGATION_REFUSED


def test_days_are_clamped_to_the_choices_and_never_above_fifteen() -> None:
    assert log_export.clamp_days(15) == 15
    assert log_export.clamp_days(90) == 15
    assert log_export.clamp_days(0) == 1
    assert log_export.clamp_days(-4) == 1
    assert log_export.clamp_days(5) == 3
    assert log_export.clamp_days(7) == 7
    assert log_export.clamp_days("x") == 15


def test_redaction_removes_secrets_tokens_cookies_and_licences() -> None:
    raw = json.dumps(
        {
            "message": f"GET /x Authorization: Bearer abc.def.ghi cookie=hawk_session=s3cr3tvalue licence {LICENCE}",
            "password": "hunter2-hunter2",
            "api_key": "k-123456789",
            "headers": {"Authorization": "Bearer zzz", "Cookie": "hawk_session=abcdef"},
        }
    )
    clean = log_export.redact_line(raw)
    for secret in ("hunter2", "k-123456789", "abc.def.ghi", "s3cr3tvalue", LICENCE, "zzz", "abcdef"):
        assert secret not in clean, secret
    # The stdout log redaction also hides a licence now.
    assert LICENCE not in redact_text(f"imported {LICENCE}")


def test_owner_downloads_a_zip_with_manifest_logs_and_audit(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-owner@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    today = datetime.now(UTC).date()
    _write_day(data_dir, "api", today.isoformat(), [{"timestamp": "t", "message": "request ok", "tenant_id": owner["tenant_id"]}, {"message": f"token={LICENCE}"}])
    _write_day(data_dir, "worker", (today - timedelta(days=2)).isoformat(), [{"message": "job done", "password": "pw-secret-1"}])
    _write_day(data_dir, "api", (today - timedelta(days=20)).isoformat(), [{"message": "too old"}])

    options = client.get("/logs/options", headers=headers)
    assert options.status_code == 200, options.text
    assert options.json()["days"] == [1, 3, 7, 15] and options.json()["defaultDays"] == 15

    archive = _zip(client.get("/logs/download?days=99", headers=headers))
    names = set(archive.namelist())
    manifest = json.loads(archive.read("manifest.json"))
    assert manifest["range"]["days"] == 15
    assert manifest["version"] and manifest["generated_at"]
    assert f"api/api-{today.isoformat()}.jsonl" in names
    assert f"worker/worker-{(today - timedelta(days=2)).isoformat()}.jsonl" in names
    assert not any("too old" in archive.read(name).decode() for name in names if name.endswith(".jsonl"))
    assert "audit/audit-log.jsonl" in names
    import hashlib

    for entry in manifest["files"]:
        assert hashlib.sha256(archive.read(entry["name"])).hexdigest() == entry["sha256"], entry["name"]
        assert archive.getinfo(entry["name"]).file_size == entry["bytes"]
    everything = "".join(archive.read(name).decode() for name in names)
    assert LICENCE not in everything and "pw-secret-1" not in everything
    missing = {item["component"] for item in manifest["missing"]}
    # Missing parts are noted, not fatal: beat and migrations wrote nothing here; web and the proxy log to stdout.
    assert {"beat", "migrations", "web", "proxy"} <= missing

    with test_env["SessionLocal"]() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "logs.downloaded")).all()
    assert len(rows) == 1
    assert rows[0].payload["days"] == 15 and rows[0].payload["requested_days"] == 99
    assert rows[0].payload["from"] and rows[0].payload["to"]


def test_a_short_range_leaves_older_days_out(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-range@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    today = datetime.now(UTC).date()
    _write_day(data_dir, "api", today.isoformat(), [{"message": "today"}])
    _write_day(data_dir, "api", (today - timedelta(days=5)).isoformat(), [{"message": "five days ago"}])
    archive = _zip(client.get("/logs/download?days=1", headers=headers))
    assert f"api/api-{today.isoformat()}.jsonl" in archive.namelist()
    assert f"api/api-{(today - timedelta(days=5)).isoformat()}.jsonl" not in archive.namelist()


def test_nothing_on_disk_still_downloads_with_everything_noted(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-empty@acme.ai")
    archive = _zip(client.get("/logs/download", headers=_headers(owner["access_token"], owner["tenant_id"])))
    manifest = json.loads(archive.read("manifest.json"))
    missing = {item["component"] for item in manifest["missing"]}
    assert {"api", "worker", "beat", "migrations"} <= missing
    assert "audit/audit-log.jsonl" in archive.namelist()


def test_another_tenants_admin_gets_only_their_own_lines(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    first = _register_owner(client, email="installation@acme.ai")
    with test_env["SessionLocal"]() as db:
        from app.db.models.tenant import Tenant

        db.get(Tenant, first["tenant_id"]).created_at = datetime(2020, 1, 1, tzinfo=UTC)
        db.commit()
    other = _register_owner(client, email="customer@beta.ai")
    today = datetime.now(UTC).date().isoformat()
    _write_day(data_dir, "api", today, [{"message": "first tenant line", "tenant_id": first["tenant_id"]}, {"message": "other tenant line", "tenant_id": other["tenant_id"]}, {"message": "server line"}])

    archive = _zip(client.get("/logs/download", headers=_headers(other["access_token"], other["tenant_id"])))
    text = archive.read(f"api/api-{today}.jsonl").decode()
    assert "other tenant line" in text and "first tenant line" not in text and "server line" not in text
    assert json.loads(archive.read("manifest.json"))["scope"] == "tenant"

    full = _zip(client.get("/logs/download", headers=_headers(first["access_token"], first["tenant_id"])))
    text = full.read(f"api/api-{today}.jsonl").decode()
    assert "first tenant line" in text and "other tenant line" in text and "server line" in text
    assert json.loads(full.read("manifest.json"))["scope"] == "installation"


def test_people_without_the_permission_are_refused(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-perm@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    made = client.post("/iam/people", headers=headers, json={"email": "viewer@acme.ai", "role": "viewer", "password": "Chosen-Pass-99"})
    assert made.status_code in (200, 201), made.text
    signed_in = client.post("/auth/login", json={"email": "viewer@acme.ai", "password": "Chosen-Pass-99"})
    if signed_in.status_code != 200 or "access_token" not in signed_in.json():
        pytest.skip("this build asks a new person to change their password first")
    viewer = _headers(signed_in.json()["access_token"], owner["tenant_id"])
    assert client.get("/logs/download", headers=viewer).status_code == 403
    assert client.get("/logs/options", headers=viewer).status_code == 403


def test_downloads_are_rate_limited(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-rate@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    for _ in range(3):
        assert client.get("/logs/download?days=1", headers=headers).status_code == 200
    limited = client.get("/logs/download?days=1", headers=headers)
    assert limited.status_code == 429
    assert limited.headers.get("retry-after")


def _logger_with(handler, name="hawk.test.activity"):
    logger = logging.getLogger(name)
    logger.propagate = False
    for old in list(logger.handlers):
        logger.removeHandler(old)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


def test_the_activity_files_rotate_daily_keep_fifteen_days_and_prune_stopped_services(tmp_path) -> None:
    handler = ActivityFileHandler(service="api", data_dir=tmp_path, keep_days=15)
    logs = journal_dir(tmp_path)
    logs.mkdir(parents=True)
    old = (datetime.now(UTC).date() - timedelta(days=20)).isoformat()
    recent = (datetime.now(UTC).date() - timedelta(days=3)).isoformat()
    (logs / f"api-{old}.jsonl").write_text("{}\n")
    (logs / f"api-{recent}.jsonl").write_text("{}\n")
    (logs / f"worker-{old}.jsonl").write_text("{}\n")  # a service that stopped writing
    logger = _logger_with(handler)
    try:
        for index in range(40):
            logger.info("line %s Authorization: Bearer secret-token-%s", index, index)
    finally:
        logger.removeHandler(handler)
        handler.close()
    today = datetime.now(UTC).date().isoformat()
    body = (logs / f"api-{today}.jsonl").read_text()
    assert not (logs / f"api-{old}.jsonl").exists()
    assert (logs / f"api-{recent}.jsonl").exists()
    assert not (logs / f"worker-{old}.jsonl").exists()
    assert "secret-token" not in body
    assert len(body.splitlines()) == 40
    for line in body.splitlines():
        json.loads(line)


def test_segments_rotate_and_the_stream_cap_drops_the_oldest(tmp_path) -> None:
    handler = ActivityFileHandler(service="api", data_dir=tmp_path, segment_bytes=1024, stream_caps={"main": 3000, "access": 3000}, info_day_bytes=10**9)
    logger = _logger_with(handler)
    try:
        for index in range(200):
            logger.info("segment line %04d %s", index, "x" * 40)
    finally:
        logger.removeHandler(handler)
        handler.close()
    logs = journal_dir(tmp_path)
    files = sorted(p.name for p in logs.iterdir())
    assert len(files) > 1 and all(name.startswith("api-") for name in files)
    assert sum((logs / name).stat().st_size for name in files) <= 3000 + 1024 + 400
    # the newest lines are the ones kept
    newest = "".join((logs / name).read_text() for name in files)
    assert "segment line 0199" in newest and "segment line 0000" not in newest


def test_junk_access_lines_never_push_out_the_services_warnings(tmp_path) -> None:
    handler = ActivityFileHandler(service="api", data_dir=tmp_path, segment_bytes=2048, stream_caps={"main": 10**6, "access": 4096}, info_day_bytes=1500)
    access = _logger_with(handler, "app.access")
    own = _logger_with(handler, "hawk.test.own")
    try:
        for index in range(300):
            access.info("GET /junk-%s 404", index)
        for index in range(60):
            own.info("own info %s %s", index, "y" * 30)
        own.warning("an important warning")
        own.error("an important error")
    finally:
        for logger in (access, own):
            logger.removeHandler(handler)
        handler.close()
    logs = journal_dir(tmp_path)
    today = datetime.now(UTC).date().isoformat()
    access_bytes = sum(p.stat().st_size for p in logs.iterdir() if p.name.startswith("api-access-"))
    assert 0 < access_bytes <= 4096 + 2048 + 400
    main = "".join(p.read_text() for p in sorted(logs.iterdir()) if p.name.startswith(f"api-{today}"))
    assert "an important warning" in main and "an important error" in main
    lines = [json.loads(line) for line in main.splitlines()]
    budget = [line for line in lines if "budget" in line["message"]]
    assert len(budget) == 1 and budget[0]["level"] == "ERROR"
    assert "own info 59" not in main  # INFO stopped once the day's budget was used


def test_the_total_cap_prunes_across_services(tmp_path) -> None:
    logs = journal_dir(tmp_path)
    logs.mkdir(parents=True)
    yesterday = (datetime.now(UTC).date() - timedelta(days=1)).isoformat()
    (logs / f"worker-{yesterday}.jsonl").write_text("w" * 5000)
    handler = ActivityFileHandler(service="api", data_dir=tmp_path, segment_bytes=1024, total_bytes=3000)
    logger = _logger_with(handler)
    try:
        for index in range(60):
            logger.info("total cap line %s %s", index, "z" * 30)
    finally:
        logger.removeHandler(handler)
        handler.close()
    assert not (logs / f"worker-{yesterday}.jsonl").exists()


def test_a_symlink_in_the_logs_folder_is_never_written_or_exported(tmp_path, monkeypatch) -> None:
    logs = journal_dir(tmp_path)
    logs.mkdir(parents=True)
    target = tmp_path / "outside.txt"
    target.write_text("SECRET-OUTSIDE\n")
    today = datetime.now(UTC).date().isoformat()
    (logs / f"api-{today}.jsonl").symlink_to(target)
    handler = ActivityFileHandler(service="api", data_dir=tmp_path)
    logger = _logger_with(handler)
    try:
        logger.info("must not land in the outside file")
    finally:
        logger.removeHandler(handler)
        handler.close()
    assert target.read_text() == "SECRET-OUTSIDE\n"
    archive = zipfile.ZipFile(io.BytesIO(b"".join(log_export.stream_zip(None, days=1, tenant_id="t", installation=True, data_dir=tmp_path, include_audit=False))))
    assert not any("SECRET-OUTSIDE" in archive.read(name).decode() for name in archive.namelist())


_MULTI_SCRIPT = """
import logging, sys
from app.core.log_config import ActivityFileHandler
handler = ActivityFileHandler(service="api", data_dir=sys.argv[1], segment_bytes=10**8)
logger = logging.getLogger("multi")
logger.propagate = False
logger.addHandler(handler)
logger.setLevel(logging.INFO)
for index in range(400):
    logger.info("proc %s line %s %s", sys.argv[2], index, "p" * 200)
handler.close()
"""


def test_several_processes_write_whole_lines(tmp_path) -> None:
    import subprocess
    import sys
    from pathlib import Path

    api_root = Path(__file__).resolve().parents[1]
    procs = [subprocess.Popen([sys.executable, "-c", _MULTI_SCRIPT, str(tmp_path), str(n)], cwd=api_root) for n in range(4)]
    for proc in procs:
        assert proc.wait(timeout=120) == 0
    logs = journal_dir(tmp_path)
    lines = "".join(p.read_text() for p in logs.iterdir()).splitlines()
    assert len(lines) == 1600
    for line in lines:
        json.loads(line)


def test_one_day_is_the_last_24_hours_including_yesterdays_file(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner = _register_owner(client, email="logs-window@acme.ai")
    now = datetime.now(UTC)
    yesterday = (now - timedelta(days=1)).date().isoformat()
    def stamp(moment):
        return moment.isoformat(timespec="seconds").replace("+00:00", "Z")
    _write_day(data_dir, "api", yesterday, [
        {"timestamp": stamp(now - timedelta(hours=30)), "message": "thirty hours ago"},
        {"timestamp": stamp(now - timedelta(hours=23)), "message": "twenty-three hours ago"},
    ])
    archive = _zip(client.get("/logs/download?days=1", headers=_headers(owner["access_token"], owner["tenant_id"])))
    text = "".join(archive.read(name).decode() for name in archive.namelist() if name.startswith("api/"))
    assert "twenty-three hours ago" in text and "thirty hours ago" not in text


def test_the_audit_log_needs_audit_permission_too(test_env, data_dir, monkeypatch) -> None:  # noqa: F811 - the shared fixture
    from app.api.routers import logs as logs_router

    client = test_env["client"]
    owner = _register_owner(client, email="logs-audit-perm@acme.ai")
    monkeypatch.setattr(logs_router, "_may_read_audit", lambda ctx: False)
    archive = _zip(client.get("/logs/download?days=1", headers=_headers(owner["access_token"], owner["tenant_id"])))
    assert "audit/audit-log.jsonl" not in archive.namelist()
    missing = {item["component"]: item["reason"] for item in json.loads(archive.read("manifest.json"))["missing"]}
    assert "audit.view" in missing["audit"]


def test_audit_entries_keep_their_content_and_lose_their_secrets(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    from app.services.audit_service import write_audit_log

    client = test_env["client"]
    owner = _register_owner(client, email="logs-audit-content@acme.ai")
    with test_env["SessionLocal"]() as db:
        write_audit_log(db, tenant_id=owner["tenant_id"], actor_user_id=None, actor_type="system", action="policy.updated", resource_type="policy", resource_id="p1",
                        payload={"reason": "Mode changed to Block", "mode": "block", "client_secret": "cs-very-secret-1", "nested": {"db_password": "pw-nested-1", "note": "kept note"}})
        db.commit()
    archive = _zip(client.get("/logs/download?days=1", headers=_headers(owner["access_token"], owner["tenant_id"])))
    text = archive.read("audit/audit-log.jsonl").decode()
    entry = next(json.loads(line) for line in text.splitlines() if json.loads(line)["action"] == "policy.updated")
    assert entry["payload"]["reason"] == "Mode changed to Block" and entry["payload"]["mode"] == "block"
    assert entry["payload"]["nested"]["note"] == "kept note"
    assert "cs-very-secret-1" not in text and "pw-nested-1" not in text


def test_traces_keep_their_length_in_the_export() -> None:
    trace = "Traceback (most recent call last):\n" + ("  File \"x.py\", line 1, in f\n" * 200)
    line = log_export.redact_line(json.dumps({"message": "boom", "exc_info": trace}))
    assert len(json.loads(line)["exc_info"]) > 4000


def test_a_second_download_while_one_runs_is_refused(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    from app.api.routers import logs as logs_router

    client = test_env["client"]
    owner = _register_owner(client, email="logs-busy@acme.ai")
    holder = logs_router._ExportLock(journal_dir(data_dir))
    assert holder.acquire()
    try:
        busy = client.get("/logs/download?days=1", headers=_headers(owner["access_token"], owner["tenant_id"]))
        assert busy.status_code == 409 and busy.headers.get("retry-after")
    finally:
        holder.release()
    assert client.get("/logs/download?days=1", headers=_headers(owner["access_token"], owner["tenant_id"])).status_code == 200


def test_parallel_downloads_never_pass_the_limit(test_env, data_dir) -> None:  # noqa: F811 - the shared fixture
    from concurrent.futures import ThreadPoolExecutor

    client = test_env["client"]
    owner = _register_owner(client, email="logs-parallel@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(lambda _: client.get("/logs/download?days=1", headers=headers).status_code, range(8)))
    assert codes.count(200) <= 3
    assert set(codes) <= {200, 409, 429}
    with test_env["SessionLocal"]() as db:
        assert len(db.scalars(select(AuditLog).where(AuditLog.action == "logs.downloaded", AuditLog.tenant_id == owner["tenant_id"])).all()) <= 3
