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


def test_the_activity_file_rotates_daily_keeps_fifteen_days_and_caps_size(tmp_path) -> None:
    handler = ActivityFileHandler(service="api", data_dir=tmp_path, keep_days=15, day_max_bytes=600)
    logs = journal_dir(tmp_path)
    logs.mkdir(parents=True)
    old = (datetime.now(UTC).date() - timedelta(days=20)).isoformat()
    recent = (datetime.now(UTC).date() - timedelta(days=3)).isoformat()
    (logs / f"api-{old}.jsonl").write_text("{}\n")
    (logs / f"api-{recent}.jsonl").write_text("{}\n")
    (logs / f"worker-{old}.jsonl").write_text("{}\n")
    logger = logging.getLogger("hawk.test.activity")
    logger.propagate = False
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        for index in range(40):
            logger.info("line %s Authorization: Bearer secret-token-%s", index, index)
    finally:
        logger.removeHandler(handler)
    today = datetime.now(UTC).date().isoformat()
    body = (logs / f"api-{today}.jsonl").read_text()
    assert not (logs / f"api-{old}.jsonl").exists()
    assert (logs / f"api-{recent}.jsonl").exists()
    assert (logs / f"worker-{old}.jsonl").exists()  # another service's files are its own handler's to prune
    assert "secret-token" not in body
    assert "full" in body.splitlines()[-1]
    assert len(body.encode()) < 600 + 400
    for line in body.splitlines():
        json.loads(line)
