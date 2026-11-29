"""Uploaded file content, pasted text and prompt secrets are evaluated in memory and never written to the database.

A fake AWS access key and a fake ``sk-`` key are put in an uploaded .txt (text preview and base64 content), in a paste
and in a prompt, sent through every browser-extension route that receives content, and then every row of every table
is searched for them.
"""

from __future__ import annotations

import base64
import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.monitoring import MonitoringSignal
from app.db.session import Base, get_db
from app.main import app
from app.services.transient_content import storage_safe_file_meta, storage_safe_text

# Obviously fake test values (the AWS one is the documented example key).
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_SK_KEY = "sk-hawkfaketestkey0000000000000000"
FILE_TEXT = f"config for the demo\naws_access_key_id = {FAKE_AWS_KEY}\nopenai = {FAKE_SK_KEY}\n"
FILE_B64 = base64.b64encode(FILE_TEXT.encode("utf-8")).decode("ascii")
NEEDLES = [FAKE_AWS_KEY, FAKE_SK_KEY, FILE_B64, FILE_B64[:40], "hawkfaketestkey"]


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'content.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield {"client": client, "engine": engine, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/auth/register",
        json={"email": "content-owner@example.com", "password": "Password123!", "full_name": "Content Owner"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def _file_meta() -> list[dict]:
    return [
        {
            "name": "demo-config.txt",
            "size": len(FILE_TEXT),
            "type": "text/plain",
            "mime_type": "text/plain",
            "text_preview": FILE_TEXT,
            "inline_text_preview": True,
            "content_b64": FILE_B64,
            "content_encoding": "base64",
            "ocr_text": FILE_TEXT,
            "extracted_text": FILE_TEXT,
        }
    ]


def _leaks(engine) -> list[str]:
    found: list[str] = []
    with engine.connect() as conn:
        for table in Base.metadata.sorted_tables:
            for row in conn.execute(select(table)).mappings():
                blob = json.dumps({key: str(value) for key, value in row.items()}, default=str)
                for needle in NEEDLES:
                    if needle in blob:
                        found.append(f"{table.name}: {needle[:16]}")
    return sorted(set(found))


def test_storage_safe_file_meta_keeps_structure_only() -> None:
    [safe] = storage_safe_file_meta(_file_meta())
    assert safe["name"] == "demo-config.txt"
    assert safe["size"] == len(FILE_TEXT)
    assert safe["type"] == "text/plain"
    assert safe["content_sha256"]
    assert set(safe["content_fields_stripped"]) >= {"text_preview", "content_b64", "ocr_text", "extracted_text"}
    for key in ("text_preview", "content_b64", "ocr_text", "extracted_text"):
        assert key not in safe
    assert FAKE_SK_KEY not in json.dumps(safe)
    assert FAKE_AWS_KEY not in storage_safe_text(f"key {FAKE_AWS_KEY} and {FAKE_SK_KEY}")
    assert FAKE_SK_KEY not in storage_safe_text(f"key {FAKE_AWS_KEY} and {FAKE_SK_KEY}")


def test_seeded_secrets_are_absent_from_every_table_after_upload_paste_and_prompt(test_env) -> None:
    client: TestClient = test_env["client"]
    headers = _owner(client)
    base = {"domain": "chatgpt.com", "url": "https://chatgpt.com/", "platform_mode": "enforce", "policy_version": "pv-test"}

    # The evaluation calls carry the content (transiently) so the server can run DLP on it.
    upload_eval = client.post(
        "/telemetry/browser/interaction-eval",
        headers=headers,
        json={
            **base,
            "correlation_id": "content-upload-eval",
            "raw_prompt": f"summarise this file {FAKE_SK_KEY}",
            "prompt_preview_redacted": f"summarise this file {FAKE_SK_KEY}",
            "file_meta": _file_meta(),
        },
    )
    assert upload_eval.status_code == 200, upload_eval.text
    assert upload_eval.json()["decision"] in {"warn", "block"}

    prompt_eval = client.post(
        "/telemetry/browser/interaction-eval",
        headers=headers,
        json={
            **base,
            "correlation_id": "content-prompt-eval",
            "raw_prompt": f"my aws key is {FAKE_AWS_KEY}",
            "prompt_preview_redacted": f"my aws key is {FAKE_AWS_KEY}",
        },
    )
    assert prompt_eval.status_code == 200, prompt_eval.text

    paste_check = client.post(
        "/runtime-control/data-transfer-check",
        headers=headers,
        json={
            "correlation_id": "content-paste-check",
            "copy_context": {
                "source_url": "https://chatgpt.com/",
                "source_domain": "chatgpt.com",
                "source_surface_type": "ai_tool",
                "source_classification_hint": "unknown",
                "copied_text_hash": "fakehash0001",
                "copied_text_preview_redacted": f"paste {FAKE_AWS_KEY} {FAKE_SK_KEY}",
                "pasted_text": FILE_TEXT,
                "timestamp": "2026-11-29T10:00:00Z",
            },
            "paste_context": {
                "destination_url": "https://chatgpt.com/",
                "destination_domain": "chatgpt.com",
                "destination_surface_type": "ai_tool",
                "destination_input_context": "chat_box",
                "timestamp": "2026-11-29T10:00:01Z",
            },
            "pasted_text": FILE_TEXT,
            "policy_version": "pv-test",
            "platform_mode": "enforce",
        },
    )
    assert paste_check.status_code == 200, paste_check.text
    assert paste_check.json()["decision"] in {"warn", "block", "require_justification"}

    upload_check = client.post(
        "/runtime-control/data-transfer-check",
        headers=headers,
        json={
            "correlation_id": "content-upload-check",
            "copy_context": {
                "source_url": "https://chatgpt.com/",
                "source_domain": "chatgpt.com",
                "source_surface_type": "ai_tool",
                "source_classification_hint": "unknown",
                "copied_text_hash": "fakehash0002",
                "copied_text_preview_redacted": "demo-config.txt",
                "timestamp": "2026-11-29T10:00:00Z",
            },
            "paste_context": {
                "destination_url": "https://chatgpt.com/",
                "destination_domain": "chatgpt.com",
                "destination_surface_type": "ai_tool",
                "destination_input_context": "chat_box",
                "timestamp": "2026-11-29T10:00:01Z",
            },
            "file_meta": _file_meta(),
            "policy_version": "pv-test",
            "platform_mode": "enforce",
        },
    )
    assert upload_check.status_code == 200, upload_check.text

    # Telemetry from an older extension that still sends the content: stripped at ingest.
    for event_type, extra in (
        ("file_upload_detected", {"file_meta": _file_meta(), "action_taken": "inspect_on_submit"}),
        ("file_upload_attempted", {"file_meta": _file_meta(), "action_taken": "block"}),
        ("prompt_blocked", {"prompt_preview_redacted": f"blocked {FAKE_AWS_KEY} {FAKE_SK_KEY}", "action_taken": "block", "file_meta": _file_meta()}),
        ("clipboard_paste_detected", {"prompt_preview_redacted": f"pasted {FAKE_SK_KEY}", "copied_text_preview_redacted": f"pasted {FAKE_AWS_KEY}", "action_taken": "block"}),
        ("output_flagged", {"prompt_preview_redacted": f"model said {FAKE_SK_KEY}", "action_taken": "flagged"}),
    ):
        response = client.post(
            "/telemetry/browser",
            headers=headers,
            json={**base, "event_type": event_type, "correlation_id": f"content-{event_type}", **extra},
        )
        assert response.status_code == 200, (event_type, response.text)

    with test_env["SessionLocal"]() as db:
        upload_signals = db.scalars(
            select(MonitoringSignal).where(MonitoringSignal.signal_type == "browser.file_upload_detected")
        ).all()
        assert upload_signals, "the upload is still recorded"
        stored = upload_signals[0].payload["file_meta"][0]
        assert stored["name"] == "demo-config.txt"
        assert stored["size"] == len(FILE_TEXT)
        assert stored["content_sha256"]

    assert _leaks(test_env["engine"]) == []


def _transfer_payload(correlation_id: str, **extra) -> dict:
    return {
        "correlation_id": correlation_id,
        "copy_context": {
            "source_url": "https://chatgpt.com/",
            "source_domain": "chatgpt.com",
            "source_surface_type": "ai_tool",
            "source_classification_hint": "unknown",
            "copied_text_hash": f"hash-{correlation_id}",
            "copied_text_preview_redacted": "config for the demo",
            "timestamp": "2026-11-29T10:00:00Z",
        },
        "paste_context": {
            "destination_url": "https://chatgpt.com/",
            "destination_domain": "chatgpt.com",
            "destination_surface_type": "ai_tool",
            "destination_input_context": "chat_box",
            "timestamp": "2026-11-29T10:00:01Z",
        },
        "policy_version": "pv-test",
        "platform_mode": "enforce",
        **extra,
    }


def test_server_dlp_reads_the_full_pasted_text_not_only_the_preview(test_env) -> None:
    client: TestClient = test_env["client"]
    headers = _owner(client)
    for correlation_id, extra in (("paste-preview-only", {}), ("paste-full-text", {"pasted_text": FILE_TEXT})):
        response = client.post("/runtime-control/data-transfer-check", headers=headers, json=_transfer_payload(correlation_id, **extra))
        assert response.status_code == 200, response.text
    with test_env["SessionLocal"]() as db:
        by_correlation = {
            (row.payload or {}).get("correlation_id"): row.payload or {}
            for row in db.scalars(
                select(MonitoringSignal).where(MonitoringSignal.signal_type == "runtime_control.data_transfer_check")
            ).all()
        }
    # The secret is only in the full pasted text (the preview is clean): the server detectors see it only when the
    # extension sends the text for evaluation.
    assert by_correlation["paste-preview-only"]["contains_sensitive"] is False
    assert by_correlation["paste-full-text"]["contains_sensitive"] is True
    assert "sensitive_entity:api_key" in by_correlation["paste-full-text"]["input_signal_types"]
    assert _leaks(test_env["engine"]) == []


def test_image_without_extractable_text_is_reported_as_unverified(test_env) -> None:
    client: TestClient = test_env["client"]
    headers = _owner(client)
    not_an_image = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64).decode("ascii")
    response = client.post(
        "/runtime-control/data-transfer-check",
        headers=headers,
        json=_transfer_payload(
            "image-unverified",
            file_meta=[{"name": "screenshot.png", "size": 72, "type": "image/png", "mime_type": "image/png", "content_b64": not_an_image}],
        ),
    )
    assert response.status_code == 200, response.text
    assert response.json()["content_unverified"] is True
    with test_env["engine"].connect() as conn:
        for table in Base.metadata.sorted_tables:
            for row in conn.execute(select(table)).mappings():
                assert not_an_image[:40] not in json.dumps({k: str(v) for k, v in row.items()})

    text_file = client.post(
        "/runtime-control/data-transfer-check",
        headers=headers,
        json=_transfer_payload(
            "text-verified",
            file_meta=[{"name": "notes.txt", "size": 12, "type": "text/plain", "text_preview": "hello world"}],
        ),
    )
    assert text_file.status_code == 200, text_file.text
    assert text_file.json()["content_unverified"] is False
