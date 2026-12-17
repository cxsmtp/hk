"""What a caller sees of an internal failure is its kind, never the exception's own text (it can carry an upstream
answer body, a URL with a key, a host, a path or a database statement); the whole error goes to the server log.
Also: request lists that each cost a write have a fixed bound, and parsed documents are closed on every path."""

from __future__ import annotations

import logging
import os

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

SECRET = "postgresql://hawk:Sup3rS3cret@db.internal:5432/hawk"


class _Boom(RuntimeError):
    pass


def test_logged_failure_returns_only_the_class_and_logs_the_whole_error(caplog: pytest.LogCaptureFixture) -> None:
    from app.core.log_config import logged_failure

    with caplog.at_level(logging.WARNING):
        shown = logged_failure(_Boom(f"could not reach {SECRET}"), what="Something failed")
    assert shown == "_Boom"
    assert SECRET not in shown
    record = next(r for r in caplog.records if r.getMessage() == "Something failed")
    assert record.exc_info is not None and SECRET in str(record.exc_info[1])


def test_schema_health_notes_never_carry_the_database_message(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services import schema_health_service

    def refuse(*_args, **_kwargs):
        raise OperationalError("SELECT version_num FROM alembic_version", {}, Exception(f"connection to {SECRET} refused"))

    monkeypatch.setattr(schema_health_service.MigrationContext, "configure", refuse)
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    with sessionmaker(bind=engine)() as db:
        report = schema_health_service.evaluate_schema_health(db)
    notes = " ".join(report.notes)
    assert "migration current head query failed: OperationalError" in notes
    assert SECRET not in notes and "alembic_version" not in notes


def test_brain_provider_health_hides_the_provider_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.brain.providers import provider_factory

    def broken(_name: str):
        fake_key = "sk-" + "abcdef" + "123456"  # built at run time: not a credential
        raise _Boom(f"GET https://api.example/v1?key={fake_key} failed via {SECRET}")

    monkeypatch.setattr(provider_factory, "_build_provider", broken)
    health = provider_factory.provider_health("openai")
    assert health["ok"] is False
    assert health["error"] == "provider_unavailable:_Boom"


def test_connector_error_explains_own_errors_and_hides_library_ones() -> None:
    from app.services.integration_connector_service import explain_connector_error

    assert explain_connector_error(None, ValueError("Give the region as eu or us.")) == "Give the region as eu or us."
    hidden = explain_connector_error(None, KeyError(SECRET))
    assert SECRET not in hidden and hidden.startswith("KeyError")
    hidden = explain_connector_error(None, OperationalError("SELECT 1", {}, Exception(SECRET)))
    assert SECRET not in hidden and "SELECT" not in hidden


def test_surface_batch_and_scoped_rules_lists_have_a_fixed_bound() -> None:
    from app.api.routers.policies import MAX_SCOPED_RULES, ScopedRulesUpdateRequest
    from app.api.routers.surface_coverage import MAX_BATCH_EVENTS, MAX_GRAPH_NOTIFICATIONS, O365GraphEventRequest, UnifiedSurfaceBatchRequest

    with pytest.raises(ValidationError):
        UnifiedSurfaceBatchRequest.model_validate({"events": [{}] * (MAX_BATCH_EVENTS + 1)})
    with pytest.raises(ValidationError):
        O365GraphEventRequest.model_validate({"value": [{}] * (MAX_GRAPH_NOTIFICATIONS + 1)})
    assert len(O365GraphEventRequest.model_validate({"value": [{}] * MAX_GRAPH_NOTIFICATIONS}).value) == MAX_GRAPH_NOTIFICATIONS
    with pytest.raises(ValidationError):
        ScopedRulesUpdateRequest.model_validate({"scoped_rules": [{}] * (MAX_SCOPED_RULES + 1)})
    assert ScopedRulesUpdateRequest.model_validate({"scoped_rules": [{}] * MAX_SCOPED_RULES}).scoped_rules


def test_refused_pdf_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.llm_gateway_secure import document_codec

    closed: list[bool] = []

    class _Encrypted:
        needs_pass = True

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(document_codec.fitz, "open", lambda **_kwargs: _Encrypted())
    with pytest.raises(document_codec.DocumentCodecError, match="encrypted_document"):
        document_codec.parse_document(b"%PDF-1.7 x", file_name="a.pdf", mime_type=document_codec.PDF_MIME)
    assert closed == [True]


def test_ocr_source_image_is_closed_after_its_frames_are_copied(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("PIL")
    import io

    from PIL import Image

    from app.services import ocr_engine

    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), "white").save(buffer, format="PNG")
    closed: list[bool] = []
    real_open = Image.open

    def tracking_open(*args, **kwargs):
        image = real_open(*args, **kwargs)
        real_close = image.close

        def close() -> None:
            closed.append(True)
            real_close()

        image.close = close
        return image

    monkeypatch.setattr(Image, "open", tracking_open)
    frames = ocr_engine._frames(buffer.getvalue())
    assert len(frames) == 1 and frames[0].size == (8, 8)
    assert closed == [True]


def test_redteam_reason_keeps_own_errors_and_hides_library_ones() -> None:
    from app.services.redteam_validation.runs import could_not_run_reason

    assert could_not_run_reason(ValueError("bad input")) == "could not run: ValueError: bad input"
    hidden = could_not_run_reason(OperationalError("SELECT 1", {}, Exception(SECRET)))
    assert hidden == "could not run: OperationalError"


def test_gateway_fail_closed_audit_payload_names_the_error_kind_only(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    from app.api.routers import gateway

    payloads: list[dict] = []
    monkeypatch.setattr(gateway, "_write_best_effort_audit", lambda db, **kwargs: payloads.append(kwargs["payload"]) or "audit-1")
    monkeypatch.setattr(gateway, "_write_best_effort_evidence", lambda db, **kwargs: payloads.append(kwargs["payload"]) or "evidence-1")
    with pytest.raises(HTTPException) as refused:
        gateway._raise_fail_closed(
            db=None, tenant_id="t-1", request_id="r-1", resource_id="ai-1", route_key="gateway.llm.intercept",
            error=OperationalError("INSERT INTO prompts VALUES (%(p)s)", {"p": "x"}, Exception(SECRET)),
        )
    assert refused.value.status_code == 503
    assert payloads and all(p["error"] == "OperationalError" for p in payloads)
    assert SECRET not in str(refused.value.detail)
