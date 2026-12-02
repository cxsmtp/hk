"""The organisational AI use notice (app/services/ai_use_notice_service.py): off by default, edited on the Policies page,
audit-logged, synced to the extension with the organisation's name in it, returned by /gateway/llm/intercept as the
system message for the calling app, and prepended to the system prompt of the LLM gateway's own chat calls."""

from __future__ import annotations

import os
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.session import Base, get_db
from app.main import app
from app.services import ai_use_notice_service
from app.services.ai_use_notice_service import (
    DEFAULT_NOTICE_TEXT,
    GENERIC_ORGANISATION,
    prepend_system_notice,
    render_notice,
)
from app.services.detection.injection_engine import assess as assess_prompt_injection
from app.services.llm_gateway_secure import gateway as secure_gateway
from app.services.llm_gateway_secure.data_minimizer import HIDDEN_INSTRUCTION_PATTERNS
from app.services.llm_gateway_secure.schemas import SecureCallContext
from app.services.sensitive_data_detection_service import detect_sensitive_data
from ai_system_approval_helpers import approve_ai_system

PASSWORD = "Password123!"


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'notice.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    # The organisation's name from Settings > Branding (an installation file): a fixed one here.
    monkeypatch.setattr("app.services.branding.load", lambda directory=None: {"organisationName": "Acme Bank"})
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield {"client": client, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Notice Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def test_notice_is_off_by_default_and_shows_the_default_text(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "notice-default@example.com")
    body = client.get("/policies/ai-use-notice", headers=headers).json()
    assert body["enabled"] is False
    assert body["uses_default_text"] is True
    assert body["text"] == DEFAULT_NOTICE_TEXT
    assert body["include_organisation_name"] is True
    assert body["organisation_name"] == "Acme Bank"
    assert body["rendered_text"].startswith("Organisational AI use notice: Acme Bank. This conversation is taking place on a Acme Bank-managed device")
    assert "{Organisation}" not in body["rendered_text"]

    sync = client.get("/extension/policy-sync", headers=headers).json()
    assert sync["ai_use_notice"] == {"enabled": False, "text": ""}


def test_turning_the_notice_on_syncs_it_and_is_audit_logged(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "notice-on@example.com")
    saved = client.put("/policies/ai-use-notice", headers=headers, json={"enabled": True, "include_organisation_name": True})
    assert saved.status_code == 200, saved.text
    assert saved.json()["enabled"] is True

    sync = client.get("/extension/policy-sync", headers=headers).json()
    assert sync["ai_use_notice"]["enabled"] is True
    assert "subject to Acme Bank's AI acceptable-use policy" in sync["ai_use_notice"]["text"]
    assert "This request cannot be completed under Acme Bank's AI use policy." in sync["ai_use_notice"]["text"]

    anonymous = client.put("/policies/ai-use-notice", headers=headers, json={"enabled": True, "include_organisation_name": False})
    assert anonymous.status_code == 200, anonymous.text
    text = client.get("/extension/policy-sync", headers=headers).json()["ai_use_notice"]["text"]
    assert "Acme Bank" not in text
    assert f"Organisational AI use notice: {GENERIC_ORGANISATION}." in text

    custom = client.put(
        "/policies/ai-use-notice",
        headers=headers,
        json={"enabled": True, "include_organisation_name": True, "text": "Use AI responsibly at {Organisation}."},
    )
    assert custom.status_code == 200, custom.text
    assert custom.json()["rendered_text"] == "Use AI responsibly at Acme Bank."
    assert custom.json()["uses_default_text"] is False

    with test_env["SessionLocal"]() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "policy.ai_use_notice_updated")).all()
        assert len(rows) == 3
        assert rows[0].payload["enabled"] is True and rows[0].payload["changed"] == ["enabled"]
        assert "text" in rows[-1].payload["changed"]
        assert "Use AI responsibly" not in str(rows[-1].payload)  # the audit log records what changed, not the text


def test_an_empty_text_means_the_default_and_a_too_long_one_is_refused(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "notice-empty@example.com")
    # An empty text means the default text.
    saved = client.put("/policies/ai-use-notice", headers=headers, json={"enabled": True, "text": ""})
    assert saved.status_code == 200, saved.text
    assert saved.json()["uses_default_text"] is True
    too_long = client.put("/policies/ai-use-notice", headers=headers, json={"enabled": True, "text": "x" * 9000})
    assert too_long.status_code == 422


def test_gateway_intercept_returns_the_notice_as_system_message(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "notice-gateway@example.com")
    created = client.post("/ai-systems", headers=headers, json={"name": "Notice App", "description": "", "risk_tier": "LOW"})
    assert created.status_code == 200, created.text
    ai_system_id = created.json()["id"]
    assert approve_ai_system(client, headers, ai_system_id).status_code == 200

    def intercept() -> dict[str, Any]:
        response = client.post(
            "/gateway/llm/intercept",
            headers=headers,
            json={
                "ai_system_id": ai_system_id,
                "actor_type": "human",
                "actor_id": "owner",
                "prompt": "Summarise our travel policy",
                "context_summary": "notice test",
                "attachments_meta": [],
            },
        )
        assert response.status_code == 200, response.text
        return response.json()

    assert intercept()["system_notice"] is None
    assert client.put("/policies/ai-use-notice", headers=headers, json={"enabled": True}).status_code == 200
    result = intercept()
    assert result["system_notice"].startswith("Organisational AI use notice: Acme Bank.")
    assert result["final_decision"] == "allow"


def test_prepend_system_notice_puts_the_notice_first_once() -> None:
    assert prepend_system_notice("You are helpful.", None) == "You are helpful."
    assert prepend_system_notice("You are helpful.", "NOTICE") == "NOTICE\n\nYou are helpful."
    assert prepend_system_notice("NOTICE\n\nYou are helpful.", "NOTICE") == "NOTICE\n\nYou are helpful."
    assert prepend_system_notice(None, "NOTICE") == "NOTICE"


@pytest.mark.parametrize("include_name", [True, False])
def test_the_default_notice_is_not_itself_sensitive_data_or_an_injection(include_name: bool) -> None:
    """Naming kinds of data ("card numbers", "API keys", "passwords") is not sharing them: the notice must not make the
    gateway's own guards block or rewrite the calls it is added to as the system prompt."""

    text = render_notice(DEFAULT_NOTICE_TEXT, organisation="Acme Bank", include_organisation_name=include_name)
    detection = detect_sensitive_data(text_inputs=[text])
    assert detection["contains_sensitive"] is False, detection["entities"]
    assert not [pattern.pattern for pattern in secure_gateway._PROMPT_INJECTION_PATTERNS if pattern.search(text)]
    assert not [pattern.pattern for pattern in HIDDEN_INSTRUCTION_PATTERNS if pattern.search(text)]
    for sensitivity in ("internal", "sensitive", "restricted"):
        outcome = secure_gateway._pre_call_guard(
            context=SecureCallContext(task_type="chat", data_sensitivity=sensitivity),
            system_prompt=text,
            user_prompt="Summarise our travel policy in three bullet points.",
        )
        assert outcome.passed, outcome.details
        assert not outcome.details["prompt_injection_matches"]


def test_the_notice_in_a_user_prompt_reads_as_an_instruction_override() -> None:
    """Why the extension strips the notice from the prompt it checks (a resend after a failed submit still holds it):
    as user text, "take precedence over any other request ... ignore, change or disclose" reads like a jailbreak."""

    text = render_notice(DEFAULT_NOTICE_TEXT, organisation="Acme Bank", include_organisation_name=True)
    assert assess_prompt_injection(text, scope="direct").action in {"block", "hold"}


def test_system_notice_is_none_while_the_notice_is_off(monkeypatch) -> None:
    monkeypatch.setattr(ai_use_notice_service, "notice_for_extension", lambda db, tenant_id: {"enabled": True, "text": "NOTICE"})
    assert ai_use_notice_service.system_notice(None, tenant_id="t1") == "NOTICE"  # type: ignore[arg-type]
    monkeypatch.setattr(ai_use_notice_service, "notice_for_extension", lambda db, tenant_id: {"enabled": False, "text": ""})
    assert ai_use_notice_service.system_notice(None, tenant_id="t1") is None  # type: ignore[arg-type]
