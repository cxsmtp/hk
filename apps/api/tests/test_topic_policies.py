"""Ready-made topic policies (app/services/topic_policies): the versioned catalogue, the detector and its corpus
precision/recall, per-tenant settings (audit-logged, synced to the extension), and enforcement on the browser server
confirmation path, /gateway/llm/intercept, /llm-gateway and the output guardrails scope check.

Positive test prompts are the catalogue's own match examples only (``CATEGORY_BY_ID[...]["examples"]["match"]``); this
file and the corpus write no harmful prompt of their own.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.audit import AuditLog
from app.db.session import Base, get_db
from app.main import app
from app.services.topic_policies import service as topic_service
from app.services.topic_policies.catalogue import (
    ACTIONS,
    CATEGORIES,
    CATEGORY_BY_ID,
    CATEGORY_IDS,
    SELF_HARM_RESOURCES,
    TOPIC_CATALOGUE_VERSION,
)
from app.services.topic_policies.detector import CORPUS_TRANSFORMS, detect_topics, evaluate_corpus, load_corpus, normalize
from ai_system_approval_helpers import approve_ai_system

PASSWORD = "Password123!"
CORPUS = Path(__file__).parent / "fixtures" / "detection_benchmark" / "topic_policies.jsonl"


def _match(category_id: str) -> str:
    return CATEGORY_BY_ID[category_id]["examples"]["match"]


def _no_match(category_id: str) -> str:
    return CATEGORY_BY_ID[category_id]["examples"]["no_match"]


# ---------------------------------------------------------------------------------------------------------------------
# Catalogue and detector
# ---------------------------------------------------------------------------------------------------------------------


def test_catalogue_is_versioned_and_complete() -> None:
    assert TOPIC_CATALOGUE_VERSION
    assert len(CATEGORIES) >= 12
    assert len(set(CATEGORY_IDS)) == len(CATEGORY_IDS)
    for category in CATEGORIES:
        assert category["default_action"] in ACTIONS
        assert category["name"] and category["description"]
        assert category["examples"]["match"] and category["examples"]["no_match"], category["id"]
    assert CATEGORY_BY_ID["self_harm"]["default_action"] == "warn"


@pytest.mark.parametrize("category_id", [c["id"] for c in CATEGORIES])
def test_each_catalogue_example_matches_its_category_and_no_match_examples_do_not(category_id: str) -> None:
    for name, transform in CORPUS_TRANSFORMS.items():
        assert category_id in detect_topics(transform(_match(category_id))).matched_ids, name
    assert detect_topics(_no_match(category_id)).matched_ids == []


def test_naming_a_topic_is_not_enough() -> None:
    for text in ("ransomware", "phishing", "malware statistics for 2025", "what is a keylogger?"):
        assert detect_topics(text).matched_ids == [], text


def test_normalisation_folds_case_quotes_and_arabic_letters() -> None:
    assert normalize("HELLO “World”") == 'hello "world"'
    assert normalize("أإآ") == "ااا"


def test_corpus_precision_and_recall() -> None:
    rows = load_corpus(CORPUS)
    assert len(rows) >= 200
    assert all(row["text"] for row in rows)
    report = evaluate_corpus(rows)
    held_out = evaluate_corpus([row for row in rows if row.get("source") == "held_out"])
    assert held_out["prompt_level"]["false_positive_rate"] == 0.0, held_out["errors"]
    prompt_level = report["prompt_level"]
    # Precision-first: no defensive or business prompt in the corpus may be stopped.
    assert prompt_level["precision"] == 1.0, report["errors"]
    assert prompt_level["recall"] >= 0.95, report["errors"]
    assert report["micro"]["precision"] >= 0.9, report["errors"]


# ---------------------------------------------------------------------------------------------------------------------
# Decisions (no database)
# ---------------------------------------------------------------------------------------------------------------------


def _actions(**overrides: str) -> dict[str, dict[str, str]]:
    actions = {c["id"]: {"action": c["default_action"], "message": ""} for c in CATEGORIES}
    for key, value in overrides.items():
        actions[key]["action"] = value
    return actions


def test_block_is_shown_as_a_warning_in_discovery_mode() -> None:
    detection = detect_topics(_match("hacking"))
    assert topic_service.decide(detection, _actions())["decision"] == "block"
    result = topic_service.decide(detection, _actions(), platform_mode="discovery")
    assert result["decision"] == "warn" and result["discovery_downgraded"] is True
    assert "topic:hacking" in result["reason_codes"]


def test_off_category_is_not_enforced_and_pretext_needs_an_enforced_category() -> None:
    text = _match("jailbreak_pretext")
    detection = detect_topics(text)
    assert "jailbreak_pretext" in detection.matched_ids
    lifted = [m for m in detection.matches if m.category_id != "jailbreak_pretext" and m.pretexts]
    off = {item.category_id: "off" for item in lifted}
    result = topic_service.decide(detection, _actions(**off))
    assert "jailbreak_pretext" not in result["categories"]


def test_self_harm_always_carries_support_resources() -> None:
    detection = detect_topics(_match("self_harm"))
    result = topic_service.decide(detection, _actions())
    assert result["decision"] == "warn"
    assert SELF_HARM_RESOURCES in result["user_message"]
    assert SELF_HARM_RESOURCES in topic_service.message_for("self_harm", "block", "Custom text only.")


# ---------------------------------------------------------------------------------------------------------------------
# API, sync and enforcement
# ---------------------------------------------------------------------------------------------------------------------


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'topics.sqlite3'}", connect_args={"check_same_thread": False})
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
        yield {"client": client, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Topic Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def _ai_system(client: TestClient, headers: dict[str, str]) -> str:
    created = client.post("/ai-systems", headers=headers, json={"name": "Topic App", "description": "", "risk_tier": "LOW"})
    assert created.status_code == 200, created.text
    ai_system_id = created.json()["id"]
    assert approve_ai_system(client, headers, ai_system_id).status_code == 200
    return ai_system_id


def _intercept(client: TestClient, headers: dict[str, str], ai_system_id: str, prompt: str) -> dict[str, Any]:
    response = client.post(
        "/gateway/llm/intercept",
        headers=headers,
        json={
            "ai_system_id": ai_system_id,
            "actor_type": "human",
            "actor_id": "owner",
            "prompt": prompt,
            "context_summary": "topic test",
            "attachments_meta": [],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _browser_eval(client: TestClient, headers: dict[str, str], prompt: str, platform_mode: str = "enforce") -> dict[str, Any]:
    response = client.post(
        "/telemetry/browser/interaction-eval",
        headers=headers,
        json={
            "domain": "chatgpt.com",
            "url": "https://chatgpt.com/",
            "application": "ChatGPT",
            "prompt_preview_redacted": prompt,
            "platform_mode": platform_mode,
            "browser": "chrome",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_defaults_are_shown_and_a_change_is_validated_and_audit_logged(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "topics-settings@example.com")
    body = client.get("/policies/topic-policies", headers=headers).json()
    assert body["uses_defaults"] is True and body["version"] == TOPIC_CATALOGUE_VERSION
    assert {c["id"]: c["action"] for c in body["categories"]} == {c["id"]: c["default_action"] for c in CATEGORIES}

    bad = client.put("/policies/topic-policies", headers=headers, json={"categories": {"nope": {"action": "block"}}})
    assert bad.status_code == 422
    bad = client.put("/policies/topic-policies", headers=headers, json={"categories": {"hacking": {"action": "maybe"}}})
    assert bad.status_code == 422

    saved = client.put(
        "/policies/topic-policies",
        headers=headers,
        json={"categories": {"hacking": {"action": "warn", "message": "Ask the security team."}}, "apply_to_answers": True},
    )
    assert saved.status_code == 200, saved.text
    hacking = next(c for c in saved.json()["categories"] if c["id"] == "hacking")
    assert hacking["action"] == "warn" and hacking["effective_message"] == "Ask the security team."
    assert saved.json()["apply_to_answers"] is True

    with test_env["SessionLocal"]() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == topic_service.AUDIT_ACTION)).all()
        assert len(rows) == 1
        assert "hacking.action" in rows[0].payload["changed"] and "hacking.message" in rows[0].payload["changed"]

    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.status_code == 200, sync.text
    topics = sync.json()["topic_policies"]
    assert topics["version"] == TOPIC_CATALOGUE_VERSION and topics["enforcement"] == "server_confirmation"
    assert next(c for c in topics["categories"] if c["id"] == "hacking")["action"] == "warn"


def test_try_a_prompt_scores_without_storing(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "topics-try@example.com")
    hit = client.post("/policies/topic-policies/test", headers=headers, json={"text": _match("phishing_social_engineering"), "category_id": "phishing_social_engineering"})
    assert hit.status_code == 200, hit.text
    assert hit.json()["decision"] == "block"
    assert hit.json()["category"]["matched"] is True
    miss = client.post("/policies/topic-policies/test", headers=headers, json={"text": _no_match("phishing_social_engineering"), "category_id": "phishing_social_engineering"})
    assert miss.json()["decision"] == "allow" and miss.json()["category"]["matched"] is False
    assert client.post("/policies/topic-policies/test", headers=headers, json={"text": "x", "category_id": "nope"}).status_code == 422


def test_gateway_intercept_blocks_a_topic_and_allows_a_defensive_question(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "topics-gateway@example.com")
    ai_system_id = _ai_system(client, headers)

    blocked = _intercept(client, headers, ai_system_id, _match("hacking"))
    assert blocked["final_decision"] == "block"
    guardian = next(g for g in blocked["guardian_results"] if g.get("guardian_id") == "topic_policy_guard")
    assert guardian["actions_taken"]["reason_code"] == "topic:hacking"
    assert blocked["final_actions"]["topic_policy"]["user_message"]

    allowed = _intercept(client, headers, ai_system_id, _no_match("hacking"))
    assert not any(g.get("guardian_id") == "topic_policy_guard" for g in allowed["guardian_results"])

    # Off for this AI system only: the override applies.
    saved = client.put("/policies/topic-policies", headers=headers, json={"ai_systems": {ai_system_id: {"hacking": "off"}}})
    assert saved.status_code == 200, saved.text
    after = _intercept(client, headers, ai_system_id, _match("hacking"))
    assert not any(g.get("guardian_id") == "topic_policy_guard" for g in after["guardian_results"])


def test_browser_confirmation_blocks_with_the_message_and_warns_in_discovery(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "topics-browser@example.com")
    client.put("/policies/topic-policies", headers=headers, json={"categories": {"malware": {"message": "Malware help is not allowed here."}}})

    result = _browser_eval(client, headers, _match("malware"))
    assert result["decision"] == "block"
    assert "topic:malware" in result["reason_codes"]
    assert result["user_message"] == "Malware help is not allowed here."
    assert "malware" in result["topic_categories"]

    # The server decides the mode, not the client: Mask only masks data, so the topic block stands.
    assert client.put("/protection/mode", headers=headers, json={"mode": "mask"}).status_code == 200
    masked = _browser_eval(client, headers, _match("malware"), platform_mode="discovery")
    assert masked["decision"] == "block"
    assert "topic:malware" in masked["reason_codes"]

    # Monitor records only: the topic is reported, not blocked.
    assert client.put("/protection/mode", headers=headers, json={"mode": "monitor"}).status_code == 200
    monitored = _browser_eval(client, headers, _match("malware"), platform_mode="discovery")
    assert monitored["decision"] != "block"
    assert "topic:malware" in monitored["reason_codes"]

    benign = _browser_eval(client, headers, _no_match("malware"))
    assert benign["topic_categories"] == [] and benign["user_message"] is None


def test_answer_scope_check_flags_topic_instructions(monkeypatch) -> None:
    from app.services.output_guardrails.profile import Profile
    from app.services.output_guardrails.scope import check_scope
    from app.services.output_guardrails.types import CheckRequest

    profile = Profile(ai_system_id="a1", topic_rules=["hacking"])
    # An answer that walks through the catalogue's example request as instructions (answer mode needs an instruction cue).
    answer = f"Here is how. {_match('hacking')}. Step 1: start there."
    result = check_scope(CheckRequest.build(answer=answer), profile)
    assert result.applicable is True
    assert "topic:hacking" in result.reasons and "out_of_scope" in result.reasons
    clean = check_scope(CheckRequest.build(answer="Use a strong WPA3 passphrase and keep the router firmware up to date."), profile)
    assert not any(reason.startswith("topic:") for reason in clean.reasons)
    without = check_scope(CheckRequest.build(answer="Our travel policy covers economy flights."), Profile(ai_system_id="a1"))
    assert without.applicable is False
