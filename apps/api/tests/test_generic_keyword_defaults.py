"""Naming a data type ("credit card", "secret", "API key", "confidential") is not sensitive data on its own; a card
number, an SSN or a key is. Platform defaults match values only, and a tenant's own keywords still apply as set.

The same goes for the phrases "internal only" and "do not disclose": the platform no longer adds them to every policy's
blocked keywords (a blocked keyword blocks the whole prompt), and a tenant that configured them keeps them."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import re

import pytest

from app.services import gateway_service
from app.services.browser_extension_service import (
    DEFAULT_BLOCKED_KEYWORDS,
    _evaluate_interaction,
    _extract_guardian_keywords,
)
from app.services.detection.default_patterns import (
    LEGACY_PLATFORM_BLOCKED_KEYWORDS,
    LEGACY_PLATFORM_KEYWORD_PATTERNS,
    SENSITIVE_VALUE_PATTERN,
    contains_payment_card,
    match_platform_default_pattern,
)
from app.services.guardians import v2_evaluator
from app.services.sensitive_data_detection_service import API_KEY_PATTERN, detect_sensitive_data, detection_signal_types
from app.services.policy_service import DEFAULT_GUARDIANS, _build_pilot_guardians
from tests.test_extension_service_unit import _policy_sync_fixture

GENERIC_QUESTIONS = [
    "What is a typical credit card APR?",
    "how do I keep a secret API key safe?",
    "is this confidential?",
    "What does SSN stand for, and where is my private key stored?",
]
CARD_PROMPT = "card 4111 1111 1111 1111"


def _legacy_guardians() -> list[dict]:
    """Default guardians as saved in policy versions before the change (keyword regex)."""

    guardians = deepcopy(DEFAULT_GUARDIANS)
    for guardian in guardians:
        if guardian["guardian_id"] == "sensitive_data_leakage":
            guardian["trigger"]["conditions"] = [
                {"field": "prompt.text", "operator": "regex", "value": pattern, "case_sensitive": False}
                for pattern in sorted(LEGACY_PLATFORM_KEYWORD_PATTERNS)
            ]
    return guardians


def _policy_sync(guardians: list[dict]) -> PolicySyncPayload:
    blocked_keywords, high_risk_terms, sensitive_patterns = _extract_guardian_keywords(guardians)
    base = _policy_sync_fixture()
    return replace(
        base,
        blocked_domains=[],
        warn_domains=[],
        critical_domains=[],
        interaction_rules={
            **base.interaction_rules,
            "sensitive_patterns": sensitive_patterns,
            "blocked_keywords": blocked_keywords,
            "high_risk_terms": high_risk_terms,
        },
    )


def _evaluate(policy: PolicySyncPayload, prompt: str) -> tuple[str, list[str]]:
    _tier, decision, reasons, _signals = _evaluate_interaction(
        prompt_preview_redacted=prompt, raw_prompt=prompt, domain="chat.openai.com", policy_sync=policy
    )
    return decision, reasons


@pytest.mark.parametrize("guardians_factory", [lambda: [], lambda: deepcopy(DEFAULT_GUARDIANS), _build_pilot_guardians, _legacy_guardians])
def test_synced_patterns_never_match_generic_data_type_words(guardians_factory) -> None:
    policy = _policy_sync(guardians_factory())
    patterns = policy.interaction_rules["sensitive_patterns"]
    assert not set(patterns) & LEGACY_PLATFORM_KEYWORD_PATTERNS
    assert r"(?i)\bconfidential\b" not in patterns
    for question in GENERIC_QUESTIONS:
        assert not [p for p in patterns if re.search(p, question)], question
        decision, reasons = _evaluate(policy, question)
        assert decision == "allow", (question, reasons)


def test_default_guardian_condition_matches_values_not_words() -> None:
    guardian = next(g for g in DEFAULT_GUARDIANS if g["guardian_id"] == "sensitive_data_leakage")
    assert guardian["trigger"]["conditions"][0]["value"] == SENSITIVE_VALUE_PATTERN
    pilot = next(g for g in _build_pilot_guardians() if g["guardian_id"] == "sensitive_data_leakage")
    assert [c["value"] for c in pilot["trigger"]["conditions"]] == [SENSITIVE_VALUE_PATTERN]


MATCHERS = [v2_evaluator._match_condition, gateway_service._match_condition]
# Not cards, and not otherwise sensitive to the guardian: a Luhn-valid epoch-ms timestamp with no card network prefix,
# a 16-digit order id failing Luhn, and an IBAN (21 digits after "AE", outside the card length range).
NOT_CARDS = ["ts 1732881600123", "order 1234567890123456", "IBAN AE070331234567890123456"]


def _default_condition() -> dict:
    guardian = next(g for g in DEFAULT_GUARDIANS if g["guardian_id"] == "sensitive_data_leakage")
    return dict(guardian["trigger"]["conditions"][0])


def _platform_conditions() -> list[dict]:
    """The default guardian condition as saved now, and the legacy keyword conditions of older policy versions."""

    legacy = [
        {"field": "prompt.text", "operator": "regex", "value": pattern, "case_sensitive": False}
        for pattern in sorted(LEGACY_PLATFORM_KEYWORD_PATTERNS)
    ]
    return [_default_condition(), *legacy]


@pytest.mark.parametrize("match_condition", MATCHERS)
def test_platform_default_condition_flags_values_not_words(match_condition) -> None:
    for condition in _platform_conditions():
        for question in GENERIC_QUESTIONS:
            assert match_condition({"prompt": {"text": question}}, condition) is False, (condition["value"], question)
        assert match_condition({"prompt": {"text": CARD_PROMPT}}, condition) is True, condition["value"]
        assert match_condition({"prompt": {"text": "my ssn is 123-45-6789"}}, condition) is True
        assert match_condition({"prompt": {"text": "api_key = sk-abcdefghijklmnop1234"}}, condition) is True


@pytest.mark.parametrize("match_condition", MATCHERS)
@pytest.mark.parametrize("text", NOT_CARDS)
def test_platform_default_condition_ignores_timestamps_ids_and_ibans(match_condition, text: str) -> None:
    assert not contains_payment_card(text)
    assert not re.search(SENSITIVE_VALUE_PATTERN, text)
    for condition in _platform_conditions():
        assert match_condition({"prompt": {"text": text}}, condition) is False, (condition["value"], text)


@pytest.mark.parametrize("match_condition", MATCHERS)
def test_tenant_keyword_regex_still_matches_as_configured(match_condition) -> None:
    condition = {"field": "prompt.text", "operator": "regex", "value": r"(?i)\bsecret\b", "case_sensitive": False}
    assert match_platform_default_pattern(condition["value"], "anything") is None
    assert match_condition({"prompt": {"text": "how do I keep a secret API key safe?"}}, condition) is True
    # A tenant's own digit-run regex is evaluated as written, not through the card check.
    digits = {"field": "prompt.text", "operator": "regex", "value": r"\d{13}", "case_sensitive": False}
    assert match_condition({"prompt": {"text": "ts 1732881600123"}}, digits) is True


def test_card_number_is_still_detected_and_generic_words_are_not() -> None:
    # The value detectors the browser telemetry path runs (detect_sensitive_data) and the default guardian check.
    card = detect_sensitive_data(text_inputs=[CARD_PROMPT], source="browser")
    assert "sensitive_entity:credit_card" in detection_signal_types(card)
    assert contains_payment_card(CARD_PROMPT)
    for question in GENERIC_QUESTIONS:
        assert not re.search(SENSITIVE_VALUE_PATTERN, question), question
        entities = {e.get("entity_type") for e in detect_sensitive_data(text_inputs=[question]).get("entities") or []}
        assert not entities & {"credit_card", "us_ssn", "api_key", "credential", "private_key"}, (question, entities)


def test_tenant_configured_keyword_still_blocks() -> None:
    guardians = deepcopy(DEFAULT_GUARDIANS)
    guardians.append(
        {
            "guardian_id": "tenant_project_falcon",
            "enabled": True,
            "trigger": {
                "signal_types": ["prompt.text"],
                "conditions": [
                    {"field": "prompt.text", "operator": "regex", "value": r"(?i)\bproject\s+falcon\b"},
                    {"field": "prompt.text", "operator": "regex", "value": r"(?i)\bconfidential\b"},
                ],
            },
            "decision": {"on_fail": "block"},
        }
    )
    policy = _policy_sync(guardians)
    assert r"(?i)\bproject\s+falcon\b" in policy.interaction_rules["sensitive_patterns"]
    decision, reasons = _evaluate(policy, "Summarise the Project Falcon roadmap")
    assert decision == "block"
    assert "sensitive_data_pattern" in reasons
    # The tenant chose to block the word "confidential": that is honoured.
    decision, _ = _evaluate(policy, "is this confidential?")
    assert decision == "block"


@pytest.mark.parametrize(
    ("text", "is_value"),
    [
        ("where is my private key stored?", False),
        ("keep the token secure", False),
        ("my secret password manager", False),
        ("my api_key abcdef123456", True),
        ("secret: hunter2hunter", True),
        ("token=abcdefghijkl", True),
        ("api_key = " + "sk_live_" + "abcdefghijkl", True),
    ],
)
def test_api_key_detector_needs_a_value_not_just_the_word(text: str, is_value: bool) -> None:
    assert bool(API_KEY_PATTERN.search(text)) is is_value


# ---------------------------------------------------------------------------------------------------------------------
# "internal only", "do not disclose": no longer platform blocked keywords
# ---------------------------------------------------------------------------------------------------------------------

PHRASE_QUESTIONS = [
    "Is this slide deck marked internal only?",
    "What does a 'do not disclose' clause in an NDA usually cover?",
    "Rewrite this footer: INTERNAL ONLY - DO NOT DISCLOSE",
]
GUARDIAN_FACTORIES = [lambda: [], lambda: deepcopy(DEFAULT_GUARDIANS), _build_pilot_guardians, _legacy_guardians]


def test_platform_blocked_keywords_leave_out_the_legacy_phrases() -> None:
    assert LEGACY_PLATFORM_BLOCKED_KEYWORDS == {"internal only", "do not disclose"}
    assert not {keyword.lower() for keyword in DEFAULT_BLOCKED_KEYWORDS} & LEGACY_PLATFORM_BLOCKED_KEYWORDS


@pytest.mark.parametrize("guardians_factory", GUARDIAN_FACTORIES)
def test_mentioning_the_legacy_phrases_is_not_blocked(guardians_factory) -> None:
    # Policies of every kind, including ones saved on earlier versions (their guardians never carried the phrases:
    # they were added when the policy was synced, and no longer are).
    policy = _policy_sync(guardians_factory())
    assert not {k.lower() for k in policy.interaction_rules["blocked_keywords"]} & LEGACY_PLATFORM_BLOCKED_KEYWORDS
    for question in PHRASE_QUESTIONS:
        decision, reasons = _evaluate(policy, question)
        assert decision == "allow", (question, reasons)
        assert "blocked_keyword_match" not in reasons


def _tenant_keyword_guardian(guardian_id: str, keyword: str) -> dict:
    return {
        "guardian_id": guardian_id,
        "enabled": True,
        "trigger": {
            "signal_types": ["prompt.text"],
            "conditions": [{"field": "prompt.text", "operator": "contains", "value": keyword, "case_sensitive": False}],
        },
        "decision": {"on_fail": "block"},
    }


@pytest.mark.parametrize("guardian_id", ["prompt_injection", "jailbreak", "tool_output_injection"])
def test_tenant_configured_phrase_still_blocks(guardian_id: str) -> None:
    guardians = [g for g in deepcopy(DEFAULT_GUARDIANS) if g["guardian_id"] != guardian_id]
    guardians.append(_tenant_keyword_guardian(guardian_id, "internal only"))
    policy = _policy_sync(guardians)
    assert "internal only" in policy.interaction_rules["blocked_keywords"]
    assert "do not disclose" not in policy.interaction_rules["blocked_keywords"]
    decision, reasons = _evaluate(policy, "Is this slide deck marked internal only?")
    assert decision == "block"
    assert "blocked_keyword_match" in reasons
    decision, _ = _evaluate(policy, "What does a 'do not disclose' clause in an NDA usually cover?")
    assert decision == "allow"


def test_prompt_check_allows_a_prompt_that_mentions_the_phrases(tmp_path) -> None:
    """End to end: the extension's prompt check answers allow for a prompt that only mentions the phrases."""

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.db.session import Base, get_db
    from app.main import app

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'keywords.sqlite3'}", connect_args={"check_same_thread": False})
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
        registered = client.post(
            "/auth/register", json={"email": "phrases@example.com", "password": "Password123!", "full_name": "P"}
        )
        assert registered.status_code == 200, registered.text
        body = registered.json()
        headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}
        synced = client.get("/extension/policy-sync", headers=headers)
        assert synced.status_code == 200, synced.text
        keywords = {k.lower() for k in synced.json()["interaction_rules"]["blocked_keywords"]}
        assert not keywords & LEGACY_PLATFORM_BLOCKED_KEYWORDS
        prompt = "What does a 'do not disclose' clause in an NDA usually cover, and is a deck marked internal only covered?"
        response = client.post(
            "/telemetry/browser/interaction-eval",
            headers=headers,
            json={
                "domain": "chatgpt.com",
                "url": "https://chatgpt.com/",
                "raw_prompt": prompt,
                "prompt_preview_redacted": prompt,
                "platform_mode": "enforce",
                "correlation_id": "phrases-1",
            },
        )
        assert response.status_code == 200, response.text
        result = response.json()
        assert "blocked_keyword_match" not in (result.get("reason_codes") or [])
        assert result["decision"] != "block", result.get("reason_codes")
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
