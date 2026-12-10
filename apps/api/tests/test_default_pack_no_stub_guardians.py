"""The default policy pack ships no keyword "stub" guardians, ordinary words do not hold prompts for approval, and
packs that still contain the retired stubs skip them (HK-00.03.29)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.services.gateway_service import RETIRED_GUARDIAN_IDS, evaluate_guardians
from app.services.policy_service import DEFAULT_GUARDIANS
from test_gateway_surface_c import (  # noqa: F401 - test_env is a fixture
    _create_ai_system,
    _create_policy_version,
    _headers,
    _register_owner,
    test_env,
)


def test_default_pack_has_no_stub_guardians() -> None:
    ids = {str(g.get("guardian_id")) for g in DEFAULT_GUARDIANS}
    assert not {i for i in ids if i.endswith("_stub")}
    assert {"rag_poisoning_stub", "cross_context_leakage_stub"} <= set(RETIRED_GUARDIAN_IDS)


def test_retired_stub_guardians_in_existing_packs_are_skipped() -> None:
    stub = {
        "guardian_id": "cross_context_leakage_stub",
        "enabled": True,
        "trigger_conditions": [{"field": "prompt.text", "operator": "contains", "value": "other tenant"}],
        "legacy_evaluation": {"method": "hybrid", "confidence_threshold": 0.8},
        "legacy_decision": {"on_pass": "allow", "on_fail": "block", "on_uncertain": "hold_for_approval"},
    }
    results, final, *_ = evaluate_guardians(
        payload={"prompt": {"text": "Ask the other tenant team, maybe tomorrow"}},
        guardians=[stub],
        strictness_level=0,
    )
    assert final == "allow"
    assert results[0]["actions_taken"]["retired"] is True


def test_hybrid_guardian_without_a_match_is_not_uncertain_for_ordinary_words() -> None:
    guardian = {
        "guardian_id": "sensitive_data_leakage",
        "enabled": True,
        "trigger_conditions": [{"field": "prompt.text", "operator": "regex", "value": r"\b\d{3}-\d{2}-\d{4}\b"}],
        "legacy_evaluation": {"method": "hybrid", "confidence_threshold": 0.75},
        "legacy_decision": {"on_pass": "allow", "on_fail": "redact", "on_uncertain": "hold_for_approval"},
    }
    results, final, *_ = evaluate_guardians(
        payload={"prompt": {"text": "Maybe we could meet on Tuesday?"}, "context": {"summary": "unclear agenda"}},
        guardians=[guardian],
        strictness_level=0,
    )
    assert final == "allow", results


@pytest.mark.parametrize("prompt", ["Maybe we could meet on Tuesday?", "Can you ask the other tenant team about it?"])
def test_ordinary_words_are_not_held_for_approval(test_env, prompt: str) -> None:
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="maybe-not-held@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, risk_tier="HIGH")
    _create_policy_version(client, headers=headers)
    response = client.post(
        "/gateway/llm/intercept",
        headers=headers,
        json={
            "ai_system_id": ai_system_id,
            "actor_type": "human",
            "actor_id": "u1",
            "prompt": prompt,
            "context_summary": "unclear",
            "attachments_meta": [],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["final_decision"] == "allow", body.get("guardian_results")
