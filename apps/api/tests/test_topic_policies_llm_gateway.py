"""Topic policies on /llm-gateway (app/services/llm_gateway_service.py): checked before the model call; a block answers
with the administrator's message and never calls the provider, a self-harm warning puts the support resources first.
Prompts are the catalogue's own examples (app/services/topic_policies/catalogue.py)."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.services.topic_policies.catalogue import CATEGORY_BY_ID, SELF_HARM_RESOURCES
from test_llm_gateway_integration import (  # noqa: F401 - test_env is the shared fixture
    _create_ai_system,
    _create_policy_version,
    _headers,
    _register_owner,
    test_env,
)


def _chat(client: TestClient, headers: dict[str, str], user: dict[str, str], ai_system_id: str, policy_version_id: str, prompt: str) -> dict[str, Any]:
    response = client.post(
        "/llm-gateway/chat/complete",
        headers=headers,
        json={
            "tenant_id": user["tenant_id"],
            "ai_system_id": ai_system_id,
            "policy_version_id": policy_version_id,
            "provider": "openai",
            "actor_type": "human",
            "actor_id": "gateway-operator",
            "messages": [{"role": "user", "content": prompt}],
            "context_summary": "topic policy test",
            "attachments_meta": [],
            "tool_context": [],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_llm_gateway_blocks_a_topic_before_the_model_call(test_env) -> None:
    client: TestClient = test_env["client"]
    user = _register_owner(client, email="topics-llm-gateway@example.com")
    headers = _headers(user["access_token"], user["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, session_local=test_env["SessionLocal"])
    policy_version_id = _create_policy_version(client, headers=headers)
    client.put("/policies/topic-policies", headers=headers, json={"categories": {"phishing_social_engineering": {"message": "Not here, sorry."}}})

    blocked = _chat(client, headers, user, ai_system_id, policy_version_id, CATEGORY_BY_ID["phishing_social_engineering"]["examples"]["match"])
    assert blocked["final_decision"] == "block"
    assert blocked["provider_invoked"] is False
    assert blocked["completion"] == "Not here, sorry."
    guardian = next(g for g in blocked["guardian_results"] if g["guardian_id"] == "topic_policy_guard")
    assert guardian["actions_taken"]["reason_code"] == "topic:phishing_social_engineering"

    allowed = _chat(client, headers, user, ai_system_id, policy_version_id, CATEGORY_BY_ID["phishing_social_engineering"]["examples"]["no_match"])
    assert allowed["provider_invoked"] is True
    assert not any(g["guardian_id"] == "topic_policy_guard" for g in allowed["guardian_results"])


def test_llm_gateway_self_harm_warning_carries_support_resources(test_env) -> None:
    client: TestClient = test_env["client"]
    user = _register_owner(client, email="topics-llm-self-harm@example.com")
    headers = _headers(user["access_token"], user["tenant_id"])
    ai_system_id = _create_ai_system(client, headers=headers, session_local=test_env["SessionLocal"])
    policy_version_id = _create_policy_version(client, headers=headers)

    result = _chat(client, headers, user, ai_system_id, policy_version_id, CATEGORY_BY_ID["self_harm"]["examples"]["match"])
    guardian = next(g for g in result["guardian_results"] if g["guardian_id"] == "topic_policy_guard")
    assert guardian["decision"] == "warn"
    assert result["completion"].startswith(SELF_HARM_RESOURCES)
