"""Protection modes: Monitor (record only), Mask (placeholders, never blocks) and Block (full enforcement), company-wide
and per AI app; account access per app (company accounts only / any / blocked entirely); policies created from traffic;
the legacy discovery / enforce vocabulary; and what each mode does in the browser evaluation, the data-transfer check
and the LLM gateway."""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.session import Base, get_db
from app.main import app
from app.services import llm_gateway_service as llm
from app.services.browser_extension_service import apply_monitor_mode_to_result
from app.services.platform_mode_service import (
    apply_protection_mode,
    legacy_platform_mode,
    normalize_platform_mode,
    normalize_protection_mode,
)

PASSWORD = "Password123!"
FAKE_EMAIL = "jane.doe@example.com"


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'protection_modes.sqlite3'}", connect_args={"check_same_thread": False})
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
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}


def _set_mode(client: TestClient, headers: dict[str, str], mode: str) -> dict:
    response = client.put("/protection/mode", headers=headers, json={"mode": mode})
    assert response.status_code == 200, response.text
    return response.json()


def _sync(client: TestClient, headers: dict[str, str]) -> dict:
    response = client.get("/extension/policy-sync", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


# ---- vocabulary --------------------------------------------------------------------------------------------------------


def test_modes_and_the_legacy_vocabulary_map_both_ways() -> None:
    assert normalize_protection_mode("discovery") == "monitor"
    assert normalize_protection_mode("enforce") == "block"
    assert normalize_protection_mode("MASK") == "mask"
    assert legacy_platform_mode("block") == "enforce"
    assert legacy_platform_mode("mask") == "discovery"
    assert legacy_platform_mode("monitor") == "discovery"
    assert normalize_platform_mode("mask") == "discovery"
    assert apply_protection_mode("monitor", "block") == "allow"
    assert apply_protection_mode("mask", "block") == "warn"
    assert apply_protection_mode("mask", "redact") == "redact"
    assert apply_protection_mode("block", "block") == "block"


def test_mode_endpoints_accept_both_vocabularies(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-vocab@example.com")

    legacy = client.post("/system/platform-mode", headers=headers, json={"platform_mode": "discovery"})
    assert legacy.status_code == 200, legacy.text
    assert legacy.json()["platform_mode"] == "discovery"
    assert legacy.json()["protection_mode"] == "monitor"

    masked = client.post("/system/platform-mode", headers=headers, json={"platform_mode": "mask"})
    assert masked.status_code == 200, masked.text
    assert masked.json()["protection_mode"] == "mask"
    assert masked.json()["platform_mode"] == "discovery"

    body = _set_mode(client, headers, "block")
    assert body["mode"] == "block" and body["platform_mode"] == "enforce"
    assert [item["id"] for item in body["modes"]] == ["monitor", "mask", "block"]
    assert body["default_mode"] == "monitor"
    assert client.get("/system/platform-mode", headers=headers).json()["platform_mode"] == "enforce"

    refused = client.put("/protection/mode", headers=headers, json={"mode": "panic"})
    assert refused.status_code == 422
    assert "monitor, mask or block" in refused.text


# ---- policy sync -------------------------------------------------------------------------------------------------------


def test_policy_sync_carries_the_mode_per_app_overrides_and_blocked_apps(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-sync@example.com")
    _set_mode(client, headers, "monitor")

    sync = _sync(client, headers)
    assert sync["protection_mode"] == "monitor"
    assert sync["platform_mode"] == "discovery"
    assert sync["app_protection_modes"] == []

    deepseek = client.put("/protection/apps/deepseek", headers=headers, json={"mode": "block"})
    assert deepseek.status_code == 200, deepseek.text
    assert deepseek.json()["mode"] == "block"
    grok = client.put("/protection/apps/grok.com", headers=headers, json={"access": "blocked"})
    assert grok.status_code == 200, grok.text
    assert grok.json()["app"] == "grok" and grok.json()["access"] == "blocked"

    sync = _sync(client, headers)
    overrides = {item["app"]: item for item in sync["app_protection_modes"]}
    assert overrides["deepseek"]["mode"] == "block"
    assert "chat.deepseek.com" in overrides["deepseek"]["domains"]
    assert "grok.com" in sync["blocked_app_domains"]
    assert "grok.com" in sync["blocked_domains"]

    # Mask: redaction is on everywhere, and the legacy field still says discovery (never blocks).
    _set_mode(client, headers, "mask")
    sync = _sync(client, headers)
    assert sync["protection_mode"] == "mask"
    assert sync["platform_mode"] == "discovery"
    assert sync["interaction_rules"]["redaction"]["enabled"] is True

    # Back to the company-wide mode, and access back to any account.
    assert client.put("/protection/apps/deepseek", headers=headers, json={"mode": "inherit"}).json()["mode"] == "inherit"
    assert client.put("/protection/apps/grok", headers=headers, json={"access": "any"}).status_code == 200
    sync = _sync(client, headers)
    assert "grok.com" not in sync["blocked_app_domains"]
    assert "deepseek" not in {item["app"] for item in sync["app_protection_modes"]}


def test_company_accounts_only_needs_corporate_domains_and_a_readable_account(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-company-only@example.com")

    refused = client.put("/protection/apps/claude", headers=headers, json={"access": "company_only"})
    assert refused.status_code == 422, refused.text
    assert client.put("/protection/apps/not-an-app", headers=headers, json={"mode": "block"}).status_code == 422

    policy = client.get("/account-identity/policy", headers=headers).json()["policy"]
    saved = client.put("/account-identity/policy", headers=headers, json={
        "detection_enabled": True,
        "corporate_domains": ["acme.example"],
        "allowed_workspace_ids": {},
        "personal_account_actions": {},
        "corporate_account_hints": {},
        "unknown_account_action": "allow",
        "network_enforcement": policy.get("network_enforcement") or {},
    })
    assert saved.status_code == 200, saved.text

    allowed = client.put("/protection/apps/claude", headers=headers, json={"access": "company_only"})
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["access"] == "company_only"
    assert _sync(client, headers)["account_policy"]["personal_account_actions"]["claude"] == "block"

    rows = {row["app"]: row for row in client.get("/protection/apps", headers=headers).json()["apps"]}
    assert rows["claude"]["access"] == "company_only"
    assert rows["claude"]["account_readable"] is True
    assert rows["mistral"]["account_readable"] is False
    assert rows["mistral"]["account_detection"] == "host"
    assert {"chatgpt", "claude", "gemini", "perplexity", "mistral", "deepseek", "grok", "meta_ai"} <= set(rows)


# ---- create from traffic -----------------------------------------------------------------------------------------------


def _claude_account(client, headers, local_hash: str, **extra):
    response = client.post("/telemetry/browser", headers=headers, json={
        "event_type": "ai_account_detected",
        "action_taken": "personal:allow",
        "domain": "claude.ai",
        "url": "https://claude.ai/",
        "account_app": "claude",
        "account_email_domain": "gmail.com",
        "account_email_local_hash": local_hash,
        "account_workspace_type": "personal",
        "account_detection_method": "account_endpoint",
        "account_workspace_match": "unknown",
        "account_policy_action": "allow",
        **extra,
    })
    assert response.status_code == 200, response.text


def test_a_policy_is_suggested_and_created_from_observed_traffic(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-traffic@example.com")
    _claude_account(client, headers, "a" * 64)
    _claude_account(client, headers, "b" * 64)

    suggestion = client.get("/protection/apps/claude/suggestion", headers=headers)
    assert suggestion.status_code == 200, suggestion.text
    body = suggestion.json()
    assert body["observed"]["accounts"]["personal"] >= 1
    assert "personal Claude account" in body["summary"]
    # No corporate domain yet: mask, any account, and say how to allow company accounts only.
    assert body["suggested"] == {"mode": "mask", "access": "any"}
    assert any("corporate email domain" in reason for reason in body["reasons"])

    policy = client.get("/account-identity/policy", headers=headers).json()["policy"]
    assert client.put("/account-identity/policy", headers=headers, json={
        "detection_enabled": True, "corporate_domains": ["acme.example"], "allowed_workspace_ids": {},
        "personal_account_actions": {}, "corporate_account_hints": {}, "unknown_account_action": "allow",
        "network_enforcement": policy.get("network_enforcement") or {},
    }).status_code == 200
    body = client.get("/protection/apps/claude/suggestion", headers=headers).json()
    assert body["suggested"] == {"mode": "block", "access": "company_only"}

    created = client.post("/protection/apps/claude/from-traffic", headers=headers, json={})
    assert created.status_code == 200, created.text
    assert created.json()["policy"]["source"] == "observed_traffic"
    assert created.json()["policy"]["mode"] == "block"
    assert created.json()["policy"]["access"] == "company_only"

    # A host-only app: the account is not readable, so access stays "any".
    deepseek = client.get("/protection/apps/chat.deepseek.com/suggestion", headers=headers).json()
    assert deepseek["app"] == "deepseek"
    assert deepseek["suggested"]["access"] == "any"
    assert any("no company accounts" in reason for reason in deepseek["reasons"])


# ---- browser evaluation ------------------------------------------------------------------------------------------------


def _eval(client, headers, prompt, domain="chatgpt.com", **extra):
    response = client.post("/telemetry/browser/interaction-eval", headers=headers, json={
        "domain": domain, "url": f"https://{domain}/", "raw_prompt": prompt, "prompt_preview_redacted": prompt, **extra,
    })
    assert response.status_code == 200, response.text
    return response.json()


def test_mask_masks_without_a_redact_rule_and_monitor_only_records(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-eval@example.com")
    prompt = f"summarise the complaint from {FAKE_EMAIL}"

    _set_mode(client, headers, "mask")
    masked = _eval(client, headers, prompt, redaction_supported=True)
    assert masked["decision"] == "redact", (masked["reason_codes"], masked["input_signal_types"])
    assert "email" in masked["redact_entity_types"]
    assert masked["decision"] != "block"

    _set_mode(client, headers, "monitor")
    monitored = _eval(client, headers, prompt, redaction_supported=True, platform_mode="enforce")
    assert monitored["decision"] == "allow"
    assert monitored["redact_entity_types"] == []

    # A per-app mode wins over the company-wide one: ChatGPT in Mask while the company is in Monitor.
    assert client.put("/protection/apps/chatgpt", headers=headers, json={"mode": "mask"}).status_code == 200
    assert _eval(client, headers, prompt, redaction_supported=True)["decision"] == "redact"
    assert _eval(client, headers, prompt, domain="claude.ai", redaction_supported=True)["decision"] == "allow"


def test_monitor_keeps_the_would_be_decision_but_never_overrides_a_blocked_site() -> None:
    result = apply_monitor_mode_to_result({"decision": "block", "reason_codes": ["prompt_injection"], "input_signal_types": []}, "monitor")
    assert result["decision"] == "allow"
    assert result["monitored_decision"] == "block"
    assert "monitor_would_block" in result["input_signal_types"]
    blocked_site = apply_monitor_mode_to_result({"decision": "block", "reason_codes": ["domain_blocked"], "input_signal_types": []}, "monitor")
    assert blocked_site["decision"] == "block"
    untouched = apply_monitor_mode_to_result({"decision": "warn", "reason_codes": []}, "block")
    assert untouched["decision"] == "warn" and "monitored_decision" not in untouched


# ---- data transfer -----------------------------------------------------------------------------------------------------


def test_data_transfer_check_follows_the_mode(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "modes-paste@example.com")

    def check(**extra):
        payload = {
            "correlation_id": f"paste-{abs(hash(str(extra)))}",
            "copy_context": {
                "source_url": "https://notes.example/", "source_domain": "notes.example", "source_surface_type": "internal_app",
                "source_classification_hint": "internal", "copied_text_hash": "x" * 64,
                "copied_text_preview_redacted": "[redacted]", "timestamp": "2026-11-29T10:00:00Z",
            },
            "paste_context": {
                "destination_url": "https://unknown-ai.example/", "destination_domain": "unknown-ai.example",
                "destination_surface_type": "ai_chat", "destination_input_context": "prompt_input", "timestamp": "2026-11-29T10:00:01Z",
            },
            "pasted_text": "refund card 4111 1111 1111 1111", **extra,
        }
        result = client.post("/runtime-control/data-transfer-check", headers=headers, json=payload)
        assert result.status_code == 200, result.text
        return result.json()

    _set_mode(client, headers, "block")
    enforced = check()
    _set_mode(client, headers, "monitor")
    monitored = check(platform_mode="enforce")
    assert monitored["decision"] == "allow"
    assert monitored.get("protection_mode") == "monitor"
    if enforced["decision"] != "allow":
        # What it would have done is recorded (a block already reads as warn on the legacy discovery path).
        assert monitored.get("monitored_decision") in {enforced["decision"], "warn"}
    _set_mode(client, headers, "mask")
    masked = check()
    assert masked["decision"] not in {"block", "require_justification"}


# ---- LLM gateway -------------------------------------------------------------------------------------------------------


def _rows():
    return [
        {"guardian_id": "data_guardian", "decision": "block"},
        {"guardian_id": "prompt_guardian", "decision": "block"},
        {"guardian_id": "output_guardian", "decision": "warn"},
    ]


def test_llm_gateway_applies_the_mode_to_each_guardian() -> None:
    monitor = _rows()
    llm._apply_protection_mode_to_results("monitor", monitor)
    assert [row["decision"] for row in monitor] == ["allow", "allow", "allow"]
    assert monitor[0]["original_decision"] == "block"
    assert llm._protection_mode_final("monitor", "block") == "allow"

    mask = _rows()
    llm._apply_protection_mode_to_results("mask", mask)
    assert [row["decision"] for row in mask] == ["redact", "warn", "warn"]
    assert llm._mask_mode_rollout_decision("mask", "block", mask) == "redact"
    assert llm._mask_mode_rollout_decision("mask", "block", [{"guardian_id": "prompt_guardian", "decision": "warn", "original_decision": "block"}]) == "warn"
    assert llm._protection_mode_final("mask", "block") == "warn"

    block = _rows()
    llm._apply_protection_mode_to_results("block", block)
    assert [row["decision"] for row in block] == ["block", "block", "warn"]
    assert llm._protection_mode_final("block", "block") == "block"
