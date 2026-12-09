"""Personal vs corporate AI accounts (tenant policy, policy sync, extension observations, gateway header config) and
browser redact-and-send (a scoped "redact" rule answers "redact" to a client that can redact, with the entity types)."""

from __future__ import annotations

import json
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.account_identity import AIAccountObservation
from app.db.session import Base, get_db
from app.main import app
from app.services.account_identity_service import classify_account, network_enforcement_config
from app.services.browser_extension_service import _decision_for_browser_event
from app.services.sensitive_data_detection_service import redactable_entity_types

PASSWORD = "Password123!"
CHATGPT_WS = "8f14e45f-ceea-467a-9575-0123456789ab"
CLAUDE_ORG = "c9f0f895-fb98-4ab9-8a6e-0123456789ab"
MS_TENANT = "45c48cce-2e2d-4fbd-a1b3-0123456789ab"
FAKE_CARD = "4111 1111 1111 1111"
FAKE_EMAIL = "jane.doe@example.com"


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'account_identity.sqlite3'}", connect_args={"check_same_thread": False})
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


def _policy_body(**overrides):
    body = {
        "detection_enabled": True,
        "corporate_domains": ["Acme.Example"],
        "allowed_workspace_ids": {"chatgpt": [CHATGPT_WS], "claude": [CLAUDE_ORG]},
        "personal_account_actions": {"chatgpt": "block", "claude": "warn"},
        "corporate_account_hints": {"chatgpt": "https://chatgpt.com/?workspace=acme"},
        "unknown_account_action": "allow",
        "network_enforcement": {
            "microsoft_allowed_tenants": ["acme.example", MS_TENANT],
            "microsoft_tenant_id": MS_TENANT,
            "microsoft_block_consumer_accounts": True,
        },
    }
    body.update(overrides)
    return body


# ---- policy -----------------------------------------------------------------------------------------------------------


def test_policy_round_trip_and_sync_to_the_extension(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "account-policy@example.com")
    initial = client.get("/account-identity/policy", headers=headers)
    assert initial.status_code == 200, initial.text
    assert initial.json()["policy"]["corporate_domains"] == []
    assert {item["id"] for item in initial.json()["apps"]} == {"chatgpt", "claude", "gemini", "copilot", "m365_copilot", "perplexity", "mistral", "deepseek", "grok", "meta_ai"}

    saved = client.put("/account-identity/policy", headers=headers, json=_policy_body())
    assert saved.status_code == 200, saved.text
    assert saved.json()["policy"]["corporate_domains"] == ["acme.example"]
    assert saved.json()["policy"]["personal_account_actions"] == {"chatgpt": "block", "claude": "warn"}

    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.status_code == 200, sync.text
    account_policy = sync.json()["account_policy"]
    assert account_policy["corporate_domains"] == ["acme.example"]
    assert account_policy["allowed_workspace_ids"]["chatgpt"] == [CHATGPT_WS]
    assert account_policy["personal_account_actions"]["chatgpt"] == "block"
    assert account_policy["corporate_account_hints"]["chatgpt"].startswith("https://")
    assert "network_enforcement" not in account_policy
    assert sync.json()["interaction_rules"]["redaction"] == {"enabled": False, "domains": []}


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"corporate_domains": ["not a domain"]}, "not a domain name"),
        ({"allowed_workspace_ids": {"slack": ["x"]}}, "unknown app"),
        ({"corporate_account_hints": {"chatgpt": "javascript://alert(1)"}}, "https://"),
        ({"corporate_domains": [], "allowed_workspace_ids": {}}, "before blocking"),
        ({"network_enforcement": {"microsoft_tenant_id": "nope"}}, "GUID"),
    ],
)
def test_policy_validation(test_env, overrides, message) -> None:
    client = test_env["client"]
    headers = _owner(client, f"account-policy-invalid-{abs(hash(message))}@example.com")
    response = client.put("/account-identity/policy", headers=headers, json=_policy_body(**overrides))
    assert response.status_code == 422, response.text
    assert message in response.text


# ---- observations -----------------------------------------------------------------------------------------------------


def _account_event(**extra):
    return {
        "event_type": "ai_account_detected",
        "action_taken": "personal:block",
        "domain": "chatgpt.com",
        "url": "https://chatgpt.com/",
        "account_app": "chatgpt",
        "account_email_domain": "gmail.com",
        "account_email_local_hash": "a" * 64,
        "account_workspace_type": "personal",
        "account_detection_method": "session_endpoint",
        "account_workspace_match": "unknown",
        "account_policy_action": "block",
        **extra,
    }


def test_extension_account_reports_are_reclassified_and_listed_without_raw_identity(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "account-obs@example.com")
    assert client.put("/account-identity/policy", headers=headers, json=_policy_body()).status_code == 200

    personal = client.post("/telemetry/browser", headers=headers, json=_account_event(
        # A misbehaving client sending a raw address or token: neither is stored.
        account_email="jane.private@gmail.com",
        access_token="eyJhbGciOiJIUzI1NiJ9.fakefakefake.fakesignature0000",
    ))
    assert personal.status_code == 200, personal.text
    assert personal.json()["status"] == "recorded"
    again = client.post("/telemetry/browser", headers=headers, json=_account_event())
    assert again.status_code == 200
    corporate = client.post("/telemetry/browser", headers=headers, json=_account_event(
        account_app="claude", domain="claude.ai", url="https://claude.ai/", account_email_domain="acme.example",
        account_email_local_hash="b" * 64, account_workspace_type="team", account_detection_method="account_endpoint",
        account_workspace_match="allowed", account_policy_action="allow",
    ))
    assert corporate.status_code == 200
    unknown = client.post("/telemetry/browser", headers=headers, json=_account_event(
        account_app="m365_copilot", domain="m365.cloud.microsoft", url="https://m365.cloud.microsoft/chat",
        account_email_domain="", account_email_local_hash="", account_workspace_type="enterprise",
        account_detection_method="host_surface", account_policy_action="allow",
    ))
    assert unknown.status_code == 200

    listing = client.get("/account-identity/observations", headers=headers)
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["summary"]["personal"] == 1
    assert body["summary"]["corporate"] == 1
    assert body["summary"]["unknown"] == 1
    by_app = {item["app"]: item for item in body["items"]}
    assert by_app["chatgpt"]["classification"] == "personal"
    assert by_app["chatgpt"]["classification_reason"] == "personal_plan"
    assert by_app["chatgpt"]["policy_action"] == "block"
    assert by_app["chatgpt"]["seen_count"] == 2
    assert by_app["chatgpt"]["user_email"] == "account-obs@example.com"
    assert by_app["claude"]["classification"] == "corporate"
    assert by_app["m365_copilot"]["classification_reason"] == "account_not_visible"
    serialized = json.dumps(body)
    assert "jane.private" not in serialized and "eyJhbGci" not in serialized

    with test_env["SessionLocal"]() as db:
        rows = db.scalars(select(AIAccountObservation)).all()
        assert len(rows) == 3
        stored = json.dumps([{column.name: str(getattr(row, column.name)) for column in AIAccountObservation.__table__.columns} for row in rows])
        assert "jane.private" not in stored and "eyJhbGci" not in stored

    personal_only = client.get("/account-identity/observations?classification=personal", headers=headers)
    assert [item["app"] for item in personal_only.json()["items"]] == ["chatgpt"]


def test_unknown_app_is_rejected(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "account-obs-bad@example.com")
    response = client.post("/telemetry/browser", headers=headers, json=_account_event(account_app="slack"))
    assert response.status_code == 422


def test_classification_rules_match_the_extension() -> None:
    corp = ["acme.example"]
    assert classify_account(email_domain="acme.example", workspace_type="enterprise", workspace_match="unknown", corporate_domains=corp) == ("corporate", "corporate_email_domain")
    assert classify_account(email_domain="acme.example", workspace_type="personal", workspace_match="unknown", corporate_domains=corp) == ("personal", "personal_plan_with_corporate_email")
    assert classify_account(email_domain="gmail.com", workspace_type="unknown", workspace_match="unknown", corporate_domains=[]) == ("personal", "consumer_email_domain")
    assert classify_account(email_domain="other.example", workspace_type="team", workspace_match="unknown", corporate_domains=corp) == ("personal", "non_corporate_email_domain")
    assert classify_account(email_domain="acme.example", workspace_type="team", workspace_match="not_allowed", corporate_domains=corp) == ("personal", "workspace_not_allowed")
    assert classify_account(email_domain="", workspace_type="team", workspace_match="allowed", corporate_domains=corp) == ("corporate", "allowed_workspace")
    assert classify_account(email_domain="", workspace_type="unknown", workspace_match="unknown", corporate_domains=corp) == ("unknown", "account_not_visible")


# ---- gateway header configuration -------------------------------------------------------------------------------------


def test_network_config_names_the_vendor_headers_and_is_honest_about_enforcement(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "account-network@example.com")
    assert client.put("/account-identity/policy", headers=headers, json=_policy_body()).status_code == 200
    response = client.get("/account-identity/network-config", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["hawk_proxy_can_inject"] is False
    assert "cannot add these headers" in body["hawk_proxy_limitation"]
    by_header = {header["name"]: (entry, header["value"]) for entry in body["entries"] for header in entry["headers"]}
    assert by_header["ChatGPT-Allowed-Workspace-Id"][1] == CHATGPT_WS
    assert by_header["anthropic-allowed-org-ids"][1] == CLAUDE_ORG
    assert by_header["Restrict-Access-To-Tenants"][1] == f"acme.example,{MS_TENANT}"
    assert by_header["Restrict-Access-Context"][1] == MS_TENANT
    assert by_header["X-GoogApps-Allowed-Domains"][1] == "acme.example"
    msa = [entry for entry in body["entries"] if entry["hosts"] == ["login.live.com"]]
    assert msa and msa[0]["headers"][0] == {"name": "sec-Restrict-Tenant-Access-Policy", "value": "restrict-msa"}
    assert all(entry["hawk_enforced"] is False and entry["enforced_by"] == "customer_gateway" for entry in body["entries"])
    trv2 = next(entry for entry in body["entries"] if entry["control"] == "Entra ID tenant restrictions v2")
    assert trv2["status"] == "needs_input" and trv2["headers"] == []


def test_network_config_never_emits_a_malformed_workspace_header() -> None:
    config = network_enforcement_config({"allowed_workspace_ids": {"chatgpt": ["not-a-uuid"]}, "corporate_domains": []})
    chatgpt = next(entry for entry in config["entries"] if entry["app"] == "chatgpt")
    assert chatgpt["status"] == "needs_input"
    assert chatgpt["headers"] == []


# ---- redaction --------------------------------------------------------------------------------------------------------


def _active_policy_version_id(client: TestClient, headers: dict[str, str]) -> str:
    packs = client.get("/policies/packs", headers=headers)
    items = list(packs.json().get("items") or [])
    if not items:
        created = client.post("/policies/packs", headers=headers, json={"name": "Redaction Pack", "description": "tests", "status": "active"})
        assert created.status_code == 200, created.text
        return str(created.json()["default_version"]["id"])
    versions = client.get(f"/policies/packs/{items[0]['id']}/versions", headers=headers)
    return str(versions.json()["items"][0]["id"])


def _redact_rule(client: TestClient, headers: dict[str, str]) -> str:
    version_id = _active_policy_version_id(client, headers)
    response = client.patch(
        f"/policies/versions/{version_id}/scoped-rules",
        headers=headers,
        json={"scoped_rules": [{
            "rule_id": "redact_pii_to_chatgpt",
            "subjects": {"source_surfaces": ["browser"]},
            "resources": {"domains": ["chatgpt.com"]},
            "conditions": {"contains_sensitive": True},
            "effect": {"decision": "redact", "reason_code": "redact_pii", "explanation": "Redact PII.", "priority": 500},
        }]},
    )
    assert response.status_code == 200, response.text
    return version_id


def _eval(client, headers, version_id, prompt, **extra):
    response = client.post("/telemetry/browser/interaction-eval", headers=headers, json={
        "domain": "chatgpt.com", "url": "https://chatgpt.com/", "platform_mode": "enforce", "policy_version": version_id,
        "raw_prompt": prompt, "prompt_preview_redacted": prompt, **extra,
    })
    assert response.status_code == 200, response.text
    return response.json()


def test_scoped_redact_rule_answers_redact_to_a_redacting_client_and_syncs(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "redact-eval@example.com")
    version_id = _redact_rule(client, headers)

    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.json()["interaction_rules"]["redaction"] == {"enabled": True, "domains": ["chatgpt.com"]}

    prompt = f"summarise the complaint from {FAKE_EMAIL}"
    redacting = _eval(client, headers, version_id, prompt, redaction_supported=True)
    assert redacting["decision"] == "redact", (redacting["reason_codes"], redacting["input_signal_types"])
    assert redacting["redact_entity_types"] == ["email"]
    assert "redact_requested" in redacting["reason_codes"]

    # A client that cannot redact keeps the old outcome (warn, or the business-data block), never "redact".
    legacy = _eval(client, headers, version_id, prompt)
    assert legacy["decision"] in {"warn", "block"}
    assert legacy["redact_entity_types"] == []

    # The mode is the server's, not the client's: a client claiming discovery still gets the tenant's Block decision.
    claimed = _eval(client, headers, version_id, prompt, redaction_supported=True, platform_mode="discovery")
    assert claimed["decision"] == "redact"
    # Monitor (the old discovery) records only: the person is never masked, warned or blocked.
    assert client.post("/system/platform-mode", headers=headers, json={"platform_mode": "discovery"}).status_code == 200
    monitored = _eval(client, headers, version_id, prompt, redaction_supported=True)
    assert monitored["decision"] == "allow"
    assert any(signal.startswith("monitor_would_") for signal in monitored["input_signal_types"])
    assert client.post("/system/platform-mode", headers=headers, json={"platform_mode": "enforce"}).status_code == 200

    clean = _eval(client, headers, version_id, "summarise the complaint from [EMAIL-1]", redaction_supported=True, redaction_recheck=True)
    assert clean["decision"] in {"allow", "warn"}
    assert clean["redact_entity_types"] == []


def test_redacted_paste_flow_on_the_data_transfer_check(test_env) -> None:
    client = test_env["client"]
    headers = _owner(client, "redact-paste@example.com")
    version_id = _active_policy_version_id(client, headers)
    response = client.patch(f"/policies/versions/{version_id}/scoped-rules", headers=headers, json={"scoped_rules": [{
        "rule_id": "redact_paste",
        # A registered internal destination: an unregistered AI destination is a hard block redaction cannot cure.
        "resources": {"domains": ["wiki.acme.ai"]},
        "actions": {"operations": ["copy_paste"]},
        "effect": {"decision": "redact", "reason_code": "redact_paste", "explanation": "Redact.", "priority": 500},
    }]})
    assert response.status_code == 200, response.text

    def check(text: str, **extra):
        payload = {
            "correlation_id": f"paste-{abs(hash(text))}",
            "copy_context": {
                "source_url": "https://notes.example/", "source_domain": "notes.example", "source_surface_type": "internal_app",
                "source_classification_hint": "internal", "copied_text_hash": "x" * 64,
                "copied_text_preview_redacted": "[redacted]", "timestamp": "2026-11-29T10:00:00Z",
            },
            "paste_context": {
                "destination_url": "https://wiki.acme.ai/", "destination_domain": "wiki.acme.ai", "destination_surface_type": "saas",
                "destination_input_context": "form_field", "timestamp": "2026-11-29T10:00:01Z",
            },
            "pasted_text": text, "policy_version": version_id, "platform_mode": "enforce", **extra,
        }
        result = client.post("/runtime-control/data-transfer-check", headers=headers, json=payload)
        assert result.status_code == 200, result.text
        return result.json()

    redacting = check(f"refund card {FAKE_CARD}", redaction_supported=True)
    assert redacting["decision"] == "redact", (redacting["reason_code"], redacting["explanation"])
    assert "credit_card" in redacting["redact_entity_types"]
    legacy = check(f"refund card {FAKE_CARD}")
    assert legacy["decision"] == "block"
    recheck = check("refund card [CARD-1]", redaction_supported=True, redaction_recheck=True)
    assert recheck["decision"] != "redact"
    assert recheck["decision"] != "block" or recheck["reason_code"] != "redact_paste"


def test_redaction_telemetry_is_counted_as_redact() -> None:
    assert _decision_for_browser_event("prompt_redacted", "redact_and_send") == "redact"
    assert _decision_for_browser_event("clipboard_paste_redacted", "redact_data_transfer") == "redact"
    assert _decision_for_browser_event("prompt_blocked", "redaction_unavailable_block") == "block"


def test_redactable_entity_types_skip_contextual_entities() -> None:
    result = {
        "entities": [{"entity_type": "person"}, {"entity_type": "organization"}, {"entity_type": "email"}],
        "sensitive_categories": ["custom:project_falcon", "financial"],
    }
    assert redactable_entity_types(result) == ["custom:project_falcon", "email"]
    assert redactable_entity_types({"entities": [{"entity_type": "person"}]}) == []
