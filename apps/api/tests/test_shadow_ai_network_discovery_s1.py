"""Pillar 2 shadow-AI discovery: one catalogue, promotion gated on AI evidence, network discovery -> block in the
browser (scenario S1), shared hosts are not shadow AI, and AI-looking unknowns go to the review queue."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ai_system_approval_helpers import approve_ai_system
from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
from app.services.provider_catalog import (
    CATALOG,
    _best_known_match,
    ai_domains,
    classify_destination,
    entries_for_name,
    resolve_provider,
)
from app.services.shadow_ai.provider_catalog import match_domain
from test_shadow_ai_discovery_engine import _headers, _register_owner, test_env  # noqa: F401


# --------------------------------------------------------------------------------------------- catalogue (unit)


@pytest.mark.parametrize(
    ("domain", "provider_id"),
    [
        ("chatgpt.com", "openai_chatgpt"),
        ("www.chatgpt.com", "openai_chatgpt"),
        ("chat.openai.com", "openai_chatgpt"),
        ("files.oaiusercontent.com", "openai_chatgpt"),
        ("api.openai.com", "openai_api"),
        ("claude.ai", "anthropic_claude"),
        ("api.anthropic.com", "anthropic_api"),
        ("perplexity.ai", "perplexity"),
        ("www.perplexity.ai", "perplexity"),
        ("deepseek.com", "deepseek_chat"),
        ("chat.deepseek.com", "deepseek_chat"),
        ("grok.com", "xai_grok"),
        ("my-resource.openai.azure.com", "azure_openai_api"),
        ("us-central1-aiplatform.googleapis.com", "google_vertex_ai"),
        ("bedrock-runtime.eu-west-1.amazonaws.com", "aws_bedrock"),
        ("api.githubcopilot.com", "github_copilot"),
    ],
)
def test_catalogue_wildcards_match_the_apex_and_subdomains(domain: str, provider_id: str) -> None:
    resolved = resolve_provider({"domain": domain}, source_surface="dns")
    assert resolved["catalog_match"] is True, domain
    assert resolved["provider_id"] == provider_id
    assert classify_destination(domain)["verdict"] == "catalog_ai"
    assert classify_destination(domain)["provider_id"] == provider_id
    assert match_domain(domain) is not None


def test_catalogue_is_a_credible_tagged_starting_set_without_conflicts() -> None:
    assert len(CATALOG) >= 150
    assert len({entry.provider_id for entry in CATALOG}) == len(CATALOG)
    for entry in CATALOG:
        assert entry.vendor and entry.category, entry.provider_id
        assert entry.shared_host is bool(entry.shared_domains)
        assert entry.ai_only is (not entry.shared_domains)
        # Every concrete AI domain resolves to the entry that lists it (no ambiguous duplicates).
        for pattern in entry.known_domains:
            if pattern in {"localhost", "127.0.0.1"} or "*" in pattern.removeprefix("*.").replace("*-", ""):
                continue
            host = pattern.removeprefix("*.").replace("*-", "europe-west4-")
            match = _best_known_match(host)
            assert match is not None and match[0].provider_id == entry.provider_id, (entry.provider_id, pattern)
    shared = {entry.provider_id for entry in CATALOG if entry.shared_host}
    assert {"slack_ai", "salesforce_einstein", "notion_ai", "microsoft_copilot", "google_workspace_gemini"} <= shared
    domains = set(ai_domains())
    assert {"chatgpt.com", "chat.openai.com", "claude.ai", "copilot.microsoft.com"} <= domains
    assert not {"slack.com", "salesforce.com", "notion.so", "m365.cloud.microsoft", "docs.google.com"} & domains


def test_registered_product_names_map_to_catalogue_entries() -> None:
    assert [entry.provider_id for entry in entries_for_name("Claude")] == ["anthropic_claude"]
    assert [entry.provider_id for entry in entries_for_name("ChatGPT")] == ["openai_chatgpt"]
    assert entries_for_name("Totally Custom Internal Bot") == []


@pytest.mark.parametrize(
    ("domain", "url", "verdict"),
    [
        ("slack.com", None, "shared_host"),
        ("acme.slack.com", "https://acme.slack.com/messages", "shared_host"),
        ("slack.com", "https://slack.com/api/ai.summarize", "catalog_ai"),
        ("salesforce.com", None, "shared_host"),
        ("acme.my.salesforce.com", None, "shared_host"),
        ("notion.so", None, "shared_host"),
        ("www.notion.so", "https://www.notion.so/api/v3/runInferenceTranscript", "catalog_ai"),
        ("m365.cloud.microsoft", None, "shared_host"),
        ("m365.cloud.microsoft", "https://m365.cloud.microsoft/chat", "catalog_ai"),
        ("docs.google.com", None, "shared_host"),
        ("api.internal-tools.example", "https://api.internal-tools.example/v1/chat/completions", "ai_heuristic"),
        ("gateway.example.com", "https://gateway.example.com/v1/messages", "ai_heuristic"),
        ("llm.corp.example", None, "ai_heuristic"),
        ("api.newmodelai.com", None, "ai_heuristic"),
        ("mystery-assistant.example.ai", None, "ai_candidate"),
        ("unknown-ai-domain.example", None, "ai_candidate"),
        ("example.com", None, "non_ai"),
        ("mail.google.com", None, "non_ai"),
        ("mumbai.example.com", None, "non_ai"),
    ],
)
def test_network_destination_classification(domain: str, url: str | None, verdict: str) -> None:
    assert classify_destination(domain, url)["verdict"] == verdict


# --------------------------------------------------------------------------------------------- helpers (API)


def _entities(client: TestClient, headers: dict[str, str]) -> list[dict]:
    response = client.get("/shadow-ai/entities?page_size=200", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _signal_count(test_env) -> int:  # noqa: F811
    with test_env["session_factory"]() as db:
        return int(db.scalar(select(func.count()).select_from(ShadowAISignal)) or 0)


# --------------------------------------------------------------------------------------------- S1 (API, e2e)


def test_s1_claude_approved_chatgpt_discovered_from_network_and_browser_then_blocked(test_env) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="s1-shadow-chatgpt@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])

    # The customer registered and approved Claude under its product name.
    created = client.post(
        "/ai-systems", headers=headers, json={"name": "Claude", "description": "Approved assistant", "risk_tier": "LOW"}
    )
    assert created.status_code == 200, created.text
    claude_system_id = created.json()["id"]
    approved = approve_ai_system(client, headers, claude_system_id, status="active")
    assert approved.status_code == 200, approved.text

    # (a) DNS, (b) proxy and (c) browser evidence of ChatGPT.
    dns = client.post(
        "/shadow-ai/ingest/dns",
        headers=headers,
        json={"queried_domain": "chatgpt.com", "query_count": 4, "host_id": "laptop-17", "source_system": "corp-dns"},
    )
    assert dns.status_code == 200, dns.text
    assert dns.json()["classification"] == "catalog_ai"
    assert dns.json()["promoted_to_runtime"] is True
    proxy = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={
            "request_domain": "chatgpt.com",
            "full_url": "https://chatgpt.com/backend-api/conversation",
            "method": "POST",
            "response_code": 200,
            "bytes_sent": 8192,
            "host_id": "laptop-17",
            "user_id": owner["user_id"],
        },
    )
    assert proxy.status_code == 200, proxy.text
    assert proxy.json()["classification"] == "catalog_ai"
    browser = client.post(
        "/telemetry/browser",
        headers=headers,
        json={
            "event_type": "unknown_ai_detected",
            "domain": "chatgpt.com",
            "url": "https://chatgpt.com/",
            "action_taken": "discover",
            "input_signal_types": ["domain_policy_mismatch"],
        },
    )
    assert browser.status_code == 200, browser.text

    # Exactly one entity for ChatGPT, unauthorized, with evidence from all three surfaces.
    rows = _entities(client, headers)
    chatgpt = [row for row in rows if row["canonical_name"] == "openai_chatgpt"]
    assert len(chatgpt) == 1, [row["canonical_name"] for row in rows]
    entity = chatgpt[0]
    assert {"dns", "proxy", "browser"} <= set(entity["source_surfaces"])
    assert entity["approved_status"] != "approved"
    assert entity["linked_ai_system_id"] != claude_system_id
    assert not [row for row in rows if row["canonical_name"] in {"chatgpt.com", "chat.openai.com"}]
    detail = client.get(f"/shadow-ai/entities/{entity['id']}", headers=headers)
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert {signal["source_surface"] for signal in detail_body["signals"]} >= {"dns", "proxy", "browser"}
    assert detail_body["evidence_node_ids"]
    assert detail_body["linked_findings"]

    findings = client.get("/findings?page_size=200", headers=headers)
    assert findings.status_code == 200, findings.text
    assert any(
        item["ai_tool"] == "openai_chatgpt" and item["risk_category"] == "shadow_ai" for item in findings.json()["items"]
    )

    # The network-discovered application carries the catalogue domains; the admin blocks it.
    apps = client.get("/discovery/applications?page_size=200", headers=headers)
    assert apps.status_code == 200, apps.text
    app_row = next(item for item in apps.json()["items"] if item["tool_key"] == "openai_chatgpt")
    assert app_row["status"] == "discovered"
    block = client.post(f"/discovery/applications/{app_row['id']}/block", headers=headers, json={"reason": "S1"})
    assert block.status_code == 200, block.text
    assert block.json()["status"] == "blocked"

    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.status_code == 200, sync.text
    policy = sync.json()
    blocked = set(policy["blocked_domains"])
    assert {"chatgpt.com", "chat.openai.com"} <= blocked
    assert "claude.ai" not in blocked
    assert "claude.ai" in set(policy["approved_domains"])
    assert {"chatgpt.com", "claude.ai"} <= set(policy["ai_domains"])
    assert "slack.com" not in set(policy["ai_domains"])

    # Claude traffic is matched to the registered "Claude" system by alias and stays approved.
    claude_dns = client.post(
        "/shadow-ai/ingest/dns",
        headers=headers,
        json={"queried_domain": "claude.ai", "query_count": 3, "host_id": "laptop-17"},
    )
    assert claude_dns.status_code == 200, claude_dns.text
    claude_entity = next(row for row in _entities(client, headers) if row["canonical_name"] == "anthropic_claude")
    assert claude_entity["linked_ai_system_id"] == claude_system_id
    assert claude_entity["approved_status"] == "approved"
    sync = client.get("/extension/policy-sync", headers=headers).json()
    assert "claude.ai" not in set(sync["blocked_domains"])
    assert "chatgpt.com" in set(sync["blocked_domains"])


# --------------------------------------------------------------------------------------------- gating (API)


@pytest.mark.parametrize("host", ["slack.com", "salesforce.com", "notion.so", "acme.my.salesforce.com", "www.notion.so"])
def test_shared_hosts_from_dns_and_proxy_are_not_shadow_ai(test_env, host: str) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email=f"shared-host-{host.replace('.', '-')}@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])

    for _ in range(3):
        dns = client.post(
            "/shadow-ai/ingest/dns",
            headers=headers,
            json={"queried_domain": host, "query_count": 10, "host_id": "host-1", "user_id": owner["user_id"]},
        )
        assert dns.status_code == 200, dns.text
        assert dns.json()["classification"] == "shared_host"
        assert dns.json()["promoted_to_runtime"] is False
        assert dns.json()["source_signal_id"] is None
    proxy = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={"request_domain": host, "full_url": f"https://{host}/messages/general", "method": "GET", "host_id": "host-1"},
    )
    assert proxy.status_code == 200, proxy.text
    assert proxy.json()["classification"] == "shared_host"
    assert proxy.json()["runtime_event_id"] is None

    monitoring = client.post(
        "/monitoring/signals",
        headers=headers,
        json={
            "signal_type": "dns.query.observed",
            "severity": "low",
            "payload": {"source_surface": "dns", "domain": host, "queried_domain": host},
        },
    )
    assert monitoring.status_code == 200, monitoring.text

    assert _entities(client, headers) == []
    assert _signal_count(test_env) == 0
    unresolved = client.get("/shadow-ai/unresolved-signals?page_size=200", headers=headers)
    assert unresolved.json()["items"] == []
    findings = client.get("/findings?page_size=200", headers=headers).json()["items"]
    assert not [item for item in findings if item["risk_category"] == "shadow_ai"]


def test_shared_host_with_ai_specific_path_is_discovered_as_the_ai_feature(test_env) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="shared-host-ai-path@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    proxy = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={"request_domain": "acme.slack.com", "full_url": "https://acme.slack.com/api/ai.summarize", "method": "POST"},
    )
    assert proxy.status_code == 200, proxy.text
    assert proxy.json()["classification"] == "catalog_ai"
    names = {row["canonical_name"] for row in _entities(client, headers)}
    assert names == {"slack_ai"}

    # Blocking the AI feature never blocks the collaboration suite itself.
    apps = client.get("/discovery/applications?page_size=200", headers=headers).json()["items"]
    slack_ai = next(item for item in apps if item["tool_key"] == "slack_ai")
    assert client.post(f"/discovery/applications/{slack_ai['id']}/block", headers=headers, json={}).status_code == 200
    blocked = set(client.get("/extension/policy-sync", headers=headers).json()["blocked_domains"])
    assert not {"slack.com", "acme.slack.com"} & blocked


def test_unknown_ai_looking_proxy_host_goes_to_the_review_queue_at_low_severity(test_env) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="proxy-review-queue@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    proxy = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={"request_domain": "writing-assistant.example.ai", "full_url": "https://writing-assistant.example.ai/app"},
    )
    assert proxy.status_code == 200, proxy.text
    body = proxy.json()
    assert body["classification"] == "ai_candidate"
    assert body["review_queue"] is True
    assert body["runtime_event_id"] is None and body["shadow_ai_entity_id"] is None
    assert _entities(client, headers) == []
    queued = client.get("/shadow-ai/unresolved-signals?page_size=200", headers=headers).json()["items"]
    assert [row["domain"] for row in queued] == ["writing-assistant.example.ai"]
    assert queued[0]["confidence_signal"]["severity"] == "low"

    # An explicit AI heuristic (an LLM API path) is promoted as an unknown AI application, not as high severity.
    api = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={"request_domain": "models.example.net", "full_url": "https://models.example.net/v1/chat/completions"},
    )
    assert api.status_code == 200, api.text
    assert api.json()["classification"] == "ai_heuristic"
    assert api.json()["promoted_to_runtime"] is True
    assert api.json()["shadow_ai_entity_id"]


def test_non_ai_proxy_and_dns_traffic_is_ignored(test_env) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="non-ai-ignored@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    for _ in range(4):
        dns = client.post(
            "/shadow-ai/ingest/dns",
            headers=headers,
            json={"queried_domain": "intranet.example.com", "query_count": 50, "host_id": "host-1"},
        )
        assert dns.status_code == 200, dns.text
        assert dns.json()["classification"] == "non_ai"
        assert dns.json()["promoted_to_runtime"] is False
    proxy = client.post(
        "/shadow-ai/ingest/proxy",
        headers=headers,
        json={"request_domain": "news.example.org", "full_url": "https://news.example.org/today", "severity": "high"},
    )
    assert proxy.status_code == 200, proxy.text
    assert proxy.json()["classification"] == "non_ai"
    assert proxy.json()["finding_id"] is None
    assert _entities(client, headers) == []
    assert _signal_count(test_env) == 0


def test_csv_import_surfaces_ai_looking_unknowns_and_counts_dropped_rows(test_env) -> None:  # noqa: F811
    client: TestClient = test_env["client"]
    owner = _register_owner(client, email="csv-review-queue@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    content = (
        "timestamp,event_id,device_id,destination\n"
        "2026-09-01T12:00:00Z,e1,device-1,https://chatgpt.com/c/123\n"
        "2026-09-01T12:01:00Z,e2,device-1,https://helper-assistant.example.ai/\n"
        "2026-09-01T12:02:00Z,e3,device-1,https://api.internal-tools.example/v1/chat/completions\n"
        "2026-09-01T12:03:00Z,e4,device-1,https://example.com/\n"
        "2026-09-01T12:04:00Z,e5,device-1,https://slack.com/messages\n"
    )
    request = {
        "format": "swg_csv",
        "source_instance": "customer-swg",
        "window_start": "2026-09-01T00:00:00Z",
        "window_end": "2026-09-02T00:00:00Z",
        "content": content,
        "preview": True,
    }
    preview = client.post("/shadow-ai/telemetry-import", headers=headers, json=request)
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["matched"] == 1
    assert body["review_queue"] == 2
    assert body["unmatched"] == 2
    assert {item["domain"] for item in body["review_observations"]} == {
        "helper-assistant.example.ai",
        "api.internal-tools.example",
    }
    assert _signal_count(test_env) == 0

    imported = client.post("/shadow-ai/telemetry-import", headers=headers, json={**request, "preview": False})
    assert imported.status_code == 200, imported.text
    assert imported.json()["imported"] == 1
    assert imported.json()["review_imported"] == 2
    queued = client.get("/shadow-ai/unresolved-signals?page_size=200", headers=headers).json()["items"]
    assert {row["domain"] for row in queued} >= {"helper-assistant.example.ai", "api.internal-tools.example"}
    assert all("/v1/chat/completions" not in str(row) for row in queued)
    with test_env["session_factory"]() as db:
        assert db.scalar(select(func.count()).select_from(ShadowAIEntity)) == 1

    again = client.post("/shadow-ai/telemetry-import", headers=headers, json={**request, "preview": False})
    assert again.status_code == 200, again.text
    assert again.json()["duplicates"] == 3
    assert again.json()["review_imported"] == 0
