"""Integrations: a connector is checked before it is saved (D-005, D-010), can be edited, disabled and deleted by an
admin (D-004), and each provider's setup link leads to its own Knowledge Center section (D-011)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models.audit import AuditLog
from app.db.models.monitoring import Connector
from app.db.models.tenant import Tenant
from app.db.models.user import UserTenantRole
from app.services.connector_secret_service import decrypt_connector_secrets, encrypt_connector_secrets
from app.services.integration_connector_service import PROVIDERS, _explain_token_refusal, connector_setup_problems
from tests.test_connector_vendor_e2e import env  # noqa: F401

#: The sections of the Knowledge Center's Integrations topic (https://docs.cyquake.com/t/integrations), whose
#: anchors the docs site keeps stable: one per provider's setup, shared where one setup serves several.
INTEGRATIONS_SECTIONS = frozenset({
    "akamai", "anthropic", "aws", "azure-ai", "chatgpt-enterprise", "checkmarx-one", "crowdstrike", "cyberark", "fortinet",
    "gemini", "github-copilot", "google-workspace", "jira", "microsoft-365", "microsoft-defender", "netskope", "okta",
    "openai", "sailpoint", "sentinel-and-splunk", "slack", "vertex-ai", "zoom", "zscaler",
})
TENANT = "11111111-2222-4333-8444-555555555555"
CLIENT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _post(env: dict, provider_key: str, config: dict, secrets: dict, name: str = "Connector"):
    return env["client"].post(
        "/monitoring/connectors",
        headers=env["headers"],
        json={"name": name, "provider_key": provider_key, "connector_type": provider_key, "config": config, "secrets": secrets},
    )


def _listed(env: dict) -> list[dict]:
    return env["client"].get("/monitoring/connectors", headers=env["headers"]).json()["items"]


# ── D-005: no connector without what its sign-in reads ─────────────────────────────────────────────────────────


def test_sailpoint_without_token_or_address_is_refused_in_plain_words(env) -> None:
    response = _post(env, "sailpoint", {}, {})
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert "SailPoint: API address is required." in detail
    assert "personal access token's client ID and secret" in detail
    assert _listed(env) == []

    created = _post(env, "sailpoint", {"base_url": "https://acme.api.identitynow.com"}, {"client_id": "pat-id", "client_secret": "pat-secret"})  # gitleaks:allow - test value
    assert created.status_code == 200, created.text
    assert created.json()["has_secrets"] is True


@pytest.mark.parametrize("provider_key", sorted(key for key, provider in PROVIDERS.items() if provider.supports_live_pull))
def test_every_provider_refuses_an_empty_connector(env, provider_key: str) -> None:
    response = _post(env, provider_key, {}, {})
    assert response.status_code == 422, (provider_key, response.text)
    assert response.json()["detail"].strip()


def test_credentials_are_read_under_the_names_the_sign_in_reads() -> None:
    # Older names a connector may carry are accepted, as the sign-in accepts them.
    assert connector_setup_problems("slack", {}, {"token": "xoxp-1"}) == []
    assert connector_setup_problems("netskope", {"base_url": "https://acme.goskope.com"}, {"access_token": "t"}) == []
    assert connector_setup_problems("aws", {"region": "us-east-1"}, {"aws_access_key_id": "AKIA", "aws_secret_access_key": "s"}) == []
    assert connector_setup_problems("entra_id", {}, {"tenant_id": TENANT, "client_id": CLIENT, "client_assertion": "jwt"}) == []
    assert connector_setup_problems("gmail", {}, {"access_token": "ya29"}) == []
    assert connector_setup_problems("vertex_ai", {"project_id": "acme-ai", "region": "us-central1", "auth_method": "workload_identity"}, {}) == []
    assert connector_setup_problems("jira", {"base_url": "https://acme.atlassian.net"}, {"email": "a@acme.example"}) == ["Jira: enter the Atlassian account email and its API token."]
    assert connector_setup_problems("not_a_provider", {}, {}) == []


# ── D-004: edit, disable, delete ─────────────────────────────────────────────────────────────────────────────


def _jira(env: dict) -> str:
    response = _post(env, "jira", {"base_url": "https://acme.atlassian.net"}, {"email": "a@acme.example", "api_token": "old"}, name="Jira")
    assert response.status_code == 200, response.text
    return response.json()["id"]


def _audit(env: dict, action: str, connector_id: str) -> list[AuditLog]:
    with env["SessionLocal"]() as db:
        return list(db.scalars(select(AuditLog).where(AuditLog.action == action, AuditLog.resource_id == connector_id)))


def test_connector_is_edited_disabled_and_its_secret_replaced(env) -> None:
    connector_id = _jira(env)
    assert _audit(env, "monitoring.connector.create", connector_id)[0].actor_user_id

    client, headers = env["client"], env["headers"]
    response = client.patch(f"/monitoring/connectors/{connector_id}", headers=headers, json={"name": "Jira prod", "enabled": False, "secrets": {"api_token": "new"}})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["name"] == "Jira prod" and body["enabled"] is False
    assert "new" not in response.text
    with env["SessionLocal"]() as db:
        row = db.get(Connector, connector_id)
        assert decrypt_connector_secrets(row.encrypted_secrets)["api_token"] == "new"
    entry = _audit(env, "monitoring.connector.update", connector_id)[0]
    assert entry.actor_user_id and set(entry.payload["changed"]) == {"name", "enabled", "secrets"}

    # Clearing the only token would leave a connector that cannot sign in: refused, nothing changed.
    response = client.patch(f"/monitoring/connectors/{connector_id}", headers=headers, json={"secrets": {"api_token": ""}})
    assert response.status_code == 422 and "API token" in response.json()["detail"]
    with env["SessionLocal"]() as db:
        assert decrypt_connector_secrets(db.get(Connector, connector_id).encrypted_secrets)["api_token"] == "new"

    response = client.patch(f"/monitoring/connectors/{connector_id}", headers=headers, json={"enabled": True})
    assert response.status_code == 200 and response.json()["enabled"] is True


def test_connector_is_deleted_with_its_items_and_the_deletion_is_audited(env) -> None:
    connector_id = _jira(env)
    response = env["client"].delete(f"/monitoring/connectors/{connector_id}", headers=env["headers"])
    assert response.status_code == 204, response.text
    assert _listed(env) == []
    entry = _audit(env, "monitoring.connector.delete", connector_id)[0]
    assert entry.actor_user_id and entry.payload["name"] == "Jira"
    assert env["client"].delete(f"/monitoring/connectors/{connector_id}", headers=env["headers"]).status_code == 404


def test_only_admins_of_the_connectors_tenant_may_change_or_delete_it(env) -> None:
    connector_id = _jira(env)
    with env["SessionLocal"]() as db:
        owner_role = db.scalar(select(UserTenantRole).where(UserTenantRole.tenant_id == env["tenant_id"]))
        other = Tenant(name="Other", slug="other-connector-tenant")
        db.add(other)
        db.flush()
        db.add(UserTenantRole(user_id=owner_role.user_id, tenant_id=other.id, role="viewer"))
        db.add(Connector(tenant_id=other.id, name="Theirs", connector_type="jira", provider_key="jira", auth_type="bearer", enabled=True, polling_interval_minutes=15, config={"base_url": "https://other.atlassian.net"}, encrypted_secrets=encrypt_connector_secrets({"email": "b@x.example", "api_token": "t"}), status="active", metadata_json={}))
        db.commit()
        other_id = other.id
        theirs = db.scalar(select(Connector).where(Connector.tenant_id == other_id)).id

    viewer = {**env["headers"], "X-Tenant-ID": other_id}
    assert env["client"].delete(f"/monitoring/connectors/{theirs}", headers=viewer).status_code == 403
    assert env["client"].patch(f"/monitoring/connectors/{theirs}", headers=viewer, json={"enabled": False}).status_code == 403
    # Another tenant's connector is not found from this one.
    assert env["client"].delete(f"/monitoring/connectors/{theirs}", headers=env["headers"]).status_code == 404
    assert env["client"].delete(f"/monitoring/connectors/{connector_id}", headers=viewer).status_code in {403, 404}


# ── D-010: Microsoft IDs checked before anything is sent ─────────────────────────────────────────────────────


def test_microsoft_bootstrap_refuses_ids_that_are_not_guids(env) -> None:
    for tenant_id, client_id, word in (("not-a-guid", CLIENT, "tenant"), (TENANT, "<script>alert(1)</script>", "client")):
        response = env["client"].post(
            "/monitoring/connectors/bootstrap/microsoft",
            headers=env["headers"],
            json={"name": "Entra", "provider_key": "entra_id", "tenant_id": tenant_id, "client_id": client_id, "client_secret": "s", "redirect_uri": "https://localhost:8443/integrations", "create_connector": True},
        )
        assert response.status_code == 422, response.text
        assert f"({word}) ID is a GUID" in response.json()["detail"]
    assert _listed(env) == []


class _Refusal:
    status_code = 400

    def __init__(self, description: str) -> None:
        self._body = {"error": "invalid_request", "error_description": description}

    def json(self) -> dict:
        return self._body


def test_microsoft_refusal_is_said_once_without_trace_ids() -> None:
    token_url = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    known = _explain_token_refusal(_Refusal("AADSTS90013: Invalid input received from the user. Trace ID: 1 Correlation ID: 2 Timestamp: 3"), token_url=token_url, client_id=CLIENT)
    assert known.startswith("Microsoft sign-in refused (AADSTS90013): the tenant ID or client ID is not in the right form")
    other = _explain_token_refusal(_Refusal("AADSTS12345: Something else. Trace ID: abc Correlation ID: def Timestamp: 2026-01-01"), token_url=token_url, client_id=CLIENT)
    assert other == "Microsoft sign-in refused (400, invalid_request): AADSTS12345: Something else."


# ── D-011: one guide section per provider ────────────────────────────────────────────────────────────────────


def test_each_providers_setup_link_names_a_section_of_the_knowledge_center(env) -> None:
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"], params={"page_size": 200}).json()["items"]
    assert len(catalog) == len(PROVIDERS)
    # Shared only where one setup serves several providers (one app registration, one service account, one Azure app).
    shared = {"microsoft-365", "google-workspace", "azure-ai", "sentinel-and-splunk"}
    seen: dict[str, str] = {}
    for row in catalog:
        assert row["setup_guide_href"].startswith("https://docs.cyquake.com/t/integrations#"), row["provider_key"]
        anchor = row["setup_guide_href"].split("#", 1)[1]
        assert anchor in INTEGRATIONS_SECTIONS, row["provider_key"]
        if anchor not in shared:
            assert anchor not in seen, (row["provider_key"], seen.get(anchor))
            seen[anchor] = row["provider_key"]
