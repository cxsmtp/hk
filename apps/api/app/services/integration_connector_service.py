from __future__ import annotations

import base64
import contextvars
import hashlib
import logging
import re
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

import httpx

from app.core import tls
from app.services import connector_http as _connector_http
from app.services.connector_http import ConnectorHttp

from app.services.outbound_destination_policy import (
    OutboundDestinationPolicy,
    build_outbound_destination_policy,
    canonical_origin,
)
from app.services.microsoft_graph_integration_service import (
    build_microsoft_admin_consent_url,
    is_microsoft_graph_provider,
    metadata_only_graph_record,
    microsoft_graph_security_profile,
    normalize_permission_mode,
    resolve_microsoft_graph_scopes,
)


logger = logging.getLogger(__name__)


#: What makes a usage or cost row unique (it has no id): the bucket's start and the dimensions it is grouped by.
#: OpenAI usage/costs buckets: start_time + results grouped by model, project_id, api_key_id, user_id, batch,
#: line_item (platform.openai.com/docs/api-reference/usage). Anthropic usage_report/cost_report: starting_at + results
#: with model, workspace_id, api_key_id, service_tier, context_window, description, cost_type, token_type.
OPENAI_BUCKET_ID_FIELDS = ("start_time", "model", "project_id", "api_key_id", "user_id", "batch", "line_item", "service_tier")
ANTHROPIC_BUCKET_ID_FIELDS = ("starting_at", "model", "workspace_id", "api_key_id", "service_tier", "context_window", "inference_geo", "description", "cost_type", "token_type")
#: Safety caps of one read in one pull (the rest is read at the next pull, from where this one stopped).
EVENT_MAX_RECORDS = 10000
#: Akamai SIEM refuses a from time more than 12 hours ago.
AKAMAI_SIEM_MAX_AGE_SECONDS = 12 * 3600 - 300
INVENTORY_MAX_RECORDS = 20000
#: Usage and cost buckets: today's (and, near midnight, yesterday's) bucket still grows, so two days are read again.
USAGE_OVERLAP_SECONDS = 2 * 86400
#: Gmail: messages.list answers ids only; each message's headers cost one more request, so a pull reads at most these.
GMAIL_MAX_MESSAGES = 200
#: CrowdStrike query reads refuse offset + limit past 10,000; an oldest-first read continues from its cursor instead.
CROWDSTRIKE_MAX_OFFSET = 10000
#: Microsoft Graph audit logs: records can appear up to about an hour late, so each pull reads the last hour again.
GRAPH_LOG_OVERLAP_SECONDS = 3600
#: The most records of one timed read in one pull; the rest are read at the next pull, from where this one stopped.
GRAPH_LOG_MAX_RECORDS = 10000
#: Microsoft Defender's Graph alerts read (alerts and the AI risk signals share it): alerts updated in the window.
DEFENDER_GRAPH_ALERTS_ENDPOINT = "/security/alerts_v2?$top=500&$filter=lastUpdateDateTime ge {{since_iso}} and lastUpdateDateTime le {{until_iso}}"
DEFENDER_GRAPH_MAX_RECORDS = 5000
#: A Defender alert is an AI risk signal when its title, description, category or threat names one of these (whole
#: words): generative AI apps and agents, prompt attacks, local model runtimes.
DEFENDER_AI_ALERT_WORDS: tuple[str, ...] = (
    "generative ai", "genai", "gen ai", "llm", "llms", "large language model", "language model", "ai model",
    "prompt injection", "jailbreak", "ai jailbreak", "ai agent", "ai agents", "ai app", "ai apps", "ai application",
    "ai applications", "copilot", "openai", "azure openai", "chatgpt", "anthropic", "claude", "gemini", "perplexity",
    "deepseek", "mistral ai", "hugging face", "huggingface", "ollama", "lm studio", "midjourney", "ai service",
)
#: Netskope's data-export iterator: up to 5 pages of 10,000 a read per pull; the iterator keeps the rest for the next.
NETSKOPE_MAX_RECORDS = 50000
#: Microsoft Graph sign-ins are not narrowed by app at the server: appDisplayName takes startswith() in $filter but
#: resourceDisplayName takes only eq, and an AI app can show in either field. The AI, Exchange and Power Platform
#: sign-in reads read every sign-in of the cursor's window, every page (one shared read and cursor per connector),
#: and keep their apps here with match_any over both fields.

#: Words naming AI applications (Okta app labels and sign-in targets, among others).
AI_APP_WORDS: tuple[str, ...] = ("chatgpt", "openai", "copilot", "claude", "anthropic", "gemini", "perplexity", "mistral", "midjourney", "hugging face", "huggingface", "cohere", "deepseek", "grok", "otter.ai", "jasper", "writer.com", "notion ai", "cursor", "poe", "character.ai", "glean", "jenni", "grammarly")
#: Okta's own domains, under which each organization has its host (acme.okta.com); a custom domain needs an allowlist entry.
OKTA_DOMAINS: tuple[str, ...] = ("okta.com", "oktapreview.com", "okta-emea.com", "okta-gov.com", "okta.mil")
#: System Log filters (SCIM filter expressions, URL-encoded): single sign-on to apps; app, policy and privilege changes.
OKTA_SSO_FILTER = "eventType%20eq%20%22user.authentication.sso%22"
OKTA_ADMIN_FILTER = (
    "eventType%20sw%20%22application.%22%20or%20eventType%20sw%20%22app.oauth2.%22%20or%20eventType%20sw%20%22policy.%22"
    "%20or%20eventType%20sw%20%22user.account.privilege.%22%20or%20eventType%20sw%20%22group.privilege.%22"
)
#: GitHub's Copilot metrics answer at most 28 days back (since older than that is refused with 422).
GITHUB_METRICS_MAX_AGE_SECONDS = 27 * 86400
CHATGPT_PERMISSION = (
    "a Compliance API key of this ChatGPT Enterprise workspace: the workspace owner asks OpenAI (their account team or "
    "the Enterprise admin console → Settings → Compliance API) to enable the Compliance API, then creates the key in the "
    "API platform organization linked to the workspace with the compliance read permission"
)
CHATGPT_NOT_FOUND = "no ChatGPT Enterprise workspace with this ID is reachable with this key. Copy the workspace ID from the admin console (Settings → Workspace → General) and check that the key belongs to the same workspace."


#: What makes a FortiOS log record unique (it has no id): read twice in the overlap, it is one item.
FORTIOS_ID_FIELDS = ("eventtime", "logid", "devid", "vd", "sessionid", "date", "time")


@dataclass(frozen=True)
class ConnectorSpec:
    auth_method: str
    scopes: tuple[str, ...]
    data_pulled: tuple[str, ...]
    polling_cadence_minutes: int
    evidence_nodes_produced: tuple[str, ...]


@dataclass(frozen=True)
class SignalMapping:
    signal_key: str
    signal_type: str
    control_id: str
    severity: str
    evidence_signal_type: str
    drift_title: str
    endpoint: str
    list_key: str | None = None
    #: What to grant when the far side answers 403 to this read (named in the connector's error, in plain words).
    permission: str = ""
    #: Records kept from this read, following the vendor's next-page links (Microsoft Graph @odata.nextLink).
    max_records: int = 5000
    #: How the vendor says there is a next page (see _next_page_url): odata (@odata.nextLink / ARM nextLink), google
    #: (nextPageToken), openai_page (has_more + next_page), after_id (has_more + last_id), slack (response_metadata
    #: .next_cursor), start_at (Jira startAt / isLast), link (RFC 8288 Link header rel="next": Okta, GitHub), none.
    paging: str = "odata"
    #: Each record's list under this key becomes the records (OpenAI and Anthropic usage buckets → their results), with
    #: the bucket's own scalars (start/end time) kept on each.
    flatten_key: str = ""
    #: Keep only records naming one of these words (case-insensitive) in match_fields (or any text field when empty):
    #: AI apps among sign-ins or service principals, Azure accounts of kind OpenAI/AIServices.
    match_any: tuple[str, ...] = ()
    match_fields: tuple[str, ...] = ()
    #: match_any words match whole words only ("LLM" is not "LLMNR poisoning").
    match_whole_words: bool = False
    #: Two-step reads (CrowdStrike): the first read answers ids; POST them here as {detail_body_key: [...]} for records.
    detail_endpoint: str = ""
    detail_body_key: str = "ids"
    #: One read per record of another read of this connector ({{parent_id}} in the endpoint is the parent's id).
    per_parent: str = ""
    #: Plain words for the setup guide and Test connection: which vendor feature or licence this read needs.
    needs: str = ""
    #: The record's time field the read's cursor follows (see read_window): the next pull reads only what is newer.
    cursor_field: str = ""
    #: The order the vendor answers in: "desc" (newest first: Graph sign-in logs, Slack, CloudTrail), "asc" (oldest
    #: first) or "none" (no order promised and no $orderby: Graph alerts_v2 and incidents). A capped "none" read is
    #: split in half and read again, earlier half first, until a piece fits (see advance_window).
    cursor_order: str = "desc"
    #: Seconds read again at each pull, for records the vendor makes visible late (they update in place).
    cursor_overlap: int = 900
    #: A relative next-page link is relative to this path (CyberArk: /PasswordVault/).
    next_link_base: str = ""
    #: The vendor refuses offsets past this (CrowdStrike query reads: offset + limit <= 10,000).
    offset_limit: int = 0
    #: One GET per listed record (relative to the base URL, {{id}} the record's id) for what the list leaves out.
    detail_get: str = ""
    detail_max: int = 200
    #: The fields that make a record without an id unique (usage and cost buckets): it is updated, not added again.
    id_fields: tuple[str, ...] = ()
    #: The field of a parent record that names it in {{parent_id}}.
    parent_id_key: str = "id"
    #: The vendor refuses a start older than this (Akamai SIEM: 12 hours); 0 is the default (30 days).
    cursor_max_age_seconds: int = 0
    #: The read runs only when the connector names this setting (Akamai SIEM: the security configuration's ID).
    needs_config: str = ""
    #: Where the read is made: "" is the provider's own HTTP API at ``endpoint``; "mde" is Microsoft Defender for
    #: Endpoint (app/services/defender_endpoint_service.py), read by its own client, not by ``endpoint``.
    source: str = ""
    #: A record's own id and title when they are nested (GitHub Copilot seats: assignee.login); dotted paths.
    id_path: str = ""
    title_path: str = ""
    #: What a 404 means for this read, in plain words (GitHub answers 404 for a token that may not see the org).
    not_found: str = ""
    #: The vendor cannot filter by time (FortiOS logs): the read pages newest first and keeps only the records of its
    #: window (by cursor_field), stopping at the first page that reaches back before the window's start.
    window_client_side: bool = False


@dataclass(frozen=True)
class ProviderDefinition:
    key: str
    display_name: str
    category: str
    supports_live_pull: bool
    base_url: str | None
    auth_mode: str
    signal_mappings: tuple[SignalMapping, ...]
    connector_spec: ConnectorSpec
    stub_reason: str = ""
    #: Vendor-owned domains under which each customer has its own host (acme.atlassian.net): connector credentials may
    #: go there without an OUTBOUND_DESTINATION_ALLOWLIST entry.
    host_suffixes: tuple[str, ...] = ()
    #: Hosts the sign-in goes to when it is not the base URL's (Google's token endpoint, Zscaler ZIdentity).
    extra_origins: tuple[str, ...] = ()


@dataclass
class PullSignal:
    signal_key: str
    payload: dict[str, Any]
    observed_at: datetime


@dataclass
class NormalizedSignal:
    signal_type: str
    severity: str
    payload: dict[str, Any]
    control_id: str
    evidence_signal_type: str
    drift_title: str


@dataclass
class ConnectorPullResult:
    status: str  # success, partial (some reads failed), error, stub
    is_stub: bool
    stub_reason: str
    error: str | None
    pulled_count: int
    normalized_signals: list[NormalizedSignal]
    #: What was fetched, one row per vendor record (app/services/connector_item_service.py stores them).
    items: list[dict[str, Any]] = field(default_factory=list)
    #: Reads that failed while others worked, in plain words.
    warnings: list[str] = field(default_factory=list)
    #: What the provider's next pull needs (Defender for Endpoint: the alerts cursor, when the snapshots were read).
    state: dict[str, Any] | None = None
    #: AI applications and AI traffic seen on endpoints, for shadow-AI discovery (each with ``_item``: its item key).
    discovery: list[dict[str, Any]] = field(default_factory=list)
    #: Item counts of reads not made this time (not due yet), carried from the pull that last made them.
    carried_counts: dict[str, int] = field(default_factory=dict)


def _spec(
    *,
    auth_method: str,
    scopes: tuple[str, ...],
    data_pulled: tuple[str, ...],
    polling_cadence_minutes: int,
    evidence_nodes_produced: tuple[str, ...],
) -> ConnectorSpec:
    return ConnectorSpec(
        auth_method=auth_method,
        scopes=scopes,
        data_pulled=data_pulled,
        polling_cadence_minutes=polling_cadence_minutes,
        evidence_nodes_produced=evidence_nodes_produced,
    )


def _sailpoint_api_variant(connector_config: dict[str, Any], secrets: dict[str, Any]) -> str:
    variant = str(
        connector_config.get("api_variant")
        or connector_config.get("variant")
        or connector_config.get("mode")
        or secrets.get("api_variant")
        or ""
    ).strip().lower()
    if variant in {"iiq", "iiq_scim", "identityiq", "identityiq_scim", "scim"}:
        return "iiq_scim"
    return "identitynow_v3"


#: Identity Security Cloud (IdentityNow) v3 lists answer a JSON array. Before HK-00.03.31 the reads were
#: /v3/identities, /v3/access-requests (POST only) and /v3/role-assignments, none of which is a v3 list.
SAILPOINT_SIGNAL_MAPPINGS_IDN: tuple[SignalMapping, ...] = (
    SignalMapping(
        signal_key="identities",
        signal_type="identity.sailpoint.identities",
        control_id="CTRL-AI-IAM-001",
        severity="high",
        evidence_signal_type="connector.sailpoint.identities",
        drift_title="SailPoint identity drift",
        endpoint="/v3/public-identities?limit=250&offset=0",
        list_key="items",
        paging="limit_offset",
        max_records=INVENTORY_MAX_RECORDS,
        permission="the scope idn:public-identity:read (or sp:scopes:all) on the personal access token's user",
    ),
    SignalMapping(
        signal_key="access_requests",
        signal_type="identity.sailpoint.access_requests",
        control_id="CTRL-AI-IAM-001",
        severity="med",
        evidence_signal_type="connector.sailpoint.access_requests",
        drift_title="SailPoint access request anomalies",
        endpoint="/v3/access-request-status?limit=250&offset=0",
        list_key="items",
        paging="limit_offset",
        max_records=INVENTORY_MAX_RECORDS,
        permission="the scope idn:access-request-status:read (or sp:scopes:all)",
    ),
    SignalMapping(
        signal_key="role_assignments",
        signal_type="identity.sailpoint.role_assignments",
        control_id="CTRL-AI-IAM-001",
        severity="high",
        evidence_signal_type="connector.sailpoint.role_assignments",
        drift_title="SailPoint role drift",
        endpoint="/v3/roles?limit=50&offset=0",
        list_key="items",
        paging="limit_offset",
        max_records=INVENTORY_MAX_RECORDS,
        permission="the scope idn:role-unchecked:read (or sp:scopes:all)",
    ),
)


SAILPOINT_SIGNAL_MAPPINGS_IIQ_SCIM: tuple[SignalMapping, ...] = (
    SignalMapping(
        signal_key="identities",
        signal_type="identity.sailpoint.identities",
        control_id="CTRL-AI-IAM-001",
        severity="high",
        evidence_signal_type="connector.sailpoint.identities",
        drift_title="SailPoint IIQ identities drift",
        endpoint="/Users?startIndex=1&count=100",
        list_key="Resources",
        paging="scim",
        max_records=INVENTORY_MAX_RECORDS,
    ),
    SignalMapping(
        signal_key="roles",
        signal_type="identity.sailpoint.roles",
        control_id="CTRL-AI-IAM-001",
        severity="high",
        evidence_signal_type="connector.sailpoint.roles",
        drift_title="SailPoint IIQ role drift",
        endpoint="/Roles?startIndex=1&count=100",
        list_key="Resources",
        paging="scim",
        max_records=INVENTORY_MAX_RECORDS,
    ),
    SignalMapping(
        signal_key="entitlements",
        signal_type="identity.sailpoint.entitlements",
        control_id="CTRL-DLP-001",
        severity="high",
        evidence_signal_type="connector.sailpoint.entitlements",
        drift_title="SailPoint IIQ entitlement drift",
        endpoint="/Entitlements?startIndex=1&count=100",
        list_key="Resources",
        paging="scim",
        max_records=INVENTORY_MAX_RECORDS,
    ),
    SignalMapping(
        signal_key="accounts",
        signal_type="identity.sailpoint.accounts",
        control_id="CTRL-AI-IAM-001",
        severity="med",
        evidence_signal_type="connector.sailpoint.accounts",
        drift_title="SailPoint IIQ account posture drift",
        endpoint="/Accounts?startIndex=1&count=100",
        list_key="Resources",
        paging="scim",
        max_records=INVENTORY_MAX_RECORDS,
    ),
    SignalMapping(
        signal_key="events",
        signal_type="identity.sailpoint.events",
        control_id="CTRL-TOOL-001",
        severity="med",
        evidence_signal_type="connector.sailpoint.events",
        drift_title="SailPoint IIQ task/event anomalies",
        endpoint="/TaskResults?startIndex=1&count=100",
        list_key="Resources",
        paging="scim",
        max_records=INVENTORY_MAX_RECORDS,
    ),
)


def _sailpoint_signal_mappings(connector_config: dict[str, Any], secrets: dict[str, Any]) -> tuple[SignalMapping, ...]:
    variant = _sailpoint_api_variant(connector_config, secrets)
    if variant == "iiq_scim":
        return SAILPOINT_SIGNAL_MAPPINGS_IIQ_SCIM
    return SAILPOINT_SIGNAL_MAPPINGS_IDN


PROVIDERS: dict[str, ProviderDefinition] = {
    "entra_id": ProviderDefinition(
        key="entra_id",
        display_name="Microsoft Entra ID",
        category="identity",
        # Only reads an app-only (client credentials) token can make. Before HK-00.03.31 each read asked for 5 records
        # and the AI reads used contains() on sign-ins, which Graph refuses (400).
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("AuditLog.Read.All", "Directory.Read.All", "Application.Read.All"),
            data_pulled=("Sign-ins", "Directory audits", "Provisioning events", "AI apps among enterprise applications", "Delegated OAuth grants"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.entra.signin_risk", "connector.entra.directory_audit", "connector.entra.provisioning", "connector.entra.ai_apps", "connector.entra.oauth_grants"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="signins",
                signal_type="identity.entra.signin_risk",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.entra.signin_risk",
                drift_title="Entra risky sign-in activity",
                endpoint="/auditLogs/signIns?$top=1000&$filter=createdDateTime ge {{since_iso}} and createdDateTime le {{until_iso}}",
                cursor_field="createdDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                permission="the Microsoft Graph application permissions AuditLog.Read.All and Directory.Read.All (sign-in logs also need a Microsoft Entra ID P1 or P2 licence)",
            ),
            SignalMapping(
                signal_key="directory_audit",
                signal_type="identity.entra.directory_audit",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.entra.directory_audit",
                drift_title="Entra directory audit drift",
                endpoint="/auditLogs/directoryAudits?$top=500&$filter=activityDateTime ge {{since_iso}} and activityDateTime le {{until_iso}}",
                cursor_field="activityDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                permission="the Microsoft Graph application permission AuditLog.Read.All",
            ),
            SignalMapping(
                signal_key="provisioning",
                signal_type="identity.entra.provisioning",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.entra.provisioning",
                drift_title="Entra provisioning anomalies",
                endpoint="/auditLogs/provisioning?$top=100&$filter=activityDateTime gt {{since_iso}} and activityDateTime lt {{until_iso}}",
                cursor_field="activityDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                permission="the Microsoft Graph application permission AuditLog.Read.All",
            ),
            SignalMapping(
                signal_key="ai_apps",
                signal_type="identity.entra.ai_apps",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.entra.ai_apps",
                drift_title="AI applications in Entra drift",
                endpoint="/servicePrincipals?$top=999&$select=id,appId,displayName,publisherName,appOwnerOrganizationId,servicePrincipalType,createdDateTime,accountEnabled,tags",
                list_key="value",
                match_any=("copilot", "openai", "chatgpt", "claude", "anthropic", "gemini", "perplexity", "mistral", "midjourney", "hugging face", "cohere", "deepseek", "grok", "otter.ai", "jasper", "writer.com", "notion ai", "github copilot", "cursor", "poe"),
                match_fields=("displayName", "publisherName", "appDisplayName"),
                max_records=5000,
                permission="the Microsoft Graph application permission Application.Read.All",
            ),
            SignalMapping(
                signal_key="oauth_grants",
                signal_type="identity.entra.oauth_grants",
                control_id="CTRL-RAG-001",
                severity="med",
                evidence_signal_type="connector.entra.oauth_grants",
                drift_title="Entra delegated OAuth grant drift",
                endpoint="/oauth2PermissionGrants?$top=999",
                list_key="value",
                permission="the Microsoft Graph application permission Directory.Read.All",
            ),
        ),
    ),
    "sailpoint": ProviderDefinition(
        key="sailpoint",
        display_name="SailPoint",
        category="identity",
        supports_live_pull=True,
        base_url=None,
        auth_mode="sailpoint_client_credentials",
        host_suffixes=("identitynow.com", "identitynow-demo.com"),
        connector_spec=_spec(
            auth_method="IdentityNow OAuth2 client credentials OR IdentityIQ SCIM basic/api-key",
            scopes=("sp:scopes:all", "IdentityIQ SCIM role-based access"),
            data_pulled=("Identities", "Roles", "Events", "Entitlements", "Accounts"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=(
                "connector.sailpoint.identities",
                "connector.sailpoint.roles",
                "connector.sailpoint.events",
                "connector.sailpoint.entitlements",
                "connector.sailpoint.accounts",
            ),
        ),
        signal_mappings=(
            *SAILPOINT_SIGNAL_MAPPINGS_IDN,
            *tuple(row for row in SAILPOINT_SIGNAL_MAPPINGS_IIQ_SCIM if row.signal_key != "identities"),
        ),
    ),
    "aws": ProviderDefinition(
        key="aws",
        display_name="AWS",
        category="cloud",
        # Signed with SigV4 by app/services/aws_connector_service.py: the image never had boto3, so before
        # HK-00.03.31 every AWS pull ended with 'boto3 is not installed'.
        supports_live_pull=True,
        base_url=None,
        auth_mode="aws_sdk",
        host_suffixes=("amazonaws.com",),
        connector_spec=_spec(
            auth_method="AWS access key (IAM user or role session), requests signed with Signature Version 4",
            scopes=("cloudtrail:LookupEvents", "iam:ListRoles", "bedrock:GetModelInvocationLoggingConfiguration", "bedrock:ListGuardrails"),
            data_pulled=("CloudTrail management events", "Amazon Bedrock activity (CloudTrail)", "IAM roles", "Bedrock invocation logging", "Bedrock guardrails"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.aws.cloudtrail", "connector.aws.bedrock_events", "connector.aws.iam", "connector.aws.bedrock_logging", "connector.aws.bedrock_guardrails"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="cloudtrail_events",
                signal_type="cloud.aws.cloudtrail.anomaly",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.aws.cloudtrail",
                drift_title="AWS CloudTrail anomaly detected",
                endpoint="cloudtrail.lookup_events",
                permission="the IAM permission cloudtrail:LookupEvents",
            ),
            SignalMapping(
                signal_key="bedrock_events",
                signal_type="cloud.aws.bedrock.activity",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.aws.bedrock_events",
                drift_title="Amazon Bedrock activity drift",
                endpoint="cloudtrail.lookup_events?EventSource=bedrock.amazonaws.com",
                permission="the IAM permission cloudtrail:LookupEvents",
            ),
            SignalMapping(
                signal_key="iam_roles",
                signal_type="cloud.aws.iam.role_exposure",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.aws.iam",
                drift_title="AWS IAM privilege drift",
                endpoint="iam.list_roles",
                permission="the IAM permission iam:ListRoles",
            ),
            SignalMapping(
                signal_key="bedrock_logging",
                signal_type="cloud.aws.bedrock.invocation_logging",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.aws.bedrock_logging",
                drift_title="Amazon Bedrock invocation logging drift",
                endpoint="bedrock.get_model_invocation_logging_configuration",
                permission="the IAM permission bedrock:GetModelInvocationLoggingConfiguration",
            ),
            SignalMapping(
                signal_key="bedrock_guardrails",
                signal_type="cloud.aws.bedrock.guardrails",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.aws.bedrock_guardrails",
                drift_title="Amazon Bedrock guardrail drift",
                endpoint="bedrock.list_guardrails",
                permission="the IAM permission bedrock:ListGuardrails",
            ),
        ),
    ),
    "microsoft_365": ProviderDefinition(
        key="microsoft_365",
        display_name="Microsoft 365 / SharePoint",
        category="collaboration",
        # Purview audit (Copilot interactions, AI app activity) is read with the Audit Log Query API: see
        # _pull_purview_audit. The old exchange_activity read was provisioning logs under another name and is gone.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("AuditLog.Read.All", "Directory.Read.All", "Sites.Read.All", "AuditLogsQuery.Read.All"),
            data_pulled=("SharePoint sites", "Directory audit logs", "Sign-ins to AI apps (Copilot, ChatGPT, Claude, Gemini…)", "Purview audit: Copilot and AI app interactions"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.m365.sharepoint.activity", "connector.m365.audit.unified", "connector.m365.ai_usage", "connector.m365.purview_audit"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="sharepoint_activity",
                signal_type="saas.microsoft365.sharepoint.activity",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.m365.sharepoint.activity",
                drift_title="SharePoint activity drift",
                endpoint="/sites?search=*&$top=200",
                list_key="value",
                permission="the Microsoft Graph application permission Sites.Read.All",
            ),
            SignalMapping(
                signal_key="unified_audit",
                signal_type="saas.microsoft365.audit.unified",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.m365.audit.unified",
                drift_title="Microsoft 365 unified audit drift",
                endpoint="/auditLogs/directoryAudits?$top=500&$filter=activityDateTime ge {{since_iso}} and activityDateTime le {{until_iso}}",
                cursor_field="activityDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                permission="the Microsoft Graph application permission AuditLog.Read.All",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.microsoft365.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.m365.ai_usage",
                drift_title="Microsoft 365 AI/Copilot usage drift",
                endpoint="/auditLogs/signIns?$top=1000&$filter=createdDateTime ge {{since_iso}} and createdDateTime le {{until_iso}}",
                cursor_field="createdDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                match_any=("copilot", "openai", "chatgpt", "claude", "anthropic", "gemini", "perplexity", "mistral", "midjourney", "hugging face", "cohere", "deepseek", "grok", "otter.ai", "jasper", "writer.com", "notion ai", "github copilot", "cursor", "poe"),
                match_fields=("appDisplayName", "resourceDisplayName"),
                permission="the Microsoft Graph application permissions AuditLog.Read.All and Directory.Read.All (sign-in logs also need a Microsoft Entra ID P1 or P2 licence)",
            ),
            SignalMapping(
                signal_key="purview_audit",
                signal_type="saas.microsoft365.purview_audit",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.m365.purview_audit",
                drift_title="Microsoft 365 Copilot and AI app interaction drift (Purview audit)",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (and auditing turned on in Microsoft Purview)",
            ),
        ),
    ),
    "outlook": ProviderDefinition(
        key="outlook",
        display_name="Outlook / Exchange Online",
        category="collaboration",
        # HK-00.03.74: Exchange's own audit records through Purview (Graph Audit Log Query API), one query per read
        # (PURVIEW_READS). Before, these were Entra sign-in and directory logs under Outlook's name.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("AuditLogsQuery.Read.All",),
            data_pulled=("Mail sent as or on behalf of others (Exchange mailbox audit)", "Inbox rules, forwarding and transport rules", "Copilot interactions in Outlook"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.outlook.mail_activity", "connector.outlook.mailbox_rules", "connector.outlook.ai_usage"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="mail_activity",
                signal_type="saas.outlook.mail_activity",
                control_id="CTRL-DLP-001",
                severity="med",
                evidence_signal_type="connector.outlook.mail_activity",
                drift_title="Outlook delegated and send-as mail drift",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="mailbox_rules",
                signal_type="saas.outlook.mailbox_rules",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.outlook.mailbox_rules",
                drift_title="Outlook inbox rule and forwarding changes",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.outlook.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.outlook.ai_usage",
                drift_title="Copilot use in Outlook",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
        ),
    ),
    "teams": ProviderDefinition(
        key="teams",
        display_name="Microsoft Teams",
        category="collaboration",
        # GET /chats cannot be called with an app-only token (Microsoft answers 403 for every tenant), so the pull
        # reads the organisation's own Teams apps and bots and the teams themselves.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("Team.ReadBasic.All", "AppCatalog.Read.All", "AuditLog.Read.All", "Directory.Read.All"),
            data_pulled=("Teams inventory", "Custom and bot apps in the Teams app catalog", "Sign-ins to AI apps"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.teams.chat_messages", "connector.teams.channel_messages", "connector.teams.ai_usage"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="teams_apps",
                signal_type="saas.teams.apps",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.teams.apps",
                drift_title="Teams app catalog drift (custom apps and bots)",
                endpoint="/appCatalogs/teamsApps?$filter=distributionMethod eq 'organization'&$expand=appDefinitions($select=id,displayName,publishingState,createdBy,lastModifiedDateTime)",
                list_key="value",
                permission="the Microsoft Graph application permission AppCatalog.Read.All",
            ),
            SignalMapping(
                signal_key="teams_inventory",
                signal_type="saas.teams.inventory",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.teams.inventory",
                drift_title="Teams inventory drift",
                endpoint="/teams?$top=100",
                list_key="value",
                permission="the Microsoft Graph application permission Team.ReadBasic.All",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.teams.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.teams.ai_usage",
                drift_title="Teams AI usage drift",
                endpoint="/auditLogs/signIns?$top=1000&$filter=createdDateTime ge {{since_iso}} and createdDateTime le {{until_iso}}",
                cursor_field="createdDateTime",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                max_records=GRAPH_LOG_MAX_RECORDS,
                list_key="value",
                match_any=("copilot", "openai", "chatgpt", "claude", "anthropic", "gemini", "perplexity", "mistral", "midjourney", "hugging face", "cohere", "deepseek", "grok", "otter.ai", "jasper", "writer.com", "notion ai", "github copilot", "cursor", "poe"),
                match_fields=("appDisplayName", "resourceDisplayName"),
                permission="the Microsoft Graph application permissions AuditLog.Read.All and Directory.Read.All (sign-in logs also need a Microsoft Entra ID P1 or P2 licence)",
            ),
        ),
    ),
    "onedrive_sharepoint": ProviderDefinition(
        key="onedrive_sharepoint",
        display_name="OneDrive / SharePoint",
        category="storage",
        # Only endpoints an app-only (client credentials) token can call: the old pull used /me/drive, which it cannot.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("Sites.Read.All", "Directory.Read.All"),
            data_pulled=("SharePoint site inventory", "Delegated OAuth grants to apps (AI apps reading files)"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.sharepoint.site_inventory", "connector.m365.delegated_grants"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="sharepoint_site_inventory",
                signal_type="saas.sharepoint.site_inventory",
                control_id="CTRL-DLP-001",
                severity="low",
                evidence_signal_type="connector.sharepoint.site_inventory",
                drift_title="SharePoint site inventory drift",
                endpoint="/sites?search=*&$top=200",
                list_key="value",
                permission="the Microsoft Graph application permission Sites.Read.All",
            ),
            SignalMapping(
                signal_key="m365_delegated_grants",  # gitleaks:allow - a signal name, not a key
                signal_type="saas.microsoft365.delegated_grants",
                control_id="CTRL-RAG-001",
                severity="med",
                evidence_signal_type="connector.m365.delegated_grants",
                drift_title="Microsoft 365 delegated grant drift",
                endpoint="/oauth2PermissionGrants?$top=999",
                list_key="value",
                permission="the Microsoft Graph application permission Directory.Read.All",
            ),
        ),
    ),
    "office_apps": ProviderDefinition(
        key="office_apps",
        display_name="Office Apps (Word/Excel/PowerPoint)",
        category="productivity",
        # HK-00.03.74: Copilot interactions in the Office apps, document sharing and label changes, and DLP matches,
        # from Purview audit (Graph Audit Log Query API). Before, these were Entra sign-in, directory and provisioning
        # logs under the Office apps' name.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("AuditLogsQuery.Read.All",),
            data_pulled=("Copilot interactions in Word, Excel, PowerPoint, OneNote and Loop", "Office documents shared, downloaded or relabelled", "Data loss prevention rule matches"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.office_apps.copilot_usage", "connector.office_apps.document_activity", "connector.office_apps.sensitive_content_signal"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="copilot_usage",
                signal_type="saas.office_apps.copilot_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.office_apps.copilot_usage",
                drift_title="Copilot use in the Office apps",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="document_activity",
                signal_type="saas.office_apps.document_activity",
                control_id="CTRL-DLP-001",
                severity="med",
                evidence_signal_type="connector.office_apps.document_activity",
                drift_title="Office document sharing and label changes",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="sensitive_content",
                signal_type="saas.office_apps.sensitive_content",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.office_apps.sensitive_content_signal",
                drift_title="Data loss prevention matches in Office documents",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
        ),
    ),
    "microsoft_defender": ProviderDefinition(
        key="microsoft_defender",
        display_name="Microsoft Defender",
        category="security",
        supports_live_pull=True,
        # Microsoft Graph security API: alerts_v2 and incidents (Defender XDR: Endpoint, Office 365, Identity, Cloud
        # Apps…). Before HK-00.03.30 this read the legacy /security/alerts (retired by Microsoft in 2026) under a
        # base address the console then overwrote with plain /v1.0, so every read answered 400 or 404.
        # Beside Graph, the same app registration reads Microsoft Defender for Endpoint (WindowsDefenderATP): devices,
        # AI applications installed on them, those applications' vulnerabilities, endpoint alerts and, when granted,
        # one advanced hunting query for AI domains (app/services/defender_endpoint_service.py).
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph security API and Microsoft Defender for Endpoint API)",
            scopes=("SecurityAlert.Read.All", "SecurityIncident.Read.All"),
            data_pulled=(
                "Defender XDR alerts (alerts_v2)",
                "Defender XDR incidents",
                "Defender risk telemetry",
                "Defender for Endpoint devices",
                "AI applications installed on endpoints (software inventory, browser extensions)",
                "Vulnerabilities in those AI applications",
                "Defender for Endpoint alerts (incremental)",
                "AI domains reached from endpoints (advanced hunting, optional)",
            ),
            polling_cadence_minutes=15,
            evidence_nodes_produced=(
                "connector.microsoft_defender.alerts",
                "connector.microsoft_defender.incidents",
                "connector.microsoft_defender.ai_risk_signal",
                "connector.microsoft_defender.endpoint_ai_apps",
                "connector.microsoft_defender.endpoint_vulnerabilities",
                "connector.microsoft_defender.endpoint_alerts",
                "connector.microsoft_defender.endpoint_ai_traffic",
            ),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="alerts",
                signal_type="security.microsoft_defender.alerts",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.alerts",
                drift_title="Microsoft Defender alert drift",
                # Incremental (HK-00.03.71): only alerts updated since the last pull. alerts_v2 has no $orderby, so a
                # read that reaches the cap is split in half and read again (cursor_order "none").
                endpoint=DEFENDER_GRAPH_ALERTS_ENDPOINT,
                list_key="value",
                permission="the Microsoft Graph application permission SecurityAlert.Read.All",
                max_records=DEFENDER_GRAPH_MAX_RECORDS,
                cursor_field="lastUpdateDateTime",
                cursor_order="none",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
            ),
            SignalMapping(
                signal_key="incidents",
                signal_type="security.microsoft_defender.incidents",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.incidents",
                drift_title="Microsoft Defender incident drift",
                endpoint="/security/incidents?$top=50&$filter=lastUpdateDateTime ge {{since_iso}} and lastUpdateDateTime le {{until_iso}}",
                list_key="value",
                permission="the Microsoft Graph application permission SecurityIncident.Read.All",
                max_records=DEFENDER_GRAPH_MAX_RECORDS,
                cursor_field="lastUpdateDateTime",
                cursor_order="none",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
            ),
            SignalMapping(
                signal_key="ai_risk_signal",
                signal_type="security.microsoft_defender.ai_risk_signal",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.ai_risk_signal",
                drift_title="Microsoft Defender AI risk signal",
                # The same read as "alerts" (asked once), keeping only the alerts about AI: before HK-00.03.71 every
                # Defender alert was raised as an AI risk signal.
                endpoint=DEFENDER_GRAPH_ALERTS_ENDPOINT,
                list_key="value",
                permission="the Microsoft Graph application permission SecurityAlert.Read.All",
                max_records=DEFENDER_GRAPH_MAX_RECORDS,
                cursor_field="lastUpdateDateTime",
                cursor_order="none",
                cursor_overlap=GRAPH_LOG_OVERLAP_SECONDS,
                match_any=DEFENDER_AI_ALERT_WORDS,
                match_fields=("title", "description", "category", "threatDisplayName", "threatFamilyName"),
                match_whole_words=True,
            ),
            SignalMapping(
                signal_key="endpoint_ai_apps",
                signal_type="security.microsoft_defender.endpoint_ai_apps",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.endpoint_ai_apps",
                drift_title="AI applications installed on endpoints (Defender for Endpoint)",
                endpoint="",
                permission="Software.Read.All (WindowsDefenderATP application permission, admin consent)",
                source="mde",
            ),
            SignalMapping(
                signal_key="endpoint_vulnerabilities",
                signal_type="security.microsoft_defender.endpoint_vulnerabilities",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.endpoint_vulnerabilities",
                drift_title="Vulnerable AI applications on endpoints (Defender for Endpoint)",
                endpoint="",
                permission="Vulnerability.Read.All (WindowsDefenderATP application permission, admin consent)",
                source="mde",
            ),
            SignalMapping(
                signal_key="endpoint_alerts",
                signal_type="security.microsoft_defender.endpoint_alerts",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.microsoft_defender.endpoint_alerts",
                drift_title="Defender for Endpoint alerts",
                endpoint="",
                permission="Alert.Read.All (WindowsDefenderATP application permission, admin consent)",
                source="mde",
            ),
            SignalMapping(
                signal_key="endpoint_ai_traffic",
                signal_type="security.microsoft_defender.endpoint_ai_traffic",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.microsoft_defender.endpoint_ai_traffic",
                drift_title="AI domains reached from endpoints (Defender advanced hunting)",
                endpoint="",
                permission="AdvancedQuery.Read.All (WindowsDefenderATP application permission, admin consent)",
                source="mde",
            ),
        ),
    ),
    "azure_openai": ProviderDefinition(
        key="azure_openai",
        display_name="Azure OpenAI Service",
        category="ai_platform",
        # Deployments are listed by Azure Resource Manager; the data-plane /openai/deployments read of HK-00.03.30 was
        # retired by Microsoft, and it was sent the key as a Bearer token, which Azure OpenAI refuses (it takes api-key).
        supports_live_pull=True,
        base_url="https://management.azure.com",
        auth_mode="azure_arm",
        extra_origins=("https://login.microsoftonline.com",),
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Entra app registration) to Azure Resource Manager, Reader on the subscription",
            scopes=("Reader (Azure RBAC) on the subscription",),
            data_pulled=("Azure OpenAI and AI Services accounts", "Model deployments per account", "Content filter (RAI) policies per account"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.azure_openai.api_usage", "connector.azure_openai.prompt_activity", "connector.azure_openai.gateway_routing"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="api_usage",
                signal_type="ai.azure_openai.api_usage",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.azure_openai.api_usage",
                drift_title="Azure OpenAI account inventory drift",
                endpoint="/subscriptions/{{subscription_id}}/providers/Microsoft.CognitiveServices/accounts?api-version=2024-10-01",
                list_key="value",
                match_any=("openai", "aiservices"),
                match_fields=("kind",),
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
            SignalMapping(
                signal_key="prompt_activity",
                signal_type="ai.azure_openai.prompt_activity",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.azure_openai.prompt_activity",
                drift_title="Azure OpenAI model deployment drift",
                endpoint="{{parent_id}}/deployments?api-version=2024-10-01",
                list_key="value",
                per_parent="api_usage",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
            SignalMapping(
                signal_key="gateway_routing",
                signal_type="ai.azure_openai.gateway_routing",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.azure_openai.gateway_routing",
                drift_title="Azure OpenAI content filter policy drift",
                endpoint="{{parent_id}}/raiPolicies?api-version=2024-10-01",
                list_key="value",
                per_parent="api_usage",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
        ),
    ),
    "microsoft_foundry": ProviderDefinition(
        key="microsoft_foundry",
        display_name="Microsoft Azure AI Foundry",
        category="ai_platform",
        # Foundry resources, projects and deployments through Azure Resource Manager. Agents live in each project's
        # own data plane (https://<resource>.services.ai.azure.com) and are not read yet.
        supports_live_pull=True,
        base_url="https://management.azure.com",
        auth_mode="azure_arm",
        extra_origins=("https://login.microsoftonline.com",),
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Entra app registration) to Azure Resource Manager, Reader on the subscription",
            scopes=("Reader (Azure RBAC) on the subscription",),
            data_pulled=("Foundry (AI Services) resources", "Foundry projects", "Model deployments"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.microsoft_foundry.accounts", "connector.microsoft_foundry.projects", "connector.microsoft_foundry.deployments"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="accounts",
                signal_type="ai.microsoft_foundry.accounts",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.microsoft_foundry.accounts",
                drift_title="Microsoft Foundry resource inventory drift",
                endpoint="/subscriptions/{{subscription_id}}/providers/Microsoft.CognitiveServices/accounts?api-version=2024-10-01",
                list_key="value",
                match_any=("aiservices",),
                match_fields=("kind",),
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
            SignalMapping(
                signal_key="projects",
                signal_type="ai.microsoft_foundry.projects",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.microsoft_foundry.projects",
                drift_title="Microsoft Foundry project inventory drift",
                endpoint="{{parent_id}}/projects?api-version=2025-06-01",
                list_key="value",
                per_parent="accounts",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
            SignalMapping(
                signal_key="deployments",
                signal_type="ai.microsoft_foundry.deployments",
                control_id="CTRL-TOOL-001",
                severity="med",
                evidence_signal_type="connector.microsoft_foundry.deployments",
                drift_title="Microsoft Foundry model deployment drift",
                endpoint="{{parent_id}}/deployments?api-version=2024-10-01",
                list_key="value",
                per_parent="accounts",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Azure role Reader on the subscription (Subscription → Access control (IAM) → Add role assignment → Reader → your app registration)",
            ),
        ),
    ),
    "power_platform": ProviderDefinition(
        key="power_platform",
        display_name="Power Platform (Power Apps / Power Automate)",
        category="productivity",
        # HK-00.03.74: Power Apps and Power Automate activity and Copilot interactions in Copilot Studio agents, from
        # Purview audit (Graph Audit Log Query API). Before, these were Entra sign-in and directory logs under Power
        # Platform's name.
        supports_live_pull=True,
        base_url="https://graph.microsoft.com/v1.0",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Microsoft Graph, customer app registration)",
            scopes=("AuditLogsQuery.Read.All",),
            data_pulled=("Power Apps activity (apps created, launched, shared, deleted)", "Power Automate flows created, edited, shared or deleted", "Copilot interactions in Copilot Studio agents, Power Apps and Power Automate"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.power_platform.usage", "connector.power_platform.flow_activity", "connector.power_platform.ai_workflow_risk"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="usage",
                signal_type="saas.power_platform.usage",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.power_platform.usage",
                drift_title="Power Apps activity",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="flow_activity",
                signal_type="saas.power_platform.flow_activity",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.power_platform.flow_activity",
                drift_title="Power Automate flow changes",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
            SignalMapping(
                signal_key="ai_workflow_risk",
                signal_type="saas.power_platform.ai_workflow_risk",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.power_platform.ai_workflow_risk",
                drift_title="Copilot use in Copilot Studio and Power Platform",
                endpoint="custom:purview_audit",
                permission="the Microsoft Graph application permission AuditLogsQuery.Read.All (Microsoft Purview auditing must be on, as it is by default)",
            ),
        ),
    ),
    "google_workspace": ProviderDefinition(
        key="google_workspace",
        display_name="Google Workspace / Drive",
        category="collaboration",
        # Before HK-00.03.31 the form took a pasted access token, which Google expires after an hour; the gmail report
        # is not an Admin SDK Reports application.
        supports_live_pull=True,
        base_url="https://admin.googleapis.com",
        auth_mode="google_service_account",
        # www.googleapis.com: the Google Meet / Calendar controls (HK-00.03.74), with the same service account.
        extra_origins=("https://oauth2.googleapis.com", "https://www.googleapis.com"),
        connector_spec=_spec(
            auth_method="Service account with domain-wide delegation, acting as a Workspace admin (Admin SDK Reports API)",
            scopes=("https://www.googleapis.com/auth/admin.reports.audit.readonly",),
            data_pulled=("Admin console activity", "Drive activity", "Login activity", "Google Meet activity", "Gemini in Workspace usage", "Third-party app (OAuth) grants"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.gworkspace.admin_activity", "connector.gworkspace.drive_activity", "connector.gworkspace.login_activity", "connector.gworkspace.meet_activity", "connector.gworkspace.ai_usage", "connector.gworkspace.oauth_tokens"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="admin_activity",
                signal_type="saas.google_workspace.admin_activity",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.gworkspace.admin_activity",
                drift_title="Google Workspace admin activity drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/admin?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                signal_key="drive_activity",
                signal_type="saas.google_workspace.drive_activity",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.gworkspace.drive_activity",
                drift_title="Google Drive sharing drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/drive?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                signal_key="login_activity",
                signal_type="saas.google_workspace.login_activity",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.gworkspace.login_activity",
                drift_title="Google login anomaly drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/login?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                # HK-00.03.74: Google Meet's own activity (who joined which meeting, from which device and how, external
                # participants and AI notetaker bots among them), from the Reports API's meet application.
                signal_key="meet_activity",
                signal_type="saas.google_workspace.meet_activity",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.gworkspace.meet_activity",
                drift_title="Google Meet participation drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/meet?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.google_workspace.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.gworkspace.ai_usage",
                drift_title="Google Workspace AI usage drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/gemini_in_workspace_apps?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                signal_key="notebooklm_usage",
                signal_type="saas.google_workspace.notebooklm_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.gworkspace.notebooklm_usage",
                drift_title="NotebookLM usage drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/gemini_notebook?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
            SignalMapping(
                signal_key="oauth_tokens",
                signal_type="saas.google_workspace.oauth_tokens",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.gworkspace.oauth_tokens",
                drift_title="Google Workspace third-party app grant drift",
                endpoint="/admin/reports/v1/activity/users/all/applications/token?maxResults=1000&startTime={{since_iso}}&endTime={{until_iso}}",
                cursor_field="id.time",
                list_key="items",
                paging="google",
                max_records=EVENT_MAX_RECORDS,
                permission="the scope https://www.googleapis.com/auth/admin.reports.audit.readonly in Domain-wide delegation for the service account's client ID, and an admin user to act as who holds the Reports privilege",
            ),
        ),
    ),
    "slack": ProviderDefinition(
        key="slack",
        display_name="Slack",
        category="collaboration",
        # search.messages (the read before HK-00.03.31) needs a person's user token and searches message text; a bot
        # token is refused (not_allowed_token_type). The Audit Logs API is Slack's organization-wide, app-friendly read.
        supports_live_pull=True,
        base_url="https://api.slack.com/audit/v1",
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="Audit Logs API: Enterprise organization Owner's user token (xoxp-…) with auditlogs:read",
            scopes=("auditlogs:read",),
            data_pulled=("Audit log of the Enterprise organization", "App and bot installs, approvals and scope changes", "AI apps and bots in the audit log"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.slack.audit.events", "connector.slack.messages.search", "connector.slack.ai_usage"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="audit_events",
                signal_type="saas.slack.audit_events",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.slack.audit.events",
                drift_title="Slack audit activity drift",
                endpoint="/logs?limit=1000&oldest={{since_unix}}&latest={{until_unix}}",
                cursor_field="date_create",
                list_key="entries",
                paging="slack",
                max_records=EVENT_MAX_RECORDS,
                permission="a Slack user token (xoxp-…) of the Enterprise organization's Owner, from an app installed on the organization (not a workspace) with the scope auditlogs:read",
                needs="Slack Enterprise (Enterprise Grid); Pro and Business+ plans have no Audit Logs API",
            ),
            SignalMapping(
                signal_key="message_search",
                signal_type="saas.slack.message_search",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.slack.messages.search",
                drift_title="Slack app and integration changes",
                endpoint="/logs?limit=1000&oldest={{since_unix}}&latest={{until_unix}}",
                cursor_field="date_create",
                list_key="entries",
                paging="slack",
                max_records=EVENT_MAX_RECORDS,
                match_any=("app_", "bot_", "integration", "oauth", "workflow"),
                match_fields=("action",),
                permission="a Slack user token (xoxp-…) of the Enterprise organization's Owner, from an app installed on the organization (not a workspace) with the scope auditlogs:read",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.slack.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.slack.ai_usage",
                drift_title="Slack AI usage drift",
                endpoint="/logs?limit=1000&oldest={{since_unix}}&latest={{until_unix}}",
                cursor_field="date_create",
                list_key="entries",
                paging="slack",
                max_records=EVENT_MAX_RECORDS,
                match_any=("copilot", "openai", "chatgpt", "claude", "anthropic", "gemini", "perplexity", "mistral", "midjourney", "hugging face", "cohere", "deepseek", "grok", "otter.ai", "jasper", "writer.com", "notion ai", "github copilot", "cursor", "poe"),
                permission="a Slack user token (xoxp-…) of the Enterprise organization's Owner, from an app installed on the organization (not a workspace) with the scope auditlogs:read",
            ),
        ),
    ),
    "gmail": ProviderDefinition(
        key="gmail",
        display_name="Gmail",
        category="collaboration",
        # users/me is the mailbox the service account acts as (config mailbox); a pasted access token still works.
        supports_live_pull=True,
        base_url="https://gmail.googleapis.com/gmail/v1/users/me",
        auth_mode="google_service_account",
        extra_origins=("https://oauth2.googleapis.com",),
        connector_spec=_spec(
            auth_method="Service account with domain-wide delegation, acting as one mailbox (Gmail API, read-only)",
            scopes=("https://www.googleapis.com/auth/gmail.readonly",),
            data_pulled=("Messages of the chosen mailbox (ids and thread ids)", "Labels", "Messages mentioning AI tools"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.gmail.messages.list", "connector.gmail.labels", "connector.gmail.ai_usage"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="messages",
                signal_type="saas.gmail.messages",
                control_id="CTRL-DLP-001",
                severity="med",
                evidence_signal_type="connector.gmail.messages.list",
                drift_title="Gmail message metadata drift",
                endpoint="/messages?maxResults=100&q=after:{{since_unix}} before:{{until_unix}}",
                detail_get="/messages/{{id}}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Date",
                detail_max=GMAIL_MAX_MESSAGES,
                cursor_field="internalDate",
                list_key="messages",
                paging="google",
                max_records=GMAIL_MAX_MESSAGES,
                permission="the scope https://www.googleapis.com/auth/gmail.readonly in Domain-wide delegation for the service account's client ID",
            ),
            SignalMapping(
                signal_key="labels",
                signal_type="saas.gmail.labels",
                control_id="CTRL-TOOL-001",
                severity="low",
                evidence_signal_type="connector.gmail.labels",
                drift_title="Gmail label posture drift",
                endpoint="/labels",
                list_key="labels",
                paging="none",
                permission="the scope https://www.googleapis.com/auth/gmail.readonly in Domain-wide delegation for the service account's client ID",
            ),
            SignalMapping(
                signal_key="ai_usage",
                signal_type="saas.gmail.ai_usage",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.gmail.ai_usage",
                drift_title="Gmail AI usage drift",
                endpoint="/messages?q=(chatgpt OR openai OR claude OR anthropic OR gemini OR copilot OR mistral) after:{{since_unix}} before:{{until_unix}}&maxResults=100",
                detail_get="/messages/{{id}}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Date",
                detail_max=GMAIL_MAX_MESSAGES,
                cursor_field="internalDate",
                list_key="messages",
                paging="google",
                max_records=GMAIL_MAX_MESSAGES,
                permission="the scope https://www.googleapis.com/auth/gmail.readonly in Domain-wide delegation for the service account's client ID",
            ),
        ),
    ),
    "jira": ProviderDefinition(
        key="jira",
        display_name="Jira",
        category="ticketing",
        supports_live_pull=True,
        base_url=None,
        auth_mode="jira_basic",
        host_suffixes=("atlassian.net", "jira.com"),
        connector_spec=_spec(
            auth_method="Basic auth (Atlassian account email + API token) to your Jira Cloud site",
            scopes=("Administer Jira (global permission) for audit records and permission schemes", "Browse projects"),
            data_pulled=("Audit records", "Permission schemes", "Projects"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.jira.audit.records", "connector.jira.permission_schemes", "connector.jira.project_roles"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="audit_records",
                signal_type="ticketing.jira.audit.records",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.jira.audit.records",
                drift_title="Jira audit records drift",
                endpoint="/rest/api/3/auditing/record?limit=1000&from={{since_iso}}&to={{until_iso}}",
                cursor_field="created",
                list_key="records",
                paging="offset",
                max_records=EVENT_MAX_RECORDS,
                permission="the Jira global permission Administer Jira for the account that owns the API token",
            ),
            SignalMapping(
                signal_key="permission_schemes",
                signal_type="ticketing.jira.permission_schemes",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.jira.permission_schemes",
                drift_title="Jira permission scheme drift",
                endpoint="/rest/api/3/permissionscheme",
                list_key="permissionSchemes",
                paging="none",
                permission="the Jira global permission Administer Jira for the account that owns the API token",
            ),
            SignalMapping(
                signal_key="project_roles",
                signal_type="ticketing.jira.project_roles",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.jira.project_roles",
                drift_title="Jira project role drift",
                endpoint="/rest/api/3/project/search?maxResults=100",
                list_key="values",
                paging="start_at",
                max_records=2000,
                permission="the Jira permission Browse projects",
            ),
        ),
    ),
    "openai": ProviderDefinition(
        key="openai",
        display_name="OpenAI",
        category="ai_platform",
        # Usage and cost reads require start_time; before HK-00.03.31 they were asked without it and OpenAI answered 400.
        supports_live_pull=True,
        base_url="https://api.openai.com/v1",
        auth_mode="openai_admin",
        connector_spec=_spec(
            auth_method="OpenAI Admin API key (sk-admin-…)",
            scopes=("Admin API key: usage, costs, audit logs, users, projects (read)",),
            data_pulled=("Completions usage by model and project", "Embeddings usage", "Daily costs", "Audit log", "Users", "Projects"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.openai.usage.completions", "connector.openai.usage.embeddings", "connector.openai.costs.daily", "connector.openai.audit_logs", "connector.openai.users", "connector.openai.projects"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="usage_completions",
                signal_type="ai.openai.usage.completions",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.openai.usage.completions",
                drift_title="OpenAI completion usage drift",
                endpoint="/organization/usage/completions?start_time={{since_unix}}&bucket_width=1d&group_by=model&group_by=project_id&limit=31",
                list_key="data",
                paging="openai_page",
                flatten_key="results",
                id_fields=OPENAI_BUCKET_ID_FIELDS,
                cursor_field="start_time",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                max_records=2000,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these",
            ),
            SignalMapping(
                signal_key="usage_embeddings",
                signal_type="ai.openai.usage.embeddings",
                control_id="CTRL-RAG-001",
                severity="med",
                evidence_signal_type="connector.openai.usage.embeddings",
                drift_title="OpenAI embeddings usage drift",
                endpoint="/organization/usage/embeddings?start_time={{since_unix}}&bucket_width=1d&group_by=model&group_by=project_id&limit=31",
                list_key="data",
                paging="openai_page",
                flatten_key="results",
                id_fields=OPENAI_BUCKET_ID_FIELDS,
                cursor_field="start_time",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                max_records=2000,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these",
            ),
            SignalMapping(
                signal_key="costs",
                signal_type="ai.openai.costs.daily",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.openai.costs.daily",
                drift_title="OpenAI cost anomaly",
                endpoint="/organization/costs?start_time={{since_unix}}&bucket_width=1d&group_by=project_id&limit=31",
                list_key="data",
                paging="openai_page",
                flatten_key="results",
                id_fields=OPENAI_BUCKET_ID_FIELDS,
                cursor_field="start_time",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                max_records=2000,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these",
            ),
            SignalMapping(
                signal_key="audit_logs",
                signal_type="ai.openai.audit_logs",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.openai.audit_logs",
                drift_title="OpenAI audit log drift",
                endpoint="/organization/audit_logs?limit=100&effective_at[gte]={{since_unix}}&effective_at[lte]={{until_unix}}",
                list_key="data",
                paging="after_id",
                cursor_field="effective_at",
                max_records=EVENT_MAX_RECORDS,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these, with audit logging turned on (Settings → Organization → Data controls → Audit logging)",
            ),
            SignalMapping(
                signal_key="users",
                signal_type="ai.openai.users",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.openai.users",
                drift_title="OpenAI organization members drift",
                endpoint="/organization/users?limit=100",
                list_key="data",
                paging="after_id",
                max_records=5000,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these",
            ),
            SignalMapping(
                signal_key="projects",
                signal_type="ai.openai.projects",
                control_id="CTRL-TOOL-001",
                severity="med",
                evidence_signal_type="connector.openai.projects",
                drift_title="OpenAI project inventory drift",
                endpoint="/organization/projects?limit=100",
                list_key="data",
                paging="after_id",
                max_records=1000,
                permission="an OpenAI Admin API key (sk-admin-…) made by an Organization Owner at platform.openai.com → Settings → Organization → Admin keys; a project key (sk-proj-…) cannot read these",
            ),
        ),
    ),
    "anthropic": ProviderDefinition(
        key="anthropic",
        display_name="Anthropic / Claude",
        category="ai_platform",
        # The Admin API lives under /v1/organizations/…; before HK-00.03.31 usage was asked at /organizations/usage,
        # which does not exist (404).
        supports_live_pull=True,
        base_url="https://api.anthropic.com/v1",
        auth_mode="anthropic_key",
        connector_spec=_spec(
            auth_method="Anthropic Admin API key (x-api-key, sk-ant-admin01-…)",
            scopes=("Admin API key (organization admin)",),
            data_pulled=("Messages usage by model, workspace and API key", "Workspaces", "API key inventory", "Organization members", "Costs"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.anthropic.usage", "connector.anthropic.workspace.membership", "connector.anthropic.keys.rotation", "connector.anthropic.users", "connector.anthropic.costs"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="usage",
                signal_type="ai.anthropic.usage",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.anthropic.usage",
                drift_title="Anthropic usage drift",
                endpoint="/organizations/usage_report/messages?starting_at={{since_iso}}&bucket_width=1d&group_by[]=model&group_by[]=workspace_id&group_by[]=api_key_id&limit=31",
                list_key="data",
                paging="openai_page",
                flatten_key="results",
                id_fields=ANTHROPIC_BUCKET_ID_FIELDS,
                cursor_field="starting_at",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                max_records=2000,
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
            SignalMapping(
                signal_key="workspaces",
                signal_type="ai.anthropic.workspaces",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.anthropic.workspaces",
                drift_title="Anthropic workspace drift",
                endpoint="/organizations/workspaces?limit=100",
                list_key="data",
                paging="after_id",
                max_records=1000,
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
            SignalMapping(
                signal_key="workspace_membership",
                signal_type="ai.anthropic.workspace.membership",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.anthropic.workspace.membership",
                drift_title="Anthropic workspace membership drift",
                endpoint="/organizations/workspaces/{{parent_id}}/members?limit=1000",
                list_key="data",
                paging="after_id",
                per_parent="workspaces",
                max_records=10000,
                id_fields=("workspace_id", "user_id"),
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
            SignalMapping(
                signal_key="api_keys",
                signal_type="ai.anthropic.keys.rotation",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.anthropic.keys.rotation",
                drift_title="Anthropic API key hygiene drift",
                endpoint="/organizations/api_keys?limit=100",
                list_key="data",
                paging="after_id",
                max_records=5000,
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
            SignalMapping(
                signal_key="users",
                signal_type="ai.anthropic.users",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.anthropic.users",
                drift_title="Anthropic organization members drift",
                endpoint="/organizations/users?limit=100",
                list_key="data",
                paging="after_id",
                max_records=5000,
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
            SignalMapping(
                signal_key="costs",
                signal_type="ai.anthropic.costs",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.anthropic.costs",
                drift_title="Anthropic cost anomaly",
                endpoint="/organizations/cost_report?starting_at={{since_iso}}&group_by[]=workspace_id&group_by[]=description&limit=31",
                list_key="data",
                paging="openai_page",
                flatten_key="results",
                id_fields=ANTHROPIC_BUCKET_ID_FIELDS,
                cursor_field="starting_at",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                max_records=2000,
                permission="an Anthropic Admin API key (sk-ant-admin01-…) made by an organization admin in Claude Console → Settings → Admin keys; a regular API key or a workspace key cannot read these",
            ),
        ),
    ),
    "gemini": ProviderDefinition(
        key="gemini",
        display_name="Google Gemini",
        category="ai_platform",
        # Tuned models are gone from the Gemini API (Google ended tuning there in 2025), so that read was dropped.
        supports_live_pull=True,
        base_url="https://generativelanguage.googleapis.com/v1beta",
        auth_mode="gemini_api_key",
        connector_spec=_spec(
            auth_method="x-goog-api-key (Gemini API key of the Google Cloud project)",
            scopes=("generativelanguage.models.readonly",),
            data_pulled=("Models the key can use", "Files uploaded with the project's keys"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.gemini.models", "connector.gemini.files"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="models",
                signal_type="ai.gemini.models",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.gemini.models",
                drift_title="Gemini model inventory drift",
                endpoint="/models?pageSize=1000",
                list_key="models",
                paging="google",
            ),
            SignalMapping(
                signal_key="files",
                signal_type="ai.gemini.files",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.gemini.files",
                drift_title="Gemini file handling drift",
                endpoint="/files?pageSize=100",
                list_key="files",
                paging="google",
                max_records=1000,
            ),
        ),
    ),
    "fortinet": ProviderDefinition(
        key="fortinet",
        # HK-00.03.74: the logs are read incrementally. FortiOS answers newest first and has no time filter we can rely
        # on across versions, so each read pages (start/rows) back to where the last one ended (5 minutes of overlap,
        # records de-duplicated by eventtime, logid, device and session) and keeps the window's records.
        display_name="Fortinet",
        category="network_firewall",
        # /api/v2/monitor/log/event does not exist on FortiOS; logs are /api/v2/log/<memory|disk|fortianalyzer>/….
        supports_live_pull=True,
        base_url=None,
        auth_mode="bearer",
        connector_spec=_spec(
            auth_method="FortiGate REST API administrator token (Authorization: Bearer)",
            scopes=("Admin profile: Log & Report read, Firewall read, System read",),
            data_pulled=("System event logs (incremental)", "Application control logs, incl. generative AI apps (incremental)", "Firewall policies"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.fortinet.events", "connector.fortinet.policies", "connector.fortinet.interfaces"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="events",
                signal_type="network.fortinet.events",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.fortinet.events",
                drift_title="Fortinet event drift",
                endpoint="/api/v2/log/{{log_device}}/event/system?rows=500&start=0",
                list_key="results",
                paging="fortios",
                max_records=5000,
                cursor_field="log_time",
                cursor_order="desc",
                cursor_overlap=300,
                window_client_side=True,
                id_fields=FORTIOS_ID_FIELDS,
                permission="a REST API administrator (System → Administrators → Create New → REST API Admin) with an admin profile that can read Log & Report",
            ),
            SignalMapping(
                signal_key="firewall_policies",
                signal_type="network.fortinet.firewall_policies",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.fortinet.policies",
                drift_title="Fortinet firewall policy drift",
                endpoint="/api/v2/cmdb/firewall/policy?vdom={{vdom}}",
                list_key="results",
                paging="none",
                max_records=5000,
                permission="a REST API administrator (System → Administrators → Create New → REST API Admin) with an admin profile that can read Firewall",
            ),
            SignalMapping(
                signal_key="app_control_logs",
                signal_type="network.fortinet.app_control_logs",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.fortinet.app_control_logs",
                drift_title="Fortinet application control log drift",
                endpoint="/api/v2/log/{{log_device}}/app-ctrl?rows=500&start=0",
                list_key="results",
                paging="fortios",
                max_records=5000,
                cursor_field="log_time",
                cursor_order="desc",
                cursor_overlap=300,
                window_client_side=True,
                id_fields=FORTIOS_ID_FIELDS,
                permission="a REST API administrator (System → Administrators → Create New → REST API Admin) with an admin profile that can read Log & Report",
            ),
        ),
    ),
    "netskope": ProviderDefinition(
        key="netskope",
        display_name="Netskope",
        category="network_firewall",
        # The data-export iterator: each pull continues where the last stopped (index hawkai_<type>). The token goes in
        # Netskope-Api-Token, not Authorization: Bearer, and /api/v2/tenant does not exist.
        supports_live_pull=True,
        base_url=None,
        auth_mode="netskope_token",
        host_suffixes=("goskope.com",),
        connector_spec=_spec(
            auth_method="REST API v2 token (Netskope-Api-Token header) at https://<tenant>.goskope.com",
            scopes=("/api/v2/events/dataexport/events/application", "/api/v2/events/dataexport/events/alert", "/api/v2/events/dataexport/events/audit"),
            data_pulled=("Cloud app events (incl. generative AI apps)", "Alerts", "Admin audit events"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.netskope.events", "connector.netskope.alerts", "connector.netskope.tenant"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="events",
                signal_type="network.netskope.events",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.netskope.events",
                drift_title="Netskope cloud app event drift",
                endpoint="/api/v2/events/dataexport/events/application?index={{netskope_index}}&operation={{netskope_operation}}",
                list_key="result",
                paging="netskope",
                max_records=NETSKOPE_MAX_RECORDS,
                permission="a REST API v2 token (Settings → Tools → REST API v2) with Read access to /api/v2/events/dataexport/events/application",
            ),
            SignalMapping(
                signal_key="alerts",
                signal_type="network.netskope.alerts",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.netskope.alerts",
                drift_title="Netskope alert drift",
                endpoint="/api/v2/events/dataexport/events/alert?index={{netskope_index}}&operation={{netskope_operation}}",
                list_key="result",
                paging="netskope",
                max_records=NETSKOPE_MAX_RECORDS,
                permission="a REST API v2 token (Settings → Tools → REST API v2) with Read access to /api/v2/events/dataexport/events/alert",
            ),
            SignalMapping(
                signal_key="tenant",
                signal_type="network.netskope.tenant_posture",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.netskope.tenant",
                drift_title="Netskope admin audit drift",
                endpoint="/api/v2/events/dataexport/events/audit?index={{netskope_index}}&operation={{netskope_operation}}",
                list_key="result",
                paging="netskope",
                max_records=NETSKOPE_MAX_RECORDS,
                permission="a REST API v2 token (Settings → Tools → REST API v2) with Read access to /api/v2/events/dataexport/events/audit",
            ),
        ),
    ),
    "zscaler": ProviderDefinition(
        key="zscaler",
        display_name="Zscaler",
        category="network_firewall",
        # The legacy ZIA API (zsapi.<cloud>.net, obfuscated key + session cookie) is not supported; ZIA audit logs
        # are an asynchronous report and are not read yet.
        supports_live_pull=True,
        base_url="https://api.zsapi.net",
        auth_mode="zscaler_oneapi",
        host_suffixes=("zslogin.net", "zslogin.us", "zsapi.net"),
        connector_spec=_spec(
            auth_method="OneAPI: ZIdentity API client (client credentials) at https://<vanity>.zslogin.net, audience https://api.zscaler.com",
            scopes=("ZIA API role with read access to policies",),
            data_pulled=("URL filtering rules (incl. AI/ML app categories)", "Firewall filtering rules", "Custom URL categories"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.zscaler.audit_logs", "connector.zscaler.firewall_rules", "connector.zscaler.url_categories"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="url_filtering_rules",
                signal_type="network.zscaler.url_filtering_rules",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.zscaler.url_filtering_rules",
                drift_title="Zscaler URL filtering rule drift",
                endpoint="/zia/api/v1/urlFilteringRules",
                paging="none",
                max_records=2000,
                permission="an API client in ZIdentity (Integration → API Clients) with the ZIA API role (read) for URL filtering policy",
            ),
            SignalMapping(
                signal_key="firewall_rules",
                signal_type="network.zscaler.firewall_rules",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.zscaler.firewall_rules",
                drift_title="Zscaler firewall rule drift",
                endpoint="/zia/api/v1/firewallFilteringRules",
                paging="none",
                max_records=2000,
                permission="an API client in ZIdentity (Integration → API Clients) with the ZIA API role (read) for firewall policy",
            ),
            SignalMapping(
                signal_key="url_categories",
                signal_type="network.zscaler.url_categories",
                control_id="CTRL-DLP-001",
                severity="med",
                evidence_signal_type="connector.zscaler.url_categories",
                drift_title="Zscaler URL category drift",
                endpoint="/zia/api/v1/urlCategories?customOnly=true",
                paging="none",
                max_records=2000,
                permission="an API client in ZIdentity (Integration → API Clients) with the ZIA API role (read) for URL categories",
            ),
        ),
    ),
    "checkmarx": ProviderDefinition(
        key="checkmarx",
        display_name="Checkmarx One",
        category="appsec",
        supports_live_pull=True,
        base_url=None,
        auth_mode="checkmarx_one_oauth",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials or API key (refresh token) via Checkmarx One IAM",
            scopes=("manage-results", "manage-projects", "manage-scans"),
            data_pulled=(
                "Scan history and status",
                "Project posture and tags",
                "SAST/SCA/KICS/DAST findings",
                "Results summary and severity counts",
                "Audit trail events",
            ),
            polling_cadence_minutes=15,
            evidence_nodes_produced=(
                "connector.checkmarx.scans",
                "connector.checkmarx.projects",
                "connector.checkmarx.findings",
                "connector.checkmarx.results_summary",
                "connector.checkmarx.audit_trail",
            ),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="scans",
                signal_type="appsec.checkmarx.scans",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.checkmarx.scans",
                drift_title="Checkmarx scan posture drift",
                endpoint="/api/scans?limit=5&sort=-created_at",
                list_key="scans",
            ),
            SignalMapping(
                signal_key="projects",
                signal_type="appsec.checkmarx.projects",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.checkmarx.projects",
                drift_title="Checkmarx project posture drift",
                endpoint="/api/projects?limit=5",
                list_key="projects",
            ),
            SignalMapping(
                signal_key="findings",
                signal_type="appsec.checkmarx.findings",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.checkmarx.findings",
                drift_title="Checkmarx finding drift (SAST/SCA/KICS)",
                endpoint="/api/results?limit=10&severity=CRITICAL,HIGH",
                list_key="results",
            ),
            SignalMapping(
                signal_key="results_summary",
                signal_type="appsec.checkmarx.results_summary",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.checkmarx.results_summary",
                drift_title="Checkmarx results summary drift",
                endpoint="/api/scan-summary",
                list_key="scansSummaries",
            ),
            SignalMapping(
                signal_key="audit_trail",
                signal_type="appsec.checkmarx.audit_trail",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.checkmarx.audit_trail",
                drift_title="Checkmarx audit trail drift",
                endpoint="/api/audit?limit=5",
                list_key="items",
            ),
        ),
    ),
    "akamai": ProviderDefinition(
        key="akamai",
        display_name="Akamai API Security",
        category="api_security",
        # Akamai's APIs take EdgeGrid (EG1-HMAC-SHA256) signatures only; until HK-00.03.36 the connector sent a Bearer
        # token, which Akamai refuses, so it never fetched anything.
        supports_live_pull=True,
        base_url=None,
        auth_mode="edgegrid",
        host_suffixes=("akamaiapis.net",),
        connector_spec=_spec(
            auth_method="EdgeGrid API client (client token, client secret, access token) at https://akab-….luna.akamaiapis.net",
            scopes=("Application Security: READ-ONLY", "SIEM: READ-WRITE (only to read security events)"),
            data_pulled=("Security configurations", "Security policies of each configuration's latest version", "Security events (SIEM)"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=(
                "connector.akamai.appsec.events",
                "connector.akamai.appsec.configs",
                "connector.akamai.appsec.policies",
            ),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="appsec_configs",
                signal_type="api.akamai.appsec.configs",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.akamai.appsec.configs",
                drift_title="Akamai AppSec config drift",
                endpoint="/appsec/v1/configs",
                list_key="configurations",
                paging="none",
                permission="the API client's access to Application Security (READ-ONLY) in Akamai Control Center → Identity & access → API clients",
            ),
            SignalMapping(
                signal_key="appsec_policies",
                signal_type="api.akamai.appsec.policies",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.akamai.appsec.policies",
                drift_title="Akamai AppSec policy drift",
                endpoint="/appsec/v1/configs/{{parent_id}}/versions/{{parent.latestVersion}}/security-policies",
                list_key="policies",
                paging="none",
                per_parent="appsec_configs",
                permission="the API client's access to Application Security (READ-ONLY)",
            ),
            SignalMapping(
                signal_key="appsec_events",
                signal_type="api.akamai.appsec.events",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.akamai.appsec.events",
                drift_title="Akamai AppSec event drift",
                endpoint="/siem/v1/configs/{{siem_config_id}}?from={{since_unix}}&limit=10000",
                list_key="events",
                paging="akamai_siem",
                cursor_field="httpMessage.start",
                cursor_order="asc",
                cursor_overlap=300,
                cursor_max_age_seconds=AKAMAI_SIEM_MAX_AGE_SECONDS,
                max_records=50000,
                needs_config="siem_config_id",
                permission="the API client's access to SIEM (READ-WRITE, which reading security events needs) and SIEM integration turned on for the security configuration",
                needs="the SIEM integration turned on for the security configuration (its ID in the connector)",
            ),
        ),
    ),
    "crowdstrike": ProviderDefinition(
        key="crowdstrike",
        display_name="CrowdStrike",
        category="endpoint",
        # The detects API was retired by CrowdStrike in 2025; its query reads answered ids only, which were stored as
        # the records. Now: the query read, then the records of those ids.
        supports_live_pull=True,
        base_url="https://api.crowdstrike.com",
        auth_mode="crowdstrike_client_credentials",
        connector_spec=_spec(
            auth_method="OAuth2 client credentials (Falcon API client) at your Falcon cloud",
            scopes=("Alerts: Read", "Incidents: Read", "Hosts: Read", "IOC Management: Read and Write (only to send Hawk AI blocks as custom IOCs)"),
            data_pulled=("Alerts (successor of detections)", "Incidents", "Hosts"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.crowdstrike.detects", "connector.crowdstrike.ai_risk_signal", "connector.crowdstrike.incidents", "connector.crowdstrike.hosts"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="detects",
                signal_type="endpoint.crowdstrike.detects",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.crowdstrike.detects",
                drift_title="CrowdStrike alert drift",
                endpoint="/alerts/queries/alerts/v2?limit=500&sort=created_timestamp.asc&filter=created_timestamp:>='{{since_iso}}'",
                cursor_field="created_timestamp",
                cursor_order="asc",
                list_key="resources",
                paging="offset",
                offset_limit=CROWDSTRIKE_MAX_OFFSET,
                detail_endpoint="/alerts/entities/alerts/v2",
                detail_body_key="composite_ids",
                max_records=CROWDSTRIKE_MAX_OFFSET,
                permission="the API client scope Alerts: Read (Falcon console → Support and resources → API clients and keys)",
            ),
            SignalMapping(
                # HK-00.03.76: the same alerts read (asked once, same cursor), keeping only the alerts about AI, like
                # Microsoft Defender's AI risk signal.
                signal_key="ai_risk_signal",
                signal_type="endpoint.crowdstrike.ai_risk_signal",
                control_id="CTRL-INPUT-001",
                severity="high",
                evidence_signal_type="connector.crowdstrike.ai_risk_signal",
                drift_title="CrowdStrike AI risk signal",
                endpoint="/alerts/queries/alerts/v2?limit=500&sort=created_timestamp.asc&filter=created_timestamp:>='{{since_iso}}'",
                cursor_field="created_timestamp",
                cursor_order="asc",
                list_key="resources",
                paging="offset",
                offset_limit=CROWDSTRIKE_MAX_OFFSET,
                detail_endpoint="/alerts/entities/alerts/v2",
                detail_body_key="composite_ids",
                max_records=CROWDSTRIKE_MAX_OFFSET,
                permission="the API client scope Alerts: Read (Falcon console → Support and resources → API clients and keys)",
                match_any=DEFENDER_AI_ALERT_WORDS,
                match_fields=("display_name", "name", "description", "tactic", "technique", "filename", "product"),
                match_whole_words=True,
            ),
            SignalMapping(
                signal_key="incidents",
                signal_type="endpoint.crowdstrike.incidents",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.crowdstrike.incidents",
                drift_title="CrowdStrike incident drift",
                endpoint="/incidents/queries/incidents/v1?limit=500&sort=start.desc",
                list_key="resources",
                paging="offset",
                offset_limit=CROWDSTRIKE_MAX_OFFSET,
                detail_endpoint="/incidents/entities/incidents/GET/v1",
                max_records=2000,
                permission="the API client scope Incidents: Read (Falcon console → Support and resources → API clients and keys)",
            ),
            SignalMapping(
                signal_key="hosts",
                signal_type="endpoint.crowdstrike.hosts",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.crowdstrike.hosts",
                drift_title="CrowdStrike host posture drift",
                endpoint="/devices/queries/devices/v1?limit=500",
                list_key="resources",
                paging="offset",
                offset_limit=CROWDSTRIKE_MAX_OFFSET,
                detail_endpoint="/devices/entities/devices/v2",
                max_records=5000,
                permission="the API client scope Hosts: Read (Falcon console → Support and resources → API clients and keys)",
            ),
        ),
    ),
    "cyberark": ProviderDefinition(
        key="cyberark",
        display_name="CyberArk",
        category="pam",
        # The PVWA REST API is under /PasswordVault/API; the reads of HK-00.03.30 (/api/Accounts) were not.
        supports_live_pull=True,
        base_url=None,
        auth_mode="cyberark_logon",
        host_suffixes=("privilegecloud.cyberark.cloud", "cyberark.cloud"),
        connector_spec=_spec(
            auth_method="PVWA logon (CyberArk user) or a pre-issued token; Privilege Cloud at https://<subdomain>.privilegecloud.cyberark.cloud",
            scopes=("List accounts on the Safes to monitor", "Safe membership: view Safe members"),
            data_pulled=("Privileged accounts", "Accounts added or changed since the last pull", "Safes"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.cyberark.accounts", "connector.cyberark.account_changes", "connector.cyberark.safes"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="accounts",
                signal_type="pam.cyberark.accounts",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.cyberark.accounts",
                drift_title="CyberArk account drift",
                endpoint="/PasswordVault/API/Accounts?limit=1000",
                list_key="value",
                paging="odata",
                next_link_base="/PasswordVault/",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the Safe permission List accounts on the Safes to monitor for the Hawk AI user",
            ),
            SignalMapping(
                # HK-00.03.74: accounts added or changed since the last pull (filter modificationTime gte, as
                # documented for Get accounts in PVWA 12.2+ and Privilege Cloud; not run against a live vault).
                signal_key="account_changes",
                signal_type="pam.cyberark.account_changes",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.cyberark.account_changes",
                drift_title="CyberArk accounts added or changed",
                endpoint="/PasswordVault/API/Accounts?limit=1000&filter=modificationTime%20gte%20{{since_unix}}",
                list_key="value",
                paging="odata",
                next_link_base="/PasswordVault/",
                max_records=INVENTORY_MAX_RECORDS,
                cursor_field="categoryModificationTime",
                cursor_order="asc",
                cursor_overlap=300,
                permission="the Safe permission List accounts on the Safes to monitor for the Hawk AI user",
            ),
            SignalMapping(
                signal_key="safes",
                signal_type="pam.cyberark.safes",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.cyberark.safes",
                drift_title="CyberArk safe drift",
                endpoint="/PasswordVault/API/Safes?limit=1000",
                list_key="value",
                paging="odata",
                next_link_base="/PasswordVault/",
                max_records=INVENTORY_MAX_RECORDS,
                permission="membership of the Safes to monitor for the Hawk AI user",
            ),
        ),
    ),
    # ── HK-00.03.44 ──────────────────────────────────────────────────────────────────────────────────────────────
    "okta": ProviderDefinition(
        key="okta",
        display_name="Okta",
        category="identity",
        # Reads as documented at developer.okta.com (System Log API, Apps API), December 2026; not run against a live org.
        supports_live_pull=True,
        base_url=None,
        auth_mode="okta_token",
        host_suffixes=OKTA_DOMAINS,
        connector_spec=_spec(
            auth_method="Okta API token (SSWS) of a read-only admin, or an API service app signing in with a private key (client credentials, private_key_jwt)",
            scopes=("okta.logs.read", "okta.apps.read"),
            data_pulled=("Sign-ins to AI apps (System Log, user.authentication.sso)", "Admin events: app, policy and privilege changes (System Log)", "AI apps in the app catalogue"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.okta.ai_signins", "connector.okta.admin_events", "connector.okta.ai_apps"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="ai_signins",
                signal_type="identity.okta.ai_signins",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.okta.ai_signins",
                drift_title="Okta sign-ins to AI apps",
                endpoint="/api/v1/logs?since={{since_iso}}&until={{until_iso}}&sortOrder=ASCENDING&limit=1000&filter=" + OKTA_SSO_FILTER,
                paging="link",
                cursor_field="published",
                cursor_order="asc",
                cursor_overlap=300,
                max_records=EVENT_MAX_RECORDS,
                match_any=AI_APP_WORDS,
                match_fields=("target_names", "displayMessage"),
                permission="the scope okta.logs.read (API service app: Okta API Scopes → Grant), or an API token of an admin with at least the Read-only Administrator role",
            ),
            SignalMapping(
                signal_key="admin_events",
                signal_type="identity.okta.admin_events",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.okta.admin_events",
                drift_title="Okta app, policy and privilege changes",
                endpoint="/api/v1/logs?since={{since_iso}}&until={{until_iso}}&sortOrder=ASCENDING&limit=1000&filter=" + OKTA_ADMIN_FILTER,
                paging="link",
                cursor_field="published",
                cursor_order="asc",
                cursor_overlap=300,
                max_records=EVENT_MAX_RECORDS,
                permission="the scope okta.logs.read (API service app: Okta API Scopes → Grant), or an API token of an admin with at least the Read-only Administrator role",
            ),
            SignalMapping(
                signal_key="ai_apps",
                signal_type="identity.okta.ai_apps",
                control_id="CTRL-TOOL-001",
                severity="med",
                evidence_signal_type="connector.okta.ai_apps",
                drift_title="AI apps in the Okta app catalogue",
                endpoint="/api/v1/apps?limit=200",
                paging="link",
                title_path="label",
                max_records=INVENTORY_MAX_RECORDS,
                match_any=AI_APP_WORDS,
                match_fields=("label", "name"),
                permission="the scope okta.apps.read (API service app: Okta API Scopes → Grant), or an API token of an admin with at least the Read-only Administrator role",
            ),
        ),
    ),
    "chatgpt_enterprise": ProviderDefinition(
        key="chatgpt_enterprise",
        display_name="ChatGPT Enterprise",
        category="ai_platform",
        # The Compliance API as OpenAI documents it for Enterprise and Edu workspaces (api.chatgpt.com/v1/compliance/…);
        # paths and record shapes not checked against a live workspace (HK-00.03.44): see the report of that release.
        supports_live_pull=True,
        base_url="https://api.chatgpt.com/v1",
        auth_mode="chatgpt_compliance",
        connector_spec=_spec(
            auth_method="Compliance API key of the ChatGPT Enterprise workspace (Bearer), with the workspace ID",
            scopes=("Compliance API: read (conversations, users, GPTs, audit log)",),
            data_pulled=("Users of the workspace", "Custom GPTs", "Conversation metadata (titles, owners, times)", "Workspace audit log", "Sensitive data found in message text (only when message scanning is on; the text is not kept)"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.chatgpt.users", "connector.chatgpt.gpts", "connector.chatgpt.conversations", "connector.chatgpt.audit_logs", "connector.chatgpt.dlp"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="users",
                signal_type="ai.chatgpt_enterprise.users",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.chatgpt.users",
                drift_title="ChatGPT Enterprise members drift",
                endpoint="/compliance/workspaces/{{workspace_id}}/users?limit=200",
                list_key="data",
                paging="after_id",
                max_records=INVENTORY_MAX_RECORDS,
                title_path="email",
                permission=CHATGPT_PERMISSION,
                not_found=CHATGPT_NOT_FOUND,
            ),
            SignalMapping(
                signal_key="gpts",
                signal_type="ai.chatgpt_enterprise.gpts",
                control_id="CTRL-TOOL-001",
                severity="med",
                evidence_signal_type="connector.chatgpt.gpts",
                drift_title="ChatGPT Enterprise custom GPTs drift",
                endpoint="/compliance/workspaces/{{workspace_id}}/gpts?limit=200",
                list_key="data",
                paging="after_id",
                max_records=5000,
                permission=CHATGPT_PERMISSION,
                not_found=CHATGPT_NOT_FOUND,
            ),
            SignalMapping(
                signal_key="conversations",
                signal_type="ai.chatgpt_enterprise.conversations",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.chatgpt.conversations",
                drift_title="ChatGPT Enterprise conversation activity",
                endpoint="/compliance/workspaces/{{workspace_id}}/conversations?limit=100&since_timestamp={{since_unix}}",
                list_key="data",
                paging="after_id",
                cursor_field="last_active_at",
                cursor_order="asc",
                cursor_overlap=900,
                max_records=EVENT_MAX_RECORDS,
                permission=CHATGPT_PERMISSION,
                not_found=CHATGPT_NOT_FOUND,
            ),
            SignalMapping(
                signal_key="audit_logs",
                signal_type="ai.chatgpt_enterprise.audit_logs",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.chatgpt.audit_logs",
                drift_title="ChatGPT Enterprise audit log drift",
                # Least certain of the Compliance API paths (HK-00.03.44): a 404 here is named on the card.
                endpoint="/compliance/workspaces/{{workspace_id}}/logs?limit=100&since_timestamp={{since_unix}}",
                list_key="data",
                paging="after_id",
                cursor_field="created_at",
                cursor_order="asc",
                max_records=EVENT_MAX_RECORDS,
                permission=CHATGPT_PERMISSION,
                not_found="the workspace audit log is not offered at this address for this workspace. The other reads still work; tell Hawk AI support what your Compliance API documentation names for the audit log.",
            ),
            SignalMapping(
                signal_key="sensitive_conversations",
                signal_type="ai.chatgpt_enterprise.sensitive_conversations",
                control_id="CTRL-DLP-001",
                severity="high",
                evidence_signal_type="connector.chatgpt.dlp",
                drift_title="Sensitive data in ChatGPT Enterprise conversations",
                endpoint="custom:chatgpt_dlp",
                needs_config="scan_message_content",
                needs="message scanning turned on in the connector (the text is checked on this server and not kept)",
            ),
        ),
    ),
    "github_copilot": ProviderDefinition(
        key="github_copilot",
        display_name="GitHub Copilot",
        category="ai_platform",
        # GitHub REST API version 2022-11-28 as documented at docs.github.com, December 2026; not run against a live org.
        supports_live_pull=True,
        base_url="https://api.github.com",
        auth_mode="github",
        connector_spec=_spec(
            auth_method="GitHub App installed on the organization (app ID and private key), or a fine-grained personal access token",
            scopes=("Organization permission: GitHub Copilot Business (read)", "Organization permission: Administration (read), for the audit log"),
            data_pulled=("Copilot seat assignments and last activity", "Copilot usage metrics per day", "Copilot events in the organization audit log (GitHub Enterprise Cloud)"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.github_copilot.seats", "connector.github_copilot.metrics", "connector.github_copilot.audit_events"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="seats",
                signal_type="ai.github_copilot.seats",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.github_copilot.seats",
                drift_title="GitHub Copilot seat assignments drift",
                endpoint="/orgs/{{org}}/copilot/billing/seats?per_page=100",
                list_key="seats",
                paging="link",
                id_path="assignee.login",
                title_path="assignee.login",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the organization permission GitHub Copilot Business (read) for the GitHub App or fine-grained token (a classic token: manage_billing:copilot or read:org), held by an organization owner",
                not_found="GitHub hides an organization from a token that may not read it, and answers 404 when the organization has no Copilot Business or Enterprise subscription. Check the organization name, the token's resource owner and the Copilot Business (read) permission.",
            ),
            SignalMapping(
                signal_key="metrics",
                signal_type="ai.github_copilot.metrics",
                control_id="CTRL-INPUT-001",
                severity="low",
                evidence_signal_type="connector.github_copilot.metrics",
                drift_title="GitHub Copilot usage metrics",
                endpoint="/orgs/{{org}}/copilot/metrics?since={{since_iso}}&per_page=100",
                paging="link",
                id_fields=("date",),
                title_path="date",
                cursor_field="date",
                cursor_order="asc",
                cursor_overlap=USAGE_OVERLAP_SECONDS,
                cursor_max_age_seconds=GITHUB_METRICS_MAX_AGE_SECONDS,
                max_records=200,
                permission="the organization permission GitHub Copilot Business (read), and the Copilot Metrics API access policy turned on (Organization settings → Copilot → Policies)",
                not_found="the organization has no Copilot usage metrics (GitHub reports them only for organizations with five or more active Copilot licences) or the token may not read them.",
            ),
            SignalMapping(
                signal_key="audit_events",
                signal_type="ai.github_copilot.audit_events",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.github_copilot.audit_events",
                drift_title="GitHub Copilot policy and seat changes",
                endpoint="/orgs/{{org}}/audit-log?phrase=action%3Acopilot+created%3A%3E%3D{{since_iso}}&include=all&order=asc&per_page=100",
                paging="link",
                id_path="_document_id",
                title_path="action",
                cursor_field="@timestamp",
                cursor_order="asc",
                cursor_overlap=900,
                max_records=EVENT_MAX_RECORDS,
                permission="the organization permission Administration (read) for the GitHub App or fine-grained token (a classic token: read:audit_log), held by an organization owner",
                not_found="the organization audit log API is only on GitHub Enterprise Cloud. Seats and metrics are still read.",
                needs="GitHub Enterprise Cloud (the audit log API is not on Free or Team plans)",
            ),
        ),
    ),
    "sentinel": ProviderDefinition(
        key="sentinel",
        display_name="Microsoft Sentinel (source)",
        category="siem",
        # The Log Analytics query API (api.loganalytics.io/v1), as documented at learn.microsoft.com, December 2026.
        supports_live_pull=True,
        base_url="https://api.loganalytics.io/v1",
        auth_mode="loganalytics",
        extra_origins=("https://login.microsoftonline.com",),
        connector_spec=_spec(
            auth_method="Entra app registration (client credentials) with Log Analytics Reader on the Sentinel workspace",
            scopes=("https://api.loganalytics.io/.default", "Azure role: Log Analytics Reader on the workspace"),
            data_pulled=("Rows of a saved KQL query over Sentinel's workspace (default: AI sign-ins, Copilot and AI app interactions, proxy traffic to AI services)",),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.sentinel.ai_events",),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="ai_events",
                signal_type="siem.sentinel.ai_events",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.sentinel.ai_events",
                drift_title="AI events found in Microsoft Sentinel",
                endpoint="custom:sentinel_query",
                cursor_field="TimeGenerated",
                cursor_order="asc",
                cursor_overlap=900,
                max_records=5000,
                permission="the Azure role Log Analytics Reader (or Microsoft Sentinel Reader) on the workspace for the app registration: the workspace → Access control (IAM) → Add role assignment",
                not_found="no Log Analytics workspace has this workspace ID. Copy the Workspace ID from the workspace's Overview page (not its resource ID or name).",
            ),
        ),
    ),
    "zoom": ProviderDefinition(
        key="zoom",
        display_name="Zoom",
        category="collaboration",
        # HK-00.03.74: a Server-to-Server OAuth app of the customer's own account (before, one HAWK_ZOOM_ACCESS_TOKEN for
        # the whole server, sent outside the destination policy). Reads as documented at developers.zoom.us (Dashboard
        # metrics, Reports), December 2026; not run against a live account.
        supports_live_pull=True,
        base_url="https://api.zoom.us/v2",
        auth_mode="zoom_s2s",
        extra_origins=("https://zoom.us",),
        connector_spec=_spec(
            auth_method="Zoom Server-to-Server OAuth app (account ID, client ID and client secret), Zoom App Marketplace → Develop → Build App",
            scopes=("dashboard:read:list_meetings:admin", "report:read:list_operation_logs:admin", "report:read:list_sign_in_sign_out_activities:admin"),
            data_pulled=("Past meetings (Dashboard)", "Admin operation logs", "Sign-in and sign-out activity"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.zoom.meetings", "connector.zoom.operation_logs", "connector.zoom.sign_in_activity"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="meetings",
                signal_type="saas.zoom.meetings",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.zoom.meetings",
                drift_title="Zoom meeting activity",
                endpoint="/metrics/meetings?type=past&page_size=300&from={{since_date}}&to={{until_date}}",
                list_key="meetings",
                paging="zoom",
                cursor_field="end_time",
                cursor_order="none",
                cursor_overlap=3600,
                id_path="uuid",
                title_path="topic",
                max_records=EVENT_MAX_RECORDS,
                permission="the Server-to-Server OAuth app's scopes dashboard:read:list_meetings:admin (Dashboard needs a Business plan or higher)",
                needs="a Zoom Business, Business Plus or Enterprise plan (the Dashboard)",
            ),
            SignalMapping(
                signal_key="operation_logs",
                signal_type="saas.zoom.operation_logs",
                control_id="CTRL-TOOL-001",
                severity="high",
                evidence_signal_type="connector.zoom.operation_logs",
                drift_title="Zoom admin setting changes",
                endpoint="/report/operationlogs?page_size=300&from={{since_date}}&to={{until_date}}",
                list_key="operation_logs",
                paging="zoom",
                cursor_field="time",
                cursor_order="none",
                cursor_overlap=3600,
                id_fields=("time", "operator", "category_type", "action", "operation_detail"),
                max_records=EVENT_MAX_RECORDS,
                permission="the Server-to-Server OAuth app's scopes report:read:list_operation_logs:admin",
            ),
            SignalMapping(
                signal_key="sign_in_activity",
                signal_type="saas.zoom.sign_in_activity",
                control_id="CTRL-AI-IAM-001",
                severity="med",
                evidence_signal_type="connector.zoom.sign_in_activity",
                drift_title="Zoom sign-in activity",
                endpoint="/report/activities?page_size=300&from={{since_date}}&to={{until_date}}",
                list_key="activity_logs",
                paging="zoom",
                cursor_field="time",
                cursor_order="none",
                cursor_overlap=3600,
                id_fields=("email", "time", "type", "ip_address", "client_type"),
                max_records=EVENT_MAX_RECORDS,
                permission="the Server-to-Server OAuth app's scopes report:read:list_sign_in_sign_out_activities:admin",
            ),
        ),
    ),
    "splunk": ProviderDefinition(
        key="splunk",
        display_name="Splunk (source)",
        category="siem",
        # The REST export endpoint (/services/search/jobs/export) as documented for Splunk Enterprise 9 and Splunk Cloud.
        supports_live_pull=True,
        base_url=None,
        auth_mode="splunk_token",
        connector_spec=_spec(
            auth_method="Splunk authentication token (Bearer) of a user whose role may search the indexes holding AI events, on the management port (8089)",
            scopes=("Capability: search", "Indexes: read on those the search names"),
            data_pulled=("Results of a saved search over the pull's time window (default: events naming AI services' domains)",),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.splunk.ai_events",),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="ai_events",
                signal_type="siem.splunk.ai_events",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.splunk.ai_events",
                drift_title="AI events found in Splunk",
                endpoint="custom:splunk_search",
                cursor_field="_time",
                cursor_order="desc",
                cursor_overlap=900,
                max_records=5000,
                permission="a role with the search capability and read access to the indexes the search names (Settings → Roles → the token user's role → Indexes)",
                not_found="this address has no Splunk REST API. Use the management port (https://<host>:8089), not the web port (8000).",
            ),
        ),
    ),
    "vertex_ai": ProviderDefinition(
        key="vertex_ai",
        display_name="Google Vertex AI",
        category="ai_platform",
        # aiplatform.googleapis.com v1 and logging.googleapis.com v2 as documented at cloud.google.com, December 2026.
        supports_live_pull=True,
        base_url="https://{{region}}-aiplatform.googleapis.com/v1",
        auth_mode="google_cloud",
        host_suffixes=("googleapis.com",),
        extra_origins=("https://oauth2.googleapis.com", "https://logging.googleapis.com", "https://aiplatform.googleapis.com"),
        connector_spec=_spec(
            auth_method="Google Cloud service account (JSON key), or the workload identity of the server Hawk AI runs on",
            scopes=("https://www.googleapis.com/auth/cloud-platform", "IAM roles: Vertex AI Viewer, Logs Viewer (and Private Logs Viewer for Data Access logs)"),
            data_pulled=("Vertex AI endpoints in the project and region", "Vertex AI models in the project and region", "Vertex AI audit logs (Admin Activity; Data Access where turned on)"),
            polling_cadence_minutes=15,
            evidence_nodes_produced=("connector.vertex.endpoints", "connector.vertex.models", "connector.vertex.audit_logs"),
        ),
        signal_mappings=(
            SignalMapping(
                signal_key="endpoints",
                signal_type="ai.vertex.endpoints",
                control_id="CTRL-TOOL-001",
                severity="med",
                evidence_signal_type="connector.vertex.endpoints",
                drift_title="Vertex AI endpoint inventory drift",
                endpoint="/projects/{{project_id}}/locations/{{region}}/endpoints?pageSize=100",
                list_key="endpoints",
                paging="google",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the IAM role Vertex AI Viewer (roles/aiplatform.viewer) on the project for the service account, and the Vertex AI API enabled",
                not_found="the project or region has no Vertex AI. Check the project ID and the region (for example us-central1).",
            ),
            SignalMapping(
                signal_key="models",
                signal_type="ai.vertex.models",
                control_id="CTRL-INPUT-001",
                severity="med",
                evidence_signal_type="connector.vertex.models",
                drift_title="Vertex AI model inventory drift",
                endpoint="/projects/{{project_id}}/locations/{{region}}/models?pageSize=100",
                list_key="models",
                paging="google",
                max_records=INVENTORY_MAX_RECORDS,
                permission="the IAM role Vertex AI Viewer (roles/aiplatform.viewer) on the project for the service account, and the Vertex AI API enabled",
                not_found="the project or region has no Vertex AI. Check the project ID and the region (for example us-central1).",
            ),
            SignalMapping(
                signal_key="audit_logs",
                signal_type="ai.vertex.audit_logs",
                control_id="CTRL-AI-IAM-001",
                severity="high",
                evidence_signal_type="connector.vertex.audit_logs",
                drift_title="Vertex AI audit log drift",
                endpoint="custom:gcp_audit_logs",
                cursor_field="timestamp",
                cursor_order="asc",
                cursor_overlap=600,
                max_records=5000,
                permission="the IAM role Logs Viewer (roles/logging.viewer) on the project, and Private Logs Viewer (roles/logging.privateLogViewer) for Data Access logs",
            ),
        ),
    ),
}


#: CrowdStrike Falcon clouds (the API host differs per cloud; a client of one cloud is unknown at the others).
CROWDSTRIKE_CLOUDS: dict[str, tuple[str, str]] = {
    "us-1": ("US-1", "https://api.crowdstrike.com"),
    "us-2": ("US-2", "https://api.us-2.crowdstrike.com"),
    "eu-1": ("EU-1", "https://api.eu-1.crowdstrike.com"),
    "us-gov-1": ("US-GOV-1", "https://api.laggar.gcw.crowdstrike.com"),
    "us-gov-2": ("US-GOV-2", "https://api.us-gov-2.crowdstrike.mil"),
}


def list_provider_catalog() -> list[dict[str, Any]]:
    catalog: list[dict[str, Any]] = []
    for provider in PROVIDERS.values():
        spec_scopes = list(provider.connector_spec.scopes)
        microsoft_meta: dict[str, Any] | None = None
        if is_microsoft_graph_provider(provider.key):
            scope_resolution = resolve_microsoft_graph_scopes(
                provider_key=provider.key,
                permission_mode=normalize_permission_mode(None),
                include_optional=True,
            )
            spec_scopes = list(scope_resolution["selected_scopes"])
            microsoft_meta = {
                "app_registration_mode": "single_tenant",
                "oauth_flow": "client_credentials",
                "default_permission_mode": scope_resolution["permission_mode"],
                "required_scopes": list(scope_resolution["required_scopes"]),
                "optional_scopes": list(scope_resolution["optional_scopes"]),
                "security_profile": microsoft_graph_security_profile(),
                "consent_url_template": "https://login.microsoftonline.com/{tenant_id}/adminconsent?client_id={client_id}&redirect_uri={redirect_uri}",
            }

        row = {
            "provider_key": provider.key,
            "display_name": provider.display_name,
            "category": provider.category,
            "supports_live_pull": provider.supports_live_pull,
            "is_stub": not provider.supports_live_pull,
            "stub_reason": provider.stub_reason,
            "connector_spec": {
                "auth_method": provider.connector_spec.auth_method,
                "scopes": spec_scopes,
                "data_pulled": list(provider.connector_spec.data_pulled),
                "polling_cadence_minutes": provider.connector_spec.polling_cadence_minutes,
                "evidence_nodes_produced": list(provider.connector_spec.evidence_nodes_produced),
            },
            "signals": [
                {
                    "signal_key": mapping.signal_key,
                    "signal_type": mapping.signal_type,
                    "control_id": mapping.control_id,
                    "severity": mapping.severity,
                    "evidence_signal_type": mapping.evidence_signal_type,
                    "modules": modules_for_signal(provider.key, mapping.signal_type),
                }
                for mapping in provider.signal_mappings
            ],
        }
        if microsoft_meta is not None:
            row["microsoft_graph"] = microsoft_meta
        if provider.key == "microsoft_defender":
            # Every permission the connector uses, from one list (the console's setup text and status block).
            from app.services.defender_endpoint_service import permission_catalog

            row["permissions"] = permission_catalog()
        fields = provider_setup_fields(provider.key)
        if fields:
            row["setup_fields"] = fields
        row["setup_guide_href"] = PROVIDER_SETUP_GUIDES.get(provider.key, "https://docs.cyquake.com/t/integrations")
        catalog.append(row)
    return catalog


#: The Knowledge Center section for a provider (https://docs.cyquake.com/t/integrations).
PROVIDER_SETUP_GUIDES: dict[str, str] = {
    "checkmarx": "https://docs.cyquake.com/t/integrations#checkmarx-one",
    "microsoft_defender": "https://docs.cyquake.com/t/integrations#microsoft-defender",
    **{key: "https://docs.cyquake.com/t/integrations#microsoft-365" for key in ("entra_id", "microsoft_365", "outlook", "teams", "onedrive_sharepoint", "office_apps", "power_platform")},
    "google_workspace": "https://docs.cyquake.com/t/integrations#google-workspace",
    "gmail": "https://docs.cyquake.com/t/integrations#google-workspace",
    "openai": "https://docs.cyquake.com/t/integrations#openai",
    "anthropic": "https://docs.cyquake.com/t/integrations#anthropic",
    "azure_openai": "https://docs.cyquake.com/t/integrations#azure-ai",
    "microsoft_foundry": "https://docs.cyquake.com/t/integrations#azure-ai",
    "aws": "https://docs.cyquake.com/t/integrations#aws",
    "slack": "https://docs.cyquake.com/t/integrations#slack",
    "jira": "https://docs.cyquake.com/t/integrations#jira",
    "crowdstrike": "https://docs.cyquake.com/t/integrations#crowdstrike",
    "netskope": "https://docs.cyquake.com/t/integrations#netskope",
    "zscaler": "https://docs.cyquake.com/t/integrations#zscaler",
    "gemini": "https://docs.cyquake.com/t/integrations#gemini",
    "fortinet": "https://docs.cyquake.com/t/integrations#fortinet",
    "cyberark": "https://docs.cyquake.com/t/integrations#cyberark",
    "sailpoint": "https://docs.cyquake.com/t/integrations#sailpoint",
    "akamai": "https://docs.cyquake.com/t/integrations#akamai",
    "okta": "https://docs.cyquake.com/t/integrations#okta",
    "zoom": "https://docs.cyquake.com/t/integrations#zoom",
    "chatgpt_enterprise": "https://docs.cyquake.com/t/integrations#chatgpt-enterprise",
    "github_copilot": "https://docs.cyquake.com/t/integrations#github-copilot",
    "sentinel": "https://docs.cyquake.com/t/integrations#sentinel-and-splunk",
    "splunk": "https://docs.cyquake.com/t/integrations#sentinel-and-splunk",
    "vertex_ai": "https://docs.cyquake.com/t/integrations#vertex-ai",
}


def _field(
    key: str,
    label: str,
    kind: str = "text",
    target: str = "config",
    required: bool = True,
    help: str = "",  # noqa: A002
    options: list[dict[str, str]] | None = None,
    *,
    pattern: str = "",
    pattern_message: str = "",
    placeholder: str = "",
    show_when: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One field of a connector's form. ``pattern`` (a regular expression the whole value must match) and its
    ``pattern_message`` are checked by the console before saving, and again by the API (new_connector_config_problem);
    ``show_when`` ({field: value}) shows the field only for that choice of another."""

    row: dict[str, Any] = {"key": key, "label": label, "kind": kind, "target": target, "required": required, "help": help}
    if options is not None:
        row["options"] = options
    if pattern:
        row["pattern"] = pattern
        row["pattern_message"] = pattern_message
    if placeholder:
        row["placeholder"] = placeholder
    if show_when:
        row["show_when"] = dict(show_when)
    return row


_AZURE_APP_FIELDS = [
    _field("tenant_id", "Directory (tenant) ID", help="Entra admin center → App registrations → your app → Overview."),
    _field("client_id", "Application (client) ID", help="Same Overview page."),
    _field("client_secret", "Client secret value", "secret", "secrets", help="Certificates & secrets → New client secret: copy its Value, not its ID."),
    _field("subscription_id", "Subscription ID", help="The subscription holding your Azure OpenAI / Foundry resources; the app needs Reader on it."),
]

#: The form of each provider whose sign-in is more than one token (Integrations → Add a source).
_SETUP_FIELDS: dict[str, list[dict[str, Any]]] = {
    "google_workspace": [
        _field("admin_email", "Admin to act as", help="Email of a Workspace super admin (or an admin with the Reports privilege) the service account acts as."),
        _field("service_account_json", "Service account JSON key", "secret_multiline", "secrets", help="Google Cloud console → IAM & Admin → Service accounts → Keys → Add key → JSON. Paste the whole file."),
    ],
    "zoom": [
        _field("account_id", "Account ID", help="Zoom App Marketplace → Develop → Build App → Server-to-Server OAuth → App credentials."),
        _field("client_id", "Client ID"),
        _field("client_secret", "Client secret", "secret", "secrets"),
    ],
    "gmail": [
        _field("mailbox", "Mailbox to read", help="The Workspace user whose mailbox the service account reads (domain-wide delegation)."),
        _field("service_account_json", "Service account JSON key", "secret_multiline", "secrets", help="The JSON key of a service account with domain-wide delegation for gmail.readonly."),
    ],
    "openai": [
        _field("api_key", "Admin API key (sk-admin-…)", "secret", "secrets", help="platform.openai.com → Settings → Organization → Admin keys. Project keys (sk-proj-…) cannot read usage or audit logs."),
    ],
    "anthropic": [
        _field("api_key", "Admin API key (sk-ant-admin01-…)", "secret", "secrets", help="Claude Console → Settings → Admin keys (organization admins only). Regular API keys cannot read the Admin API."),
    ],
    "azure_openai": _AZURE_APP_FIELDS,
    "microsoft_foundry": _AZURE_APP_FIELDS,
    "aws": [
        _field("region", "Regions", help="Where your Bedrock and CloudTrail are, for example us-east-1, or several separated by commas: us-east-1, eu-west-1."),
        _field("access_key_id", "Access key ID", "text", "secrets"),
        _field("secret_access_key", "Secret access key", "secret", "secrets"),
        _field("session_token", "Session token (temporary credentials only)", "secret", "secrets", required=False),
        _field("role_arn", "Role to assume (optional)", required=False, help="arn:aws:iam::<account>:role/<name>: Hawk AI signs in with the access key, then assumes this role (sts:AssumeRole) and reads with it."),
        _field("external_id", "External ID (optional)", required=False, help="The external ID the role's trust policy requires (sts:ExternalId)."),
    ],
    "slack": [
        _field("access_token", "Org Owner user token (xoxp-…)", "secret", "secrets", help="From a Slack app installed on the Enterprise organization with the user scope auditlogs:read, installed by the Org Owner. Bot tokens (xoxb-…) cannot read audit logs."),
    ],
    "jira": [
        _field("base_url", "Jira site", help="Your Jira Cloud address, for example https://acme.atlassian.net."),
        _field("email", "Atlassian account email", "text", "secrets"),
        _field("api_token", "API token", "secret", "secrets", help="id.atlassian.com → Security → API tokens. The account needs the Administer Jira global permission for audit records."),
    ],
    "crowdstrike": [
        _field("cloud", "Falcon cloud", "select", options=[{"value": key, "label": f"{label} ({url.removeprefix('https://')})"} for key, (label, url) in CROWDSTRIKE_CLOUDS.items()], help="The cloud of your Falcon console: falcon.crowdstrike.com is US-1, falcon.us-2… US-2, falcon.eu-1… EU-1."),
        _field("client_id", "API client ID", "text", "secrets"),
        _field("client_secret", "API client secret", "secret", "secrets", help="Support and resources → API clients and keys; scopes Alerts, Incidents and Hosts: Read."),
    ],
    "netskope": [
        _field("tenant", "Tenant", help="Your tenant's address, for example acme.goskope.com (or acme.eu.goskope.com)."),
        _field("api_token", "REST API v2 token", "secret", "secrets", help="Settings → Tools → REST API v2 → New token, with Read on the three dataexport event endpoints."),
    ],
    "zscaler": [
        _field("vanity_domain", "ZIdentity vanity domain", help="The first part of your ZIdentity sign-in address: acme for acme.zslogin.net."),
        _field("client_id", "API client ID", "text", "secrets"),
        _field("client_secret", "API client secret", "secret", "secrets", help="ZIdentity → Integration → API Clients → Add, with a ZIA API role that can read policies."),
    ],
    "gemini": [
        _field("api_key", "Gemini API key", "secret", "secrets", help="aistudio.google.com → Get API key (the key of the Google Cloud project to watch)."),
    ],
    "fortinet": [
        _field("base_url", "FortiGate address", help="https://<FortiGate>:<admin port>. Hawk AI sends credentials only to public addresses allowed by the outbound allowlist."),
        _field("access_token", "REST API administrator key", "secret", "secrets"),
        _field("vdom", "VDOM", required=False, help="Default root."),
        _field("log_device", "Where the FortiGate keeps its logs", "select", required=False, options=[
            {"value": "memory", "label": "Memory (default)"},
            {"value": "disk", "label": "Disk"},
            {"value": "fortianalyzer", "label": "FortiAnalyzer"},
        ], help="Log & Report reads the logs from here: the FortiGate's memory, its disk, or a FortiAnalyzer it sends logs to."),
        _field("ca_certificate", "Certificate or private CA (PEM)", "multiline", required=False, help="Only for a FortiGate with its own certificate: paste that certificate, or the CA that signed it. It is then the only certificate trusted for this address; the address must still be allowed."),
    ],
    "cyberark": [
        _field("cyberark_variant", "CyberArk", "select", required=False, options=[
            {"value": "privilege_cloud", "label": "Privilege Cloud (Identity service user)"},
            {"value": "self_hosted", "label": "Self-hosted PVWA (CyberArk user)"},
        ], help="Privilege Cloud signs in at your Identity tenant with a service user; a self-hosted PVWA with a CyberArk user."),
        _field("base_url", "PVWA or Privilege Cloud address", help="https://pvwa.example.com or https://<subdomain>.privilegecloud.cyberark.cloud."),
        _field("identity_tenant_url", "Identity tenant (Privilege Cloud)", required=False, help="https://<tenant ID>.id.cyberark.cloud: Identity Administration → Settings → Customization → Tenant URLs."),
        _field("client_id", "Service user (Privilege Cloud)", "text", "secrets", required=False, help="An Identity service user (OAuth2 confidential client) that is a member of the Safes to monitor."),
        _field("client_secret", "Service user password (Privilege Cloud)", "secret", "secrets", required=False),
        _field("username", "CyberArk user (self-hosted)", "text", "secrets", required=False),
        _field("password", "Password (self-hosted)", "secret", "secrets", required=False),
        _field("access_token", "Or a session token", "secret", "secrets", required=False),
    ],
    "akamai": [
        _field("base_url", "API host", help="The host of the API client's credentials: https://akab-….luna.akamaiapis.net."),
        _field("client_token", "Client token", "secret", "secrets"),
        _field("client_secret", "Client secret", "secret", "secrets"),
        _field("access_token", "Access token", "secret", "secrets", help="Akamai Control Center → Identity & access → API clients → your client: Application Security READ-ONLY, and SIEM READ-WRITE for security events."),
        _field("siem_config_id", "Security configuration ID for SIEM (optional)", required=False, help="The ID of a security configuration with the SIEM integration turned on; without it, security events are not read."),
    ],
    "okta": [
        _field("okta_domain", "Okta domain", placeholder="acme.okta.com", pattern=r"^(https://)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/?$", pattern_message="Enter a domain such as acme.okta.com.", help="The address you sign in to Okta at, without https:// and without -admin. A custom domain also needs an OUTBOUND_DESTINATION_ALLOWLIST entry."),
        _field("auth_choice", "Sign in with", "select", options=[
            {"value": "api_token", "label": "API token (SSWS)"},
            {"value": "service_app", "label": "API service app (OAuth, private key)"},
        ], help="A service app is preferred: it holds only okta.logs.read and okta.apps.read. An API token acts with its admin's role."),
        _field("api_token", "API token", "secret", "secrets", required=False, show_when={"auth_choice": "api_token"}, help="Admin Console → Security → API → Tokens → Create token, as an admin with the Read-only Administrator role."),
        _field("client_id", "Service app client ID", "text", "secrets", required=False, show_when={"auth_choice": "service_app"}, pattern=r"^0oa[A-Za-z0-9]{10,40}$", pattern_message="An Okta client ID starts with 0oa.", help="Applications → Create App Integration → API Services → the app's Client ID."),
        _field("private_key", "Service app private key (PEM or JWK)", "secret_multiline", "secrets", required=False, show_when={"auth_choice": "service_app"}, help="General → Client Credentials → Public key / Private key → Add key → Generate new key: copy the private key (PEM) once, then Done and Save."),
        _field("key_id", "Key ID (kid)", required=False, show_when={"auth_choice": "service_app"}, help="The key's KID shown under Public keys; needed when the app has more than one key."),
    ],
    "chatgpt_enterprise": [
        _field("workspace_id", "Workspace ID", pattern=r"^[A-Za-z0-9_-]{6,64}$", pattern_message="The workspace ID has letters, digits and hyphens only.", help="ChatGPT admin console → Settings → Workspace → General: the Workspace ID."),
        _field("api_key", "Compliance API key", "secret", "secrets", help="The key OpenAI enables for the workspace's Compliance API (created in the API platform organization linked to the workspace, with compliance read access). A regular API key is refused."),
        _field("scan_message_content", "Check message text for sensitive data", "select", required=False, options=[
            {"value": "off", "label": "Off: conversation metadata only"},
            {"value": "on", "label": "On: check message text with Hawk AI's DLP (the text is not kept)"},
        ], help="On: each conversation's message text is checked on this server for sensitive data; only what was found (types, categories, score) is kept. Turn on only where your policy allows reading employees' conversations."),
    ],
    "github_copilot": [
        _field("org", "Organization", placeholder="acme", pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$", pattern_message="Enter the organization's name as in github.com/<organization>.", help="The organization whose Copilot seats, metrics and audit log Hawk AI reads."),
        _field("auth_choice", "Sign in with", "select", options=[
            {"value": "token", "label": "Fine-grained personal access token"},
            {"value": "github_app", "label": "GitHub App (app ID and private key)"},
        ], help="A GitHub App is preferred: it is not tied to one person and its token lasts an hour."),
        _field("access_token", "Fine-grained token", "secret", "secrets", required=False, show_when={"auth_choice": "token"}, help="github.com → Settings → Developer settings → Fine-grained tokens: resource owner the organization; Organization permissions GitHub Copilot Business: Read-only and Administration: Read-only. The token's owner must be an organization owner."),
        _field("app_id", "App ID", required=False, show_when={"auth_choice": "github_app"}, pattern=r"^\d{1,12}$", pattern_message="The App ID is a number.", help="The organization → Settings → Developer settings → GitHub Apps → the app → App ID."),
        _field("private_key", "App private key (.pem)", "secret_multiline", "secrets", required=False, show_when={"auth_choice": "github_app"}, help="The app's page → Private keys → Generate a private key; paste the whole .pem file."),
        _field("installation_id", "Installation ID (optional)", required=False, show_when={"auth_choice": "github_app"}, pattern=r"^\d{1,15}$", pattern_message="The installation ID is a number.", help="Found from the organization when empty."),
    ],
    "sentinel": [
        _field("workspace_id", "Log Analytics Workspace ID", pattern=r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", pattern_message="The Workspace ID is a GUID.", help="Azure portal → Log Analytics workspaces → the workspace of Microsoft Sentinel → Overview → Workspace ID."),
        _field("tenant_id", "Directory (tenant) ID", pattern=r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", pattern_message="The tenant ID is a GUID.", help="Entra admin center → App registrations → your app → Overview."),
        _field("client_id", "Application (client) ID", pattern=r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", pattern_message="The client ID is a GUID.", help="Same Overview page. Give the app Log Analytics Reader on the workspace (Access control (IAM))."),
        _field("client_secret", "Client secret value", "secret", "secrets", help="Certificates & secrets → New client secret: copy its Value, not its ID."),
        _field("kql_query", "KQL query (optional)", "multiline", required=False, help="Runs over each pull's time window; keep the TimeGenerated column. Empty: AI sign-ins, Copilot and AI app interactions and proxy traffic to AI services."),
    ],
    "splunk": [
        _field("base_url", "REST API address", placeholder="https://splunk.example.com:8089", pattern=r"^https://[A-Za-z0-9.-]+(:\d{2,5})?/?$", pattern_message="Enter https://<host>:8089 (the management port).", help="https://<host>:8089, or https://<stack>.splunkcloud.com:8089 (Splunk Cloud: ask Splunk to open the REST API to this server's address). The address must be in OUTBOUND_DESTINATION_ALLOWLIST."),
        _field("token", "Authentication token", "secret", "secrets", help="Settings → Tokens → New Token, for a user whose role can search the indexes the search names."),
        _field("spl_query", "Search (optional)", "multiline", required=False, help="Runs over each pull's time window. Commands that write or send (collect, outputlookup, sendemail, delete…) are refused. Empty: events naming AI services' domains."),
        _field("ca_certificate", "Certificate or private CA (PEM, optional)", "multiline", required=False, help="Only for a Splunk with its own certificate on port 8089: paste it, or the CA that signed it. It is then the only certificate trusted for this address."),
    ],
    "vertex_ai": [
        _field("project_id", "Project ID", placeholder="acme-ai-prod", pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$", pattern_message="A project ID is 6 to 30 lowercase letters, digits and hyphens.", help="Google Cloud console → the project picker: the ID column, not the name or number."),
        _field("region", "Region", placeholder="us-central1", pattern=r"^(global|[a-z]+-[a-z]+\d{1,2})$", pattern_message="Enter a region such as us-central1 or europe-west4.", help="Where your Vertex AI endpoints and models are."),
        _field("auth_method", "Sign in with", "select", options=[
            {"value": "service_account_key", "label": "Service account JSON key"},
            {"value": "workload_identity", "label": "Workload identity (Hawk AI runs on Google Cloud)"},
        ], help="Workload identity uses the service account of the VM or GKE pod Hawk AI runs on; no key is stored."),
        _field("service_account_json", "Service account JSON key", "secret_multiline", "secrets", required=False, show_when={"auth_method": "service_account_key"}, help="IAM & Admin → Service accounts → the account → Keys → Add key → JSON. Grant it Vertex AI Viewer and Logs Viewer on the project."),
    ],
    "sailpoint": [
        _field("api_variant", "SailPoint", "select", required=False, options=[
            {"value": "identitynow_v3", "label": "Identity Security Cloud (IdentityNow)"},
            {"value": "iiq_scim", "label": "IdentityIQ (SCIM 2.0)"},
        ], help="Identity Security Cloud reads the v3 API with a personal access token; IdentityIQ its SCIM 2.0 API with a user and password."),
        _field("base_url", "API address", help="Identity Security Cloud: https://<tenant>.api.identitynow.com. IdentityIQ: https://<server>/identityiq/scim/v2."),
        _field("client_id", "Personal access token client ID (Identity Security Cloud)", "text", "secrets", required=False),
        _field("client_secret", "Personal access token secret (Identity Security Cloud)", "secret", "secrets", required=False),
        _field("username", "User (IdentityIQ)", "text", "secrets", required=False),
        _field("password", "Password (IdentityIQ)", "secret", "secrets", required=False),
    ],
}


def provider_setup_fields(provider_key: str) -> list[dict[str, Any]]:
    """What the console's form asks for a provider whose sign-in is not a plain token (Integrations → Add a source).
    ``target`` says where a value is saved: config (shown back) or secrets (encrypted, never shown)."""

    if provider_key == "checkmarx":
        from app.services.checkmarx_one_service import CHECKMARX_REGIONS

        return [
            {
                "key": "region",
                "label": "Region",
                "kind": "select",
                "target": "config",
                "required": True,
                "options": [{"value": key, "label": f"{row['label']} ({row['api_url'].removeprefix('https://')})"} for key, row in CHECKMARX_REGIONS.items()],
                "help": "The address you open Checkmarx One at: eu.ast.checkmarx.net is EU, ast.checkmarx.net is US.",
            },
            {
                "key": "tenant_name",
                "label": "Tenant name",
                "kind": "text",
                "target": "config",
                "required": True,
                "help": "The word after /auth/realms/ in your Checkmarx One sign-in address (your account name).",
            },
            {
                "key": "api_key",
                "label": "API key",
                "kind": "secret",
                "target": "secrets",
                "required": False,
                "help": "Checkmarx One → Settings → Identity and Access Management → API Keys. Or use an OAuth client below.",
            },
            {
                "key": "client_id",
                "label": "OAuth client ID (instead of an API key)",
                "kind": "text",
                "target": "secrets",
                "required": False,
                "help": "Settings → Identity and Access Management → OAuth Clients.",
            },
            {
                "key": "client_secret",
                "label": "OAuth client secret",
                "kind": "secret",
                "target": "secrets",
                "required": False,
                "help": "",
            },
        ]
    fields = [dict(row) for row in _SETUP_FIELDS.get(provider_key, [])]
    if provider_key == "microsoft_defender":
        from app.services.defender_endpoint_service import CLOUDS, MDE_REGIONS, REGION_OFF

        fields.append(
            {
                "key": "defender_cloud",
                "label": "Microsoft cloud",
                "kind": "select",
                "target": "config",
                "required": False,
                "options": [{"value": key, "label": row["label"]} for key, row in CLOUDS.items()],
                "help": "Where the tenant lives. GCC signs in and reads Microsoft Graph in the commercial cloud and Defender for Endpoint at api-gcc.securitycenter.microsoft.us; GCC High and DoD sign in at login.microsoftonline.us and read their own Graph and api-gov.securitycenter.microsoft.us (the API region below then does not apply).",
            }
        )
        fields.append(
            {
                "key": "defender_endpoint_region",
                "label": "Defender for Endpoint API region",
                "kind": "select",
                "target": "config",
                "required": False,
                "options": [
                    *({"value": key, "label": row["label"]} for key, row in MDE_REGIONS.items()),
                    {"value": REGION_OFF, "label": "Off: Microsoft Graph alerts and incidents only"},
                ],
                "help": "Global works for every tenant; a regional server near your tenant's data is faster. Off skips devices, AI apps on endpoints, vulnerabilities and endpoint alerts.",
            }
        )
    return fields


def _first_non_empty(data: dict[str, Any], keys: list[str]) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_records(payload: Any, list_key: str | None) -> list[dict[str, Any]]:
    def _normalize_list(items: list[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in items:
            if isinstance(item, dict):
                out.append(item)
            elif item is not None:
                out.append({"value": item})
        return out

    if isinstance(payload, list):
        return _normalize_list(payload)
    if isinstance(payload, dict):
        if list_key and isinstance(payload.get(list_key), list):
            return _normalize_list(payload[list_key])
        if list_key:
            # The read names its list: when the vendor leaves it out (Google Reports and Gmail leave "items" and
            # "messages" out of an empty answer) there are no records, never the envelope as one record.
            return []
        for key in ("data", "value", "items", "records", "values", "resources", "results", "list", "models", "files", "tunedModels", "Resources"):
            value = payload.get(key)
            if isinstance(value, list):
                return _normalize_list(value)
        return [payload] if payload else []
    return []


HIGH_PRIVILEGE_OAUTH_SCOPE_MARKERS = (
    "directory.readwrite.all",
    "directory.read.all",
    "files.readwrite.all",
    "files.read.all",
    "sites.fullcontrol.all",
    "sites.readwrite.all",
    "sites.read.all",
    "mail.readwrite",
    "mail.read",
    "mail.send",
    "chatmessage.read.all",
    "channelmessage.read.all",
    "user.read.all",
    "securityevents.read.all",
    "offline_access",
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/drive.file",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/admin.directory.user",
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",
)
SENSITIVE_SECRET_MARKERS = (
    "secret",
    "token",
    "api_key",
    "apikey",
    "client_secret",
    "private_key",
    "password",
    "connection_string",
)


def _uniq_sorted(values: list[str]) -> list[str]:
    return sorted({str(item).strip() for item in values if str(item).strip()})


def _iter_nested_strings(value: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            token = current.strip()
            if token:
                out.append(token)
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, (list, tuple, set)):
            stack.extend(list(current))
    return out


def _scope_tokens(value: Any) -> list[str]:
    out: list[str] = []
    for raw in _iter_nested_strings(value):
        normalized = raw
        for delimiter in (",", ";", "\n", "\t"):
            normalized = normalized.replace(delimiter, " ")
        for token in normalized.split(" "):
            cleaned = token.strip()
            if not cleaned:
                continue
            lowered = cleaned.lower()
            if lowered in {"openid", "profile", "email", "offline_access"}:
                out.append(cleaned)
                continue
            if "/" in cleaned or "." in cleaned:
                out.append(cleaned)
    return _uniq_sorted(out)


def _is_high_privilege_scope(scope: str) -> bool:
    token = str(scope or "").strip().lower()
    if not token:
        return False
    if any(marker in token for marker in HIGH_PRIVILEGE_OAUTH_SCOPE_MARKERS):
        return True
    if ".all" in token and any(marker in token for marker in ("read", "write", "mail", "file", "site", "directory", "chat")):
        return True
    if "readwrite" in token or "fullcontrol" in token:
        return True
    return False


def _oauth_scope_risk_score(*, scopes: list[str], high_privilege_scopes: list[str]) -> float:
    score = 0.2
    if len(scopes) >= 5:
        score += 0.1
    if high_privilege_scopes:
        score += 0.45
        score += min(0.25, 0.05 * float(len(high_privilege_scopes)))
    if any(".all" in str(scope).lower() for scope in scopes):
        score += 0.1
    return round(max(0.0, min(0.99, score)), 2)


def _extract_oauth_scopes(record: dict[str, Any]) -> list[str]:
    scope_candidates: list[Any] = [
        record.get("scope"),
        record.get("scopes"),
        record.get("oauth_scopes"),
        record.get("oauthScopes"),
        record.get("consentedScopes"),
        record.get("permissions"),
        record.get("permissionScopes"),
        record.get("delegatedScopes"),
        record.get("roles"),
        record.get("requiredResourceAccess"),
        record.get("resourceAccess"),
        record.get("modifiedProperties"),
        record.get("additionalDetails"),
    ]
    scopes: list[str] = []
    for candidate in scope_candidates:
        scopes.extend(_scope_tokens(candidate))
    return _uniq_sorted(scopes)


def _extract_oauth_users(record: dict[str, Any]) -> list[str]:
    users: list[str] = []
    direct_candidates = [
        record.get("user_id"),
        record.get("userId"),
        record.get("userPrincipalName"),
        record.get("user"),
        record.get("actor"),
        record.get("owner"),
        record.get("createdBy"),
    ]
    initiated_by = record.get("initiatedBy")
    if isinstance(initiated_by, dict):
        direct_candidates.extend(
            [
                initiated_by.get("userPrincipalName"),
                (initiated_by.get("user") or {}).get("id") if isinstance(initiated_by.get("user"), dict) else None,
                (initiated_by.get("user") or {}).get("userPrincipalName")
                if isinstance(initiated_by.get("user"), dict)
                else None,
            ]
        )
    raw_users = record.get("users")
    if isinstance(raw_users, list):
        for item in raw_users:
            if isinstance(item, dict):
                direct_candidates.extend([item.get("user_id"), item.get("userId"), item.get("email"), item.get("id")])
            else:
                direct_candidates.append(item)

    for candidate in direct_candidates:
        token = str(candidate or "").strip()
        if token:
            users.append(token)
    return _uniq_sorted(users)


def _extract_accessed_systems(record: dict[str, Any]) -> list[str]:
    systems: list[str] = []
    direct = [
        record.get("resourceDisplayName"),
        record.get("resource"),
        record.get("resource_id"),
        record.get("target_resource"),
        record.get("siteUrl"),
        record.get("site"),
        record.get("mailbox"),
        record.get("api_endpoint"),
        record.get("appDisplayName"),
        record.get("clientAppUsed"),
    ]
    for item in direct:
        token = str(item or "").strip()
        if token:
            systems.append(token)

    for key in ("targetResources", "resources", "systems", "accessedSystems"):
        payload = record.get(key)
        if isinstance(payload, list):
            for row in payload:
                if isinstance(row, dict):
                    systems.extend(
                        [
                            str(row.get("displayName") or "").strip(),
                            str(row.get("id") or "").strip(),
                            str(row.get("resource") or "").strip(),
                        ]
                    )
                else:
                    systems.append(str(row or "").strip())
    return _uniq_sorted(systems)


def _extract_sensitivity_flags(record: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in (
        "sensitivity_flags",
        "sensitivityFlags",
        "sensitivity",
        "classification",
        "data_classification",
        "labels",
        "riskLevel",
        "riskLevelDuringSignIn",
        "riskState",
    ):
        value = record.get(key)
        if isinstance(value, (list, tuple, set)):
            out.extend([str(item).strip() for item in value if str(item).strip()])
        else:
            token = str(value or "").strip()
            if token:
                out.append(token)
    return _uniq_sorted(out)


def _extract_named_keys(value: Any) -> list[str]:
    names: list[str] = []
    if isinstance(value, dict):
        names.extend([str(key).strip() for key in value.keys() if str(key).strip()])
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                token = (
                    str(item.get("name") or "").strip()
                    or str(item.get("key") or "").strip()
                    or str(item.get("id") or "").strip()
                )
                if token:
                    names.append(token)
            elif isinstance(item, str):
                token = item.strip()
                if "=" in token:
                    token = token.split("=", 1)[0].strip()
                if token:
                    names.append(token)
    elif isinstance(value, str):
        token = value.strip()
        if token:
            if "=" in token:
                token = token.split("=", 1)[0].strip()
            names.append(token)
    return _uniq_sorted(names)


def _record_has_protected_secret_context(record: dict[str, Any], sensitivity_flags: list[str]) -> bool:
    mode = str(record.get("record_mode") or "").strip().lower()
    if mode == "metadata_only":
        return True
    for key in ("content_redacted", "redacted", "masked", "encrypted", "protected"):
        value = record.get(key)
        if isinstance(value, bool) and value:
            return True
    lowered_flags = {str(item).strip().lower() for item in sensitivity_flags}
    return bool({"encrypted", "redacted", "masked", "protected"}.intersection(lowered_flags))


def _extract_secret_exposure(record: dict[str, Any]) -> dict[str, Any]:
    env_variables: list[str] = []
    for key in ("environment", "env", "env_vars", "environmentVariables", "variables"):
        env_variables.extend(_extract_named_keys(record.get(key)))
    env_variables = _uniq_sorted(env_variables)

    secrets: list[str] = []
    for key in (
        "secrets",
        "secret",
        "api_key",
        "apiKey",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "password",
        "connection_string",
        "connectionString",
    ):
        value = record.get(key)
        if value is not None and str(value).strip():
            secrets.append(key)
            secrets.extend(_extract_named_keys(value))
    if not secrets:
        for name in env_variables:
            lowered = str(name).strip().lower()
            if any(marker in lowered for marker in SENSITIVE_SECRET_MARKERS):
                secrets.append(name)
    secrets = _uniq_sorted(secrets)

    sensitivity_flags = _extract_sensitivity_flags(record)
    unprotected = bool(secrets) and not _record_has_protected_secret_context(record, sensitivity_flags)
    return {
        "env_variables": env_variables,
        "secrets": secrets,
        "sensitivity_flags": sensitivity_flags,
        "unprotected_secrets_accessed": unprotected,
    }


def _is_new_oauth_app_event(*, record: dict[str, Any], signal_type: str) -> bool:
    blob = " ".join(
        [
            str(signal_type or ""),
            str(record.get("activityDisplayName") or ""),
            str(record.get("operationType") or ""),
            str(record.get("eventName") or ""),
            str(record.get("event_type") or ""),
            str(record.get("action") or ""),
        ]
    ).strip().lower()
    markers = (
        "consent to application",
        "grant consent",
        "oauth",
        "service principal created",
        "app registration",
        "add application",
        "application created",
        "install app",
    )
    return any(marker in blob for marker in markers)


def _is_abnormal_oauth_access(
    *,
    record: dict[str, Any],
    systems_accessed: list[str],
    secret_exposure: dict[str, Any],
) -> bool:
    explicit_flag = bool(record.get("anomaly_flag")) or bool(record.get("abnormal_access_pattern"))
    risk_blob = " ".join(
        [
            str(record.get("riskLevel") or ""),
            str(record.get("riskLevelDuringSignIn") or ""),
            str(record.get("riskState") or ""),
            str(record.get("status") or ""),
            str(record.get("failureReason") or ""),
            str(record.get("error") or ""),
        ]
    ).strip().lower()
    if explicit_flag:
        return True
    if any(marker in risk_blob for marker in ("high", "risky", "suspicious", "impossible", "anomaly", "compromised")):
        return True
    if len(systems_accessed) >= 3:
        return True
    return bool(secret_exposure.get("unprotected_secrets_accessed"))


def _extract_oauth_app(
    *,
    record: dict[str, Any],
    provider_key: str,
    signal_type: str,
    observed_at: datetime,
) -> tuple[dict[str, Any] | None, list[str]]:
    app_id = _first_non_empty(record, ["app_id", "appId", "applicationId", "servicePrincipalId", "id"])
    client_id = _first_non_empty(record, ["client_id", "clientId", "appId", "applicationId"])
    name = _first_non_empty(record, ["name", "appDisplayName", "applicationName", "clientAppUsed", "resourceDisplayName"])
    publisher = (
        _first_non_empty(record, ["publisher", "publisherName", "developer"])
        or (
            str((record.get("verifiedPublisher") or {}).get("displayName") or "").strip()
            if isinstance(record.get("verifiedPublisher"), dict)
            else None
        )
    )
    scopes = _extract_oauth_scopes(record)
    users = _extract_oauth_users(record)
    high_privilege_scopes = [scope for scope in scopes if _is_high_privilege_scope(scope)]
    if not any([app_id, client_id, name, scopes]):
        return None, []

    last_used = (
        _first_non_empty(
            record,
            [
                "last_used",
                "lastUsed",
                "lastSignInDateTime",
                "activityDateTime",
                "timestamp",
                "createdDateTime",
            ],
        )
        or observed_at.isoformat()
    )
    oauth_app = {
        "app_id": str(app_id or client_id or name or f"{provider_key}:{signal_type}").strip(),
        "name": str(name or app_id or provider_key).strip(),
        "client_id": str(client_id or app_id or "").strip() or None,
        "publisher": str(publisher or "").strip() or None,
        "scopes": scopes,
        "users": users,
        "risk_score": _oauth_scope_risk_score(scopes=scopes, high_privilege_scopes=high_privilege_scopes),
        "last_used": last_used,
    }
    return oauth_app, high_privilege_scopes


def _oauth_relationships_for_app(*, oauth_app: dict[str, Any], anomaly_flag: bool) -> list[dict[str, Any]]:
    app_id = str(oauth_app.get("app_id") or "").strip()
    if not app_id:
        return []
    scopes = [str(item).strip() for item in (oauth_app.get("scopes") or []) if str(item).strip()]
    relationships: list[dict[str, Any]] = []
    for user in oauth_app.get("users") or []:
        user_id = str(user or "").strip()
        if not user_id:
            continue
        relationships.append(
            {
                "user_id": user_id,
                "app_id": app_id,
                "scopes": scopes,
                "anomaly_flag": bool(anomaly_flag),
            }
        )
    return relationships


def _oauth_correlation_id(*, provider_key: str, app_id: str, users: list[str]) -> str:
    seed = "|".join(
        [
            str(provider_key or "").strip().lower(),
            str(app_id or "").strip().lower(),
            *[str(item).strip().lower() for item in sorted(users)[:3]],
        ]
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:40]
    return f"oauth_chain_{digest}"


def _signals_modules_doc_path() -> Path:
    return Path(__file__).resolve().parent / "integrations" / "SIGNALS_TO_MODULES.md"


@lru_cache(maxsize=1)
def _load_signal_module_map() -> dict[tuple[str, str], list[str]]:
    path = _signals_modules_doc_path()
    if not path.exists():
        return {}

    mapping: dict[tuple[str, str], list[str]] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        connector, signal_type, modules_cell = cells[0], cells[1], cells[2]
        connector = connector.replace("`", "").strip()
        signal_type = signal_type.replace("`", "").strip()
        if connector.lower() in {"connector", "---"}:
            continue
        if not connector or not signal_type:
            continue
        modules: list[str] = []
        for part in modules_cell.split(","):
            cleaned = part.replace("`", "").strip()
            if cleaned:
                modules.append(cleaned)
        if modules:
            mapping[(connector, signal_type)] = modules
    return mapping


#: Reads renamed in HK-00.03.36 for what they really read; they feed the same modules as before.
_RENAMED_SIGNAL_TYPES: dict[tuple[str, str], str] = {
    ("zscaler", "network.zscaler.url_filtering_rules"): "network.zscaler.audit_logs",
    ("fortinet", "network.fortinet.app_control_logs"): "network.fortinet.interfaces",
    ("anthropic", "ai.anthropic.workspaces"): "ai.anthropic.workspace.membership",
}


def modules_for_signal(provider_key: str, signal_type: str) -> list[str]:
    module_map = _load_signal_module_map()
    modules = module_map.get((provider_key, signal_type)) or module_map.get((provider_key, _RENAMED_SIGNAL_TYPES.get((provider_key, signal_type), "")), [])
    return list(modules)


def list_connector_signal_coverage(provider_key: str | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for provider in PROVIDERS.values():
        if provider_key and provider.key != provider_key:
            continue
        for mapping in provider.signal_mappings:
            rows.append(
                {
                    "provider_key": provider.key,
                    "provider_name": provider.display_name,
                    "provider_category": provider.category,
                    "signal_key": mapping.signal_key,
                    "signal_type": mapping.signal_type,
                    "control_id": mapping.control_id,
                    "severity": mapping.severity,
                    "evidence_signal_type": mapping.evidence_signal_type,
                    "drift_title": mapping.drift_title,
                    "modules": modules_for_signal(provider.key, mapping.signal_type),
                }
            )
    rows.sort(key=lambda item: (item["control_id"], item["provider_key"], item["signal_type"]))
    return rows


def _resolve_endpoint(endpoint: str, fields: dict[str, Any]) -> str:
    resolved = endpoint
    for key, value in fields.items():
        resolved = resolved.replace("{{" + key + "}}", str(value))
    return resolved


def _monitoring_destination_source(provider_key: str) -> str:
    return "checkmarx" if provider_key == "checkmarx" else f"monitoring:{provider_key}"


def provider_base_url(provider: ProviderDefinition, connector_config: dict[str, Any]) -> str:
    """Where a connector reads: its own base URL, else the cloud/region chosen in the form, else the provider's."""

    explicit = str(connector_config.get("base_url") or "").strip()
    if provider.auth_mode == "azure_arm":
        # Azure Resource Manager only: a connector saved by HK-00.03.30 with its resource endpoint is read there too.
        explicit = ""
    if not explicit and provider.key == "crowdstrike":
        cloud = str(connector_config.get("cloud") or "").strip().lower()
        if cloud in CROWDSTRIKE_CLOUDS:
            explicit = CROWDSTRIKE_CLOUDS[cloud][1]
    if not explicit and provider.key == "netskope":
        tenant = str(connector_config.get("tenant") or "").strip().lower().removeprefix("https://").split("/")[0]
        if tenant:
            explicit = f"https://{tenant if '.' in tenant else tenant + '.goskope.com'}"
    if provider.key == "okta":
        host = okta_host(connector_config)
        explicit = f"https://{host}" if host else ""
    if provider.key == "vertex_ai":
        region = vertex_region(connector_config)
        if not region:
            return ""
        explicit = "https://aiplatform.googleapis.com/v1" if region == "global" else f"https://{region}-aiplatform.googleapis.com/v1"
    if provider.key in {"chatgpt_enterprise", "github_copilot", "sentinel"}:
        explicit = ""  # vendor-owned API hosts only: never a configured address for these credentials
    if provider.key == "microsoft_defender" and str(connector_config.get("defender_cloud") or "").strip():
        # A US Government cloud has its own Microsoft Graph (GCC High: graph.microsoft.us, DoD: dod-graph.microsoft.us;
        # GCC uses the commercial one). A commercial Graph address saved before the cloud was chosen follows the cloud.
        from app.services.defender_endpoint_service import graph_base_for

        try:
            cloud_graph = graph_base_for(connector_config)
        except ValueError:
            cloud_graph = ""
        if cloud_graph and (not explicit or canonical_origin(explicit) in {"https://graph.microsoft.com", "https://graph.microsoft.us", "https://dod-graph.microsoft.us"}):
            explicit = cloud_graph
    value = _resolve_endpoint(explicit or str(provider.base_url or ""), connector_config).rstrip("/")
    if provider.key == "cyberark" and value.lower().endswith("/passwordvault"):
        value = value[: -len("/passwordvault")]
    if provider.key == "jira" and value.lower().endswith("/jira"):
        value = value[: -len("/jira")]
    return value


def build_monitoring_destination_policy() -> OutboundDestinationPolicy:
    allowed: dict[str, list[str]] = {}
    suffixes: dict[str, list[str]] = {}
    for provider in PROVIDERS.values():
        source = _monitoring_destination_source(provider.key)
        if provider.base_url and "{{" not in provider.base_url and "}}" not in provider.base_url:
            allowed.setdefault(source, []).append(canonical_origin(provider.base_url))
        if is_microsoft_graph_provider(provider.key):
            allowed.setdefault(source, []).append("https://login.microsoftonline.com")
        allowed.setdefault(source, []).extend(provider.extra_origins)
        if provider.host_suffixes:
            suffixes[source] = list(provider.host_suffixes)
    allowed.setdefault(_monitoring_destination_source("crowdstrike"), []).extend(row[1] for row in CROWDSTRIKE_CLOUDS.values())
    from app.services.defender_endpoint_service import allowed_origins as defender_endpoint_origins

    # Microsoft Defender for Endpoint: vendor-owned API hosts (global, regional, and the legacy securitycenter host).
    allowed.setdefault(_monitoring_destination_source("microsoft_defender"), []).extend(defender_endpoint_origins())
    # And the US Government clouds' sign-in (login.microsoftonline.us) and Microsoft Graph (graph.microsoft.us,
    # dod-graph.microsoft.us), for a Defender connector in GCC High or DoD.
    from app.services.defender_endpoint_service import sovereign_origins

    allowed.setdefault(_monitoring_destination_source("microsoft_defender"), []).extend(sovereign_origins())
    from app.services.checkmarx_one_service import CHECKMARX_REGIONS

    allowed["checkmarx"] = [
        origin
        for region in CHECKMARX_REGIONS.values()
        for origin in (region["api_url"], region["iam_url"])
    ]
    return build_outbound_destination_policy(allowed, allowed_host_suffixes=suffixes)


def microsoft_token_url(provider_key: str, connector_config: dict[str, Any], tenant_id: str) -> str:
    """The app registration's token endpoint: the connector's token_url, else its cloud's sign-in (Defender in GCC High
    or DoD signs in at login.microsoftonline.us), else the commercial one."""

    configured = str(connector_config.get("token_url") or "").strip()
    if configured:
        return configured
    if provider_key == "microsoft_defender":
        from app.services.defender_endpoint_service import login_url_for

        try:
            return login_url_for(connector_config, tenant_id)
        except ValueError:
            pass
    return f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"


def microsoft_graph_scope(base_url: str) -> str:
    """The Graph token's scope: the Graph the connector reads (national clouds have their own audience)."""

    origin = canonical_origin(base_url) if base_url.lower().startswith("https://") else ""
    if origin in {"https://graph.microsoft.us", "https://dod-graph.microsoft.us"}:
        return f"{origin}/.default"
    return "https://graph.microsoft.com/.default"


def validate_monitoring_connector_destination(
    *,
    provider_key: str,
    connector_config: dict[str, Any],
    destination_policy: OutboundDestinationPolicy | None = None,
) -> OutboundDestinationPolicy:
    policy = destination_policy or build_monitoring_destination_policy()
    provider = PROVIDERS.get(provider_key)
    if provider is None or not provider.supports_live_pull or provider.auth_mode == "aws_sdk":
        return policy
    source = _monitoring_destination_source(provider_key)
    if provider_key == "checkmarx":
        # Checked before any secret is decrypted, so only the configuration says where (region, base_url, iam_url);
        # before HK-00.03.30 a connector set up by region alone stopped here with "Missing base_url configuration".
        from app.services.checkmarx_one_service import resolve_checkmarx_endpoints

        endpoints = resolve_checkmarx_endpoints(connector_config, {})
        policy.validate(endpoints["api_url"], source=source)
        policy.validate(endpoints["iam_url"], source=source)
        return policy
    problem = new_connector_config_problem(provider_key, connector_config)
    if problem:
        raise ValueError(problem)
    base_url = provider_base_url(provider, connector_config)
    if "{{" in base_url or "}}" in base_url:
        raise ValueError("Unresolved base_url template.")
    if not base_url:
        raise ValueError(f"Enter the address of your {provider.display_name} (base URL) on the connector.")
    policy.validate(base_url, source=source)

    if provider.auth_mode == "zscaler_oneapi":
        policy.validate(_zscaler_token_url(connector_config), source=source)
    if provider_key == "cyberark" and cyberark_variant(connector_config) == "privilege_cloud" and cyberark_identity_url(connector_config):
        policy.validate(cyberark_identity_url(connector_config), source=source)
    if is_microsoft_graph_provider(provider_key):
        tenant_id = str(connector_config.get("tenant_id") or "common").strip()
        token_url = _resolve_endpoint(microsoft_token_url(provider_key, connector_config, tenant_id), connector_config).strip()
        if "{{" in token_url or "}}" in token_url:
            raise ValueError("Unresolved token_url template.")
        policy.validate(token_url, source=source)
    return policy


def _oauth_client_credentials_token(
    *,
    token_url: str,
    client_id: str,
    client_secret: str | None = None,
    client_assertion: str | None = None,
    client_assertion_type: str | None = None,
    scope: str | None = None,
    destination_policy: OutboundDestinationPolicy,
    destination_source: str,
    extra_form: dict[str, str] | None = None,
) -> str:
    form_data: dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        **(extra_form or {}),
    }
    if client_secret:
        form_data["client_secret"] = client_secret
    if client_assertion:
        form_data["client_assertion"] = client_assertion
        form_data["client_assertion_type"] = (
            client_assertion_type
            or "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        )
    if not form_data.get("client_secret") and not form_data.get("client_assertion"):
        raise ValueError("OAuth token request missing client_secret or client_assertion")
    if scope:
        form_data["scope"] = scope

    response = _send(
        "POST",
        token_url,
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        data=form_data,
    )
    if response.status_code >= 400:
        raise ConnectorSignInError(_explain_token_refusal(response, token_url=token_url, client_id=client_id))
    payload = response.json()
    token = str(payload.get("access_token") or "").strip()
    if not token:
        raise ValueError("OAuth token response missing access_token")
    return token


class ConnectorSignInError(ValueError):
    """The provider refused the connector's sign-in; the message says why in plain words."""


#: Microsoft Entra sign-in error codes (AADSTS…) a person can act on.
_AADSTS_HINTS: dict[str, str] = {
    "AADSTS7000215": "the client secret is wrong. Copy the secret's Value (not its ID) from the app registration → Certificates & secrets",
    "AADSTS7000222": "the client secret has expired. Create a new one under the app registration → Certificates & secrets",
    "AADSTS700016": "no application with this client ID exists in this directory. Check the Application (client) ID and the Directory (tenant) ID",
    "AADSTS90002": "no directory with this tenant ID exists. Check the Directory (tenant) ID on the app registration's Overview",
    "AADSTS900023": "the tenant ID is not valid. Use the Directory (tenant) ID (a GUID) or the tenant's domain",
    "AADSTS700027": "the client certificate assertion was not accepted",
    "AADSTS53003": "a Conditional Access policy blocked the sign-in of this application",
    "AADSTS7000112": "the application is disabled in this directory",
    "AADSTS90013": "the tenant ID or client ID is not in the right form. Each is a GUID from the app registration's Overview page",
    "AADSTS90014": "a value Microsoft needs is missing (the client ID or the client secret)",
}


def _explain_token_refusal(response: Any, *, token_url: str, client_id: str) -> str:
    try:
        body = response.json()
    except Exception:  # noqa: BLE001
        body = {}
    body = body if isinstance(body, dict) else {}
    description = str(body.get("error_description") or "").strip()
    error = str(body.get("error") or "").strip()
    host = canonical_origin(token_url) if token_url.lower().startswith("https://") else token_url
    if "login.microsoftonline.com" in token_url or "login.microsoftonline.us" in token_url:
        codes = re.findall(r"AADSTS\d+", description)
        for code in codes:
            if code in _AADSTS_HINTS:
                return f"Microsoft sign-in refused ({code}): {_AADSTS_HINTS[code]}."
        first_line = description.splitlines()[0] if description else error
        # Microsoft appends "Trace ID: … Correlation ID: … Timestamp: …", on the same line or the next ones: support
        # details, not a reason a person can act on.
        first_line = re.split(r"\s*(?:Trace ID|Correlation ID|Timestamp):", first_line)[0].strip().rstrip(".")
        return f"Microsoft sign-in refused ({response.status_code}{', ' + error if error else ''}): {first_line or 'no reason given'}."
    reason = description or error or f"HTTP {response.status_code}"
    return f"Sign-in at {host} refused ({response.status_code}): {reason}. Check the client ID and secret."


def _cyberark_logon_token(
    *,
    base_url: str,
    username: str,
    password: str,
    logon_path: str,
    destination_policy: OutboundDestinationPolicy,
    destination_source: str,
) -> str:
    response = _send(
        "POST",
        f"{base_url}{logon_path}",
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        json={"username": username, "password": password},
    )
    response.raise_for_status()
    payload = response.json()
    if isinstance(payload, str):
        token = payload.strip()
    elif isinstance(payload, dict):
        token = str(payload.get("token") or payload.get("CyberArkLogonResult") or "").strip()
    else:
        token = ""
    if not token:
        raise ValueError("CyberArk logon response missing token")
    return token


def cyberark_variant(connector_config: dict[str, Any]) -> str:
    """privilege_cloud (Identity platform token) or self_hosted (PVWA Logon). A connector saved before the choice
    existed is Privilege Cloud only if it names an Identity tenant under cyberark.cloud; a PVWA address (with or
    without /PasswordVault) and no tenant is self-hosted."""

    variant = str(connector_config.get("cyberark_variant") or "").strip().lower()
    if variant in {"privilege_cloud", "self_hosted"}:
        return variant
    return "privilege_cloud" if _cyberark_has_identity_tenant(connector_config) else "self_hosted"


def _cyberark_has_identity_tenant(connector_config: dict[str, Any]) -> bool:
    try:
        return bool(cyberark_identity_url(connector_config))
    except ValueError:
        return False


def cyberark_saved_config(config: dict[str, Any], previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """The configuration a CyberArk connector is saved with (created, or repaired: ``config`` is the merged result
    and ``previous`` what was stored), always naming its variant. A form's select left untouched sends its first
    option, Privilege Cloud: without an Identity tenant that never switches a self-hosted connector (stored, or
    worked out for one saved before the choice existed) nor makes a PVWA outside cyberark.cloud Privilege Cloud."""

    out = dict(config)
    requested = str(out.get("cyberark_variant") or "").strip().lower()
    if requested not in {"privilege_cloud", "self_hosted"}:
        out["cyberark_variant"] = cyberark_variant(out)
        return out
    out["cyberark_variant"] = requested
    if requested == "privilege_cloud" and not _cyberark_has_identity_tenant(out):
        was_self_hosted = previous is not None and cyberark_variant(previous) == "self_hosted"
        host = (urlsplit(str(out.get("base_url") or "").strip()).hostname or "").lower()
        if was_self_hosted or (host and not host.endswith(".cyberark.cloud")):
            out["cyberark_variant"] = "self_hosted"
    return out


def cyberark_identity_url(connector_config: dict[str, Any]) -> str:
    """https://<tenant>.id.cyberark.cloud from what was entered (the address, the host, or the tenant ID alone)."""

    raw = str(connector_config.get("identity_tenant_url") or "").strip().lower().removeprefix("https://").split("/")[0]
    if not raw:
        return ""
    host = raw if "." in raw else f"{raw}.id.cyberark.cloud"
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.cyberark\.cloud", host):
        raise ValueError("CyberArk: the Identity tenant must be an address under cyberark.cloud, such as https://abc1234.id.cyberark.cloud.")
    return f"https://{host}"


def _zscaler_token_url(connector_config: dict[str, Any]) -> str:
    vanity = str(connector_config.get("vanity_domain") or "").strip().lower().removeprefix("https://").split("/")[0]
    if not vanity:
        return "https://zslogin.net/oauth2/v1/token"
    host = vanity if "." in vanity else f"{vanity}.zslogin.net"
    return f"https://{host}/oauth2/v1/token"


GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"


def _google_service_account_auth(
    provider: ProviderDefinition,
    base_url: str,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    destination_policy: OutboundDestinationPolicy,
    destination_source: str,
    *,
    scope_override: str = "",
    subject_override: str = "",
) -> tuple[str, dict[str, str], str]:
    """Google: a service account key with domain-wide delegation signs a JWT acting as a Workspace user (an admin for
    the Reports API, the mailbox for Gmail) and exchanges it for an hour's access token (RFC 7523). The Meet controls
    (HK-00.03.74) ask for their own scope, acting as the meeting's organizer."""

    import json as _json
    import time as _time

    import jwt as _jwt

    raw = secrets.get("service_account_json")
    if not raw:
        token = _first_non_empty(secrets, ["access_token", "token"])
        if token:
            return base_url, {"Authorization": f"Bearer {token}"}, ""
        return "", {}, f"{provider.display_name}: paste the service account's JSON key."
    try:
        key = raw if isinstance(raw, dict) else _json.loads(str(raw))
    except ValueError:
        return "", {}, f"{provider.display_name}: the service account key is not valid JSON. Paste the whole .json file Google downloaded."
    client_email = str(key.get("client_email") or "").strip()
    private_key = str(key.get("private_key") or "")
    if key.get("type") != "service_account" or not client_email or "PRIVATE KEY" not in private_key:
        return "", {}, f"{provider.display_name}: the JSON is not a service account key (it needs type service_account, client_email and private_key)."
    subject_field = "mailbox" if provider.key == "gmail" else "admin_email"
    subject = subject_override or _first_non_empty(connector_config, [subject_field, "admin_email", "subject"])
    if not subject:
        who = "the mailbox to read" if provider.key == "gmail" else "the email of a Workspace admin the service account acts as"
        return "", {}, f"{provider.display_name}: enter {who}."
    scope = scope_override or " ".join(provider.connector_spec.scopes)
    now = int(_time.time())
    assertion = _jwt.encode(
        {"iss": client_email, "sub": subject, "scope": scope, "aud": GOOGLE_TOKEN_URL, "iat": now, "exp": now + 3600},
        private_key,
        algorithm="RS256",
        headers={"kid": str(key.get("private_key_id") or "")} if key.get("private_key_id") else None,
    )
    response = _send(
        "POST",
        GOOGLE_TOKEN_URL,
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion},
    )
    if response.status_code >= 400:
        try:
            body = response.json()
        except ValueError:
            body = {}
        error = str((body or {}).get("error") or "")
        description = str((body or {}).get("error_description") or "")
        client_id = str(key.get("client_id") or "")
        if error == "unauthorized_client":
            reason = (
                f"domain-wide delegation is not set up for this service account. In the Google Admin console open "
                f"Security → Access and data control → API controls → Manage Domain Wide Delegation, add the client ID "
                f"{client_id} with the scope {scope}"
            )
        elif "Invalid email" in description or "User ID" in description:
            reason = f"there is no Workspace user {subject}; enter an existing user's email"
        elif "Invalid JWT Signature" in description or error == "invalid_client":
            reason = "the service account key was deleted or disabled; create a new JSON key"
        else:
            reason = description or error or f"HTTP {response.status_code}"
        raise ConnectorSignInError(f"Google sign-in refused ({response.status_code}{', ' + error if error else ''}): {reason}.")
    token = str(response.json().get("access_token") or "")
    if not token:
        raise ConnectorSignInError("Google sign-in answered without an access token.")
    return base_url, {"Authorization": f"Bearer {token}"}, ""


# ── Sign-in of the HK-00.03.44 connectors ───────────────────────────────────────────────────────────────────────

_OKTA_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_GITHUB_ORG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_GCP_REGION = re.compile(r"^(global|[a-z]+-[a-z]+\d{1,2})$")
_CHATGPT_WORKSPACE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
GITHUB_API_VERSION = "2022-11-28"
OKTA_SCOPES = "okta.logs.read okta.apps.read"
GOOGLE_CLOUD_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
#: The metadata server of a Google Cloud VM or GKE pod (workload identity): fixed, link-local, never from the config.
GCP_METADATA_TOKEN_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"  # nosec B105 - a URL, not a password


def okta_host(connector_config: dict[str, Any]) -> str:
    raw = str(connector_config.get("okta_domain") or connector_config.get("base_url") or "").strip().lower()
    host = raw.removeprefix("https://").split("/")[0]
    host = host.removesuffix("-admin.okta.com") + ".okta.com" if host.endswith("-admin.okta.com") else host
    return host if _OKTA_HOST.match(host) else ""


def vertex_region(connector_config: dict[str, Any]) -> str:
    region = str(connector_config.get("region") or "").strip().lower()
    return region if _GCP_REGION.match(region) else ""


ZOOM_TOKEN_URL = "https://zoom.us/oauth/token"


def zoom_access_token(
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
    destination_source: str,
) -> tuple[str, str]:
    """Zoom Server-to-Server OAuth (grant_type=account_credentials): the connector's own app, never a server-wide token.
    Answers (token, "") or ("", what is wrong in plain words)."""

    account_id = _first_non_empty(connector_config, ["account_id"]) or _first_non_empty(secrets, ["account_id"])
    client_id = _first_non_empty(connector_config, ["client_id"]) or _first_non_empty(secrets, ["client_id"])
    client_secret = _first_non_empty(secrets, ["client_secret"])
    if not account_id or not client_id or not client_secret:
        return "", "Zoom: enter the Server-to-Server OAuth app's account ID, client ID and client secret."
    basic = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
    response = _send(
        "POST",
        ZOOM_TOKEN_URL,
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        headers={"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"},
        data={"grant_type": "account_credentials", "account_id": account_id},
    )
    if response.status_code >= 400:
        try:
            reason = str((response.json() or {}).get("reason") or (response.json() or {}).get("error") or "")
        except ValueError:
            reason = ""
        hint = f" ({reason[:160]})" if reason else ""
        return "", f"Zoom refused the sign-in ({response.status_code}){hint}. Check the account ID, client ID and secret of the Server-to-Server OAuth app, and that the app is activated."
    try:
        token = str(response.json().get("access_token") or "").strip()
    except (ValueError, AttributeError):
        token = ""
    return (token, "") if token else ("", "Zoom: the sign-in answered no access token.")


def new_connector_config_problem(provider_key: str, connector_config: dict[str, Any]) -> str:
    """What is wrong with the form's settings of an HK-00.03.44 connector, in plain words ("" when nothing is)."""

    if provider_key == "okta" and not okta_host(connector_config):
        return "Okta: enter your Okta domain, for example acme.okta.com (the address you sign in to Okta at, without -admin)."
    if provider_key == "github_copilot" and not _GITHUB_ORG.match(str(connector_config.get("org") or "").strip()):
        return "GitHub Copilot: enter the organization's name as it appears in github.com/<organization> (letters, digits and hyphens)."
    if provider_key == "chatgpt_enterprise" and not _CHATGPT_WORKSPACE.match(str(connector_config.get("workspace_id") or "").strip()):
        return "ChatGPT Enterprise: enter the workspace ID (admin console → Settings → Workspace → General)."
    if provider_key == "sentinel":
        if not _GUID.match(str(connector_config.get("workspace_id") or "").strip()):
            return "Microsoft Sentinel: enter the Log Analytics Workspace ID, a GUID from the workspace's Overview page."
        if not _GUID.match(str(connector_config.get("tenant_id") or "").strip()):
            return "Microsoft Sentinel: enter the Directory (tenant) ID, a GUID from the app registration's Overview page."
    if provider_key == "splunk":
        base = str(connector_config.get("base_url") or "").strip()
        if not base.lower().startswith("https://"):
            return "Splunk: enter the REST API address, https://<host>:8089 (Splunk Cloud: https://<stack>.splunkcloud.com:8089)."
        if str(connector_config.get("spl_query") or "").strip():
            from app.services.connector_query_reads import QueryRefusedError, saved_spl

            try:
                saved_spl(connector_config)
            except QueryRefusedError as exc:
                return str(exc)
    if provider_key == "vertex_ai":
        if not _GCP_PROJECT.match(str(connector_config.get("project_id") or "").strip()):
            return "Vertex AI: enter the project ID (not its name or number), for example acme-ai-prod."
        if not vertex_region(connector_config):
            return "Vertex AI: enter the region of your endpoints, for example us-central1 or europe-west4 (or global)."
    return ""


def _filled(values: dict[str, Any], *keys: str) -> bool:
    return any(str(values.get(key) or "").strip() for key in keys)


def _credentials_problem(provider: ProviderDefinition, connector_config: dict[str, Any], secrets: dict[str, Any]) -> str:
    """What the provider's sign-in still needs, in plain words ("" when it has what it reads). Each rule reads the same
    keys as the sign-in itself (_authenticate_http, _authenticate_new, aws_client_from_connector), older names included,
    so a connector that can sign in is never refused here."""

    key = provider.key
    mode = provider.auth_mode
    token = _filled(secrets, "access_token", "token")
    if is_microsoft_graph_provider(key):
        if token:
            return ""
        tenant = _filled(secrets, "tenant_id") or _filled(connector_config, "tenant_id")
        client = _filled(secrets, "client_id") or _filled(connector_config, "client_id")
        certificate = _filled(secrets, "certificate_pem") and _filled(secrets, "private_key_pem")
        if not tenant or not client or not (certificate or _filled(secrets, "client_secret", "client_assertion", "client_certificate_assertion")):
            return f"{provider.display_name}: enter the Directory (tenant) ID, the Application (client) ID and a client secret (or a certificate and its private key) of your app registration."
        return ""
    if mode == "aws_sdk":
        if not _filled(secrets, "access_key_id", "aws_access_key_id") or not _filled(secrets, "secret_access_key", "aws_secret_access_key"):
            return "AWS: enter the access key ID and the secret access key of the Hawk AI IAM user."
        return ""
    if mode == "azure_arm":
        if not _filled(secrets, "client_secret"):
            return f"{provider.display_name}: enter the client secret of the app registration."
        return ""
    if mode == "google_service_account":
        return "" if _filled(secrets, "service_account_json") or token else f"{provider.display_name}: paste the service account's JSON key."
    if mode == "google_cloud":
        if str(connector_config.get("auth_method") or "").strip() == "workload_identity" or _filled(secrets, "service_account_json"):
            return ""
        return "Vertex AI: paste the service account's JSON key, or choose workload identity."
    if mode == "jira_basic":
        if not _filled(secrets, "email", "username") or not _filled(secrets, "api_token", "token"):
            return "Jira: enter the Atlassian account email and its API token."
        return ""
    if mode in {"anthropic_key", "gemini_api_key"}:
        return "" if _filled(secrets, "api_key", "token") else f"{provider.display_name}: enter the API key."
    if mode == "netskope_token":
        return "" if _filled(secrets, "api_token", "access_token", "api_key", "token") else "Netskope: enter the REST API v2 token."
    if mode == "zoom_s2s":
        if not _filled(connector_config, "account_id") or not (_filled(connector_config, "client_id") or _filled(secrets, "client_id")) or not _filled(secrets, "client_secret"):
            return "Zoom: enter the Server-to-Server OAuth app's account ID, client ID and client secret."
        return ""
    if mode in {"zscaler_oneapi", "crowdstrike_client_credentials"}:
        client = _filled(secrets, "client_id") or (mode == "zscaler_oneapi" and _filled(connector_config, "client_id"))
        if not client or not _filled(secrets, "client_secret"):
            return f"{provider.display_name}: enter the API client ID and its secret."
        return ""
    if mode == "sailpoint_client_credentials":
        if _sailpoint_api_variant(connector_config, secrets) == "iiq_scim":
            if (_filled(secrets, "username", "user", "client_id") and _filled(secrets, "password", "api_key", "client_secret")) or _filled(secrets, "access_token", "token", "api_key"):
                return ""
            return "SailPoint IdentityIQ: enter the user and password of an account that may read the SCIM API."
        if not _filled(secrets, "client_id") or not _filled(secrets, "client_secret"):
            return "SailPoint Identity Security Cloud: enter the personal access token's client ID and secret."
        return ""
    if mode == "checkmarx_one_oauth":
        if token or _filled(secrets, "api_key", "refresh_token") or (_filled(secrets, "client_id") and _filled(secrets, "client_secret")):
            return ""
        return "Checkmarx One: enter an API key, or an OAuth client ID and secret."
    if mode == "edgegrid":
        if not (_filled(secrets, "client_token") and _filled(secrets, "client_secret") and _filled(secrets, "access_token")):
            return "Akamai: enter the API client's client token, client secret and access token."
        return ""
    if mode == "cyberark_logon":
        if token:
            return ""
        if cyberark_variant(connector_config) == "privilege_cloud":
            client = _filled(secrets, "client_id") or _filled(connector_config, "client_id")
            if not client or not _filled(secrets, "client_secret"):
                return "CyberArk Privilege Cloud: enter the service user and its password (or a session token)."
            return ""
        if not _filled(secrets, "username") or not _filled(secrets, "password"):
            return "CyberArk: enter the CyberArk user and password (or a session token)."
        return ""
    if mode == "okta_token":
        if _filled(secrets, "api_token", "token") or (_filled(secrets, "private_key") and (_filled(secrets, "client_id") or _filled(connector_config, "client_id"))):
            return ""
        return "Okta: enter an API token, or the client ID and private key of an API service app."
    if mode == "chatgpt_compliance":
        return "" if _filled(secrets, "api_key", "access_token", "token") else "ChatGPT Enterprise: enter the Compliance API key."
    if mode == "github":
        if token or (_filled(secrets, "private_key") and (_filled(connector_config, "app_id") or _filled(secrets, "app_id"))):
            return ""
        return "GitHub Copilot: enter a fine-grained token, or the App ID and private key of a GitHub App."
    if mode == "loganalytics":
        client = _filled(connector_config, "client_id") or _filled(secrets, "client_id")
        if not client or not _filled(secrets, "client_secret"):
            return "Microsoft Sentinel: enter the app registration's Application (client) ID and client secret."
        return ""
    if mode == "splunk_token":
        return "" if _filled(secrets, "api_token", "token", "access_token") else "Splunk: enter an authentication token."
    if key == "slack":
        return "" if _filled(secrets, "access_token", "api_key", "token") else "Slack: enter the Org Owner's user token (xoxp-…)."
    if _filled(secrets, "access_token", "api_key", "token"):
        return ""
    return f"{provider.display_name}: enter the access token or API key."


def connector_setup_problems(provider_key: str, connector_config: dict[str, Any] | None, secrets: dict[str, Any] | None) -> list[str]:
    """What a connector of a known provider lacks before it can sign in at all, in plain words (empty when nothing):
    a required setting of the form left empty (for the sign-in chosen) and the credentials its sign-in reads. The API
    refuses such a connector (422) when it is created or its settings change; the console's form checks the same
    first. A value in the wrong form (an Okta domain, a GUID) is said by the form and, plainly, by the first pull."""

    provider = PROVIDERS.get(str(provider_key or "").strip().lower())
    if provider is None or not provider.supports_live_pull:
        return []
    config = dict(connector_config or {})
    secret_values = dict(secrets or {})
    problems: list[str] = []
    fields = provider_setup_fields(provider.key)
    by_key = {field["key"]: field for field in fields}
    # A pre-issued token signs in by itself: the Google admin or mailbox to act as is then not used, nor is the
    # Checkmarx tenant (an API key names its own tenant and region).
    exempt: set[str] = set()
    if provider.auth_mode == "google_service_account" and not _filled(secret_values, "service_account_json") and _filled(secret_values, "access_token", "token"):
        exempt |= {"admin_email", "mailbox"}
    if provider.key == "checkmarx" and _filled(secret_values, "api_key", "refresh_token", "access_token", "token"):
        exempt |= {"tenant_name"}

    def chosen(field_key: str) -> str:
        value = str(config.get(field_key) or "").strip()
        if value:
            return value
        options = (by_key.get(field_key) or {}).get("options") or []
        return str(options[0]["value"]) if options else ""

    for field in fields:
        if field["target"] != "config" or not field.get("required") or field.get("kind") == "select" or field["key"] in exempt:
            continue
        if any(chosen(other) != expected for other, expected in (field.get("show_when") or {}).items()):
            continue
        # A setting the sign-in also takes from the secrets (Azure's tenant and client), or an address given as the
        # base URL (Netskope's tenant, Okta's domain, saved so before those fields existed).
        if _filled(config, field["key"]) or _filled(secret_values, field["key"]):
            continue
        if field["key"] in {"tenant", "okta_domain"} and _filled(config, "base_url"):
            continue
        problems.append(f"{provider.display_name}: {field['label']} is required.")
    credentials = _credentials_problem(provider, config, secret_values)
    if credentials:
        problems.append(credentials)
    return problems


def _load_rsa_key(raw: str) -> Any:
    """A private key pasted as PEM, or as a JWK (Okta's admin console offers both)."""

    text = str(raw or "").strip()
    if text.startswith("{"):
        import json as _json

        from jwt.algorithms import RSAAlgorithm

        return RSAAlgorithm.from_jwk(_json.loads(text))
    if "PRIVATE KEY" not in text:
        raise ConnectorSignInError("the private key must be the PEM file (the text that starts with BEGIN PRIVATE KEY) or the JWK the vendor gave.")
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(text.encode(), password=None)


def _okta_oauth_token(base_url: str, secrets: dict[str, Any], connector_config: dict[str, Any], *, destination_policy: OutboundDestinationPolicy, destination_source: str) -> str:
    """Okta API service app: client credentials with private_key_jwt (developer.okta.com, "Implement OAuth for Okta with a
    service app"): a JWT signed with the app's key (iss = sub = client ID, aud = the org's /oauth2/v1/token)."""

    import time as _time
    import uuid as _uuid

    import jwt as _jwt

    client_id = _first_non_empty(secrets, ["client_id"]) or _first_non_empty(connector_config, ["client_id"]) or ""
    token_url = f"{base_url}/oauth2/v1/token"
    try:
        key = _load_rsa_key(str(secrets.get("private_key") or ""))
    except ConnectorSignInError as exc:
        raise ConnectorSignInError(f"Okta: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a key that does not parse
        raise ConnectorSignInError("Okta: the private key could not be read. Paste the PEM or JWK of the service app's key pair.") from exc
    now = int(_time.time())
    key_id = _first_non_empty(connector_config, ["key_id"]) or _first_non_empty(secrets, ["key_id"])
    assertion = _jwt.encode(
        {"iss": client_id, "sub": client_id, "aud": token_url, "iat": now, "exp": now + 300, "jti": str(_uuid.uuid4())},
        key,
        algorithm="RS256",
        headers={"kid": key_id} if key_id else None,
    )
    response = _send(
        "POST",
        token_url,
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        headers={"Accept": "application/json"},
        data={
            "grant_type": "client_credentials",
            "scope": OKTA_SCOPES,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
        },
    )
    if response.status_code >= 400:
        try:
            body = response.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        error = str(body.get("error") or "")
        description = str(body.get("error_description") or "")
        if error == "invalid_scope":
            reason = f"the app has not been granted its scopes. In the Admin Console open Applications → the service app → Okta API Scopes and Grant okta.logs.read and okta.apps.read ({description})"
        elif "dpop" in error.lower() or "dpop" in description.lower():
            reason = "the app requires DPoP. Open Applications → the service app → General → Client Credentials → Edit and clear Require Demonstrating Proof of Possession (DPoP) header in token requests"
        elif error == "invalid_client":
            reason = f"the client ID or key was not accepted: check the Client ID and that the public key of this private key is on the app (General → Public keys) and Active ({description})"
        else:
            reason = description or error or f"HTTP {response.status_code}"
        raise ConnectorSignInError(f"Okta sign-in refused ({response.status_code}{', ' + error if error else ''}): {reason}.")
    token = str(response.json().get("access_token") or "")
    if not token:
        raise ConnectorSignInError("Okta sign-in answered without an access token.")
    return token


def _github_app_token(base_url: str, org: str, secrets: dict[str, Any], connector_config: dict[str, Any], *, destination_policy: OutboundDestinationPolicy, destination_source: str) -> str:
    """A GitHub App's installation token (docs.github.com, "Authenticating as a GitHub App installation"): a JWT signed with
    the app's key (iss = app ID, at most 10 minutes), the organization's installation, then an hour's token for it."""

    import time as _time

    import jwt as _jwt

    app_id = _first_non_empty(connector_config, ["app_id"]) or _first_non_empty(secrets, ["app_id"]) or ""
    try:
        key = _load_rsa_key(str(secrets.get("private_key") or ""))
    except ConnectorSignInError as exc:
        raise ConnectorSignInError(f"GitHub: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise ConnectorSignInError("GitHub: the private key could not be read. Paste the .pem file GitHub downloaded for the app.") from exc
    now = int(_time.time())
    app_jwt = _jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, key, algorithm="RS256")
    headers = {"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
    installation = _first_non_empty(connector_config, ["installation_id"])
    if not installation:
        found = _send("GET", f"{base_url}/orgs/{org}/installation", source=destination_source, policy=destination_policy, timeout=20.0, headers=headers)
        if found.status_code == 401:
            raise ConnectorSignInError("GitHub refused the app's sign-in (401): check the App ID and that the private key is one of the app's (Settings → Developer settings → GitHub Apps → the app → Private keys).")
        if found.status_code == 404:
            raise ConnectorSignInError(f"GitHub: the app is not installed on the organization {org}. Install it there (the app's page → Install App) with the permissions GitHub Copilot Business (read) and Administration (read).")
        found.raise_for_status()
        installation = str(found.json().get("id") or "")
    issued = _send("POST", f"{base_url}/app/installations/{installation}/access_tokens", source=destination_source, policy=destination_policy, timeout=20.0, headers=headers)
    if issued.status_code >= 400:
        raise ConnectorSignInError(f"GitHub refused an installation token ({issued.status_code}): check the App ID, the private key and the installation ID.")
    token = str(issued.json().get("token") or "")
    if not token:
        raise ConnectorSignInError("GitHub answered without an installation token.")
    return token


def _google_cloud_token(connector_config: dict[str, Any], secrets: dict[str, Any], *, destination_policy: OutboundDestinationPolicy, destination_source: str) -> str:
    """Vertex AI: a service account's own token (no domain-wide delegation, no subject) for the cloud-platform scope, as
    the Google Workspace connector signs its JWT; or the workload identity of the Google Cloud server Hawk AI runs on."""

    import json as _json
    import time as _time

    import jwt as _jwt

    if str(connector_config.get("auth_method") or "").strip() == "workload_identity":
        # The metadata server answers only on Google Cloud (GCE, GKE with Workload Identity, Cloud Run): a fixed
        # link-local address no connector setting can change, asked without redirects.
        try:
            with httpx.Client(timeout=5.0, follow_redirects=False, trust_env=False) as client:  # noqa: S113
                answer = client.get(GCP_METADATA_TOKEN_URL, params={"scopes": GOOGLE_CLOUD_SCOPE}, headers={"Metadata-Flavor": "Google"})
        except httpx.HTTPError as exc:
            raise ConnectorSignInError("Vertex AI: workload identity needs Hawk AI to run on Google Cloud (the metadata server did not answer). Use a service account key instead.") from exc
        if answer.status_code != 200:
            raise ConnectorSignInError(f"Vertex AI: the metadata server refused a token ({answer.status_code}). Check that the server's service account is allowed (Workload Identity on GKE).")
        token = str(answer.json().get("access_token") or "")
        if not token:
            raise ConnectorSignInError("Vertex AI: the metadata server answered without an access token.")
        return token
    raw = secrets.get("service_account_json")
    if not raw:
        raise ConnectorSignInError("Vertex AI: paste the service account's JSON key, or choose workload identity.")
    try:
        key = raw if isinstance(raw, dict) else _json.loads(str(raw))
    except ValueError as exc:
        raise ConnectorSignInError("Vertex AI: the service account key is not valid JSON. Paste the whole .json file Google downloaded.") from exc
    client_email = str(key.get("client_email") or "").strip()
    private_key = str(key.get("private_key") or "")
    if key.get("type") != "service_account" or not client_email or "PRIVATE KEY" not in private_key:
        raise ConnectorSignInError("Vertex AI: the JSON is not a service account key (it needs type service_account, client_email and private_key).")
    now = int(_time.time())
    assertion = _jwt.encode(
        {"iss": client_email, "scope": GOOGLE_CLOUD_SCOPE, "aud": GOOGLE_TOKEN_URL, "iat": now, "exp": now + 3600},
        private_key,
        algorithm="RS256",
        headers={"kid": str(key.get("private_key_id") or "")} if key.get("private_key_id") else None,
    )
    response = _send(
        "POST",
        GOOGLE_TOKEN_URL,
        source=destination_source,
        policy=destination_policy,
        timeout=20.0,
        data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion},
    )
    if response.status_code >= 400:
        try:
            body = response.json()
        except ValueError:
            body = {}
        error = str((body or {}).get("error") or "")
        description = str((body or {}).get("error_description") or "")
        if "Invalid JWT Signature" in description or error == "invalid_client":
            reason = "the service account key was deleted or disabled; create a new JSON key (IAM & Admin → Service accounts → Keys)"
        else:
            reason = description or error or f"HTTP {response.status_code}"
        raise ConnectorSignInError(f"Google sign-in refused ({response.status_code}{', ' + error if error else ''}): {reason}.")
    token = str(response.json().get("access_token") or "")
    if not token:
        raise ConnectorSignInError("Google sign-in answered without an access token.")
    return token


def _authenticate_new(
    provider: ProviderDefinition,
    base_url: str,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
    destination_source: str,
) -> tuple[str, dict[str, str], str] | None:
    """Sign-in of the HK-00.03.44 connectors (None for the others)."""

    mode = provider.auth_mode
    if mode not in {"okta_token", "chatgpt_compliance", "github", "loganalytics", "splunk_token", "google_cloud", "zoom_s2s"}:
        return None
    if mode == "zoom_s2s":
        token, problem = zoom_access_token(connector_config, secrets, destination_policy=destination_policy, destination_source=destination_source)
        return (base_url, {"Authorization": f"Bearer {token}", "Accept": "application/json"}, "") if token else ("", {}, problem)
    problem = new_connector_config_problem(provider.key, connector_config)
    if problem:
        return "", {}, problem
    if mode == "okta_token":
        token = _first_non_empty(secrets, ["api_token", "token"])
        if token:
            return base_url, {"Authorization": f"SSWS {token.removeprefix('SSWS ').strip()}", "Accept": "application/json"}, ""
        if _first_non_empty(secrets, ["private_key"]) and (_first_non_empty(secrets, ["client_id"]) or _first_non_empty(connector_config, ["client_id"])):
            token = _okta_oauth_token(base_url, secrets, connector_config, destination_policy=destination_policy, destination_source=destination_source)
            return base_url, {"Authorization": f"Bearer {token}", "Accept": "application/json"}, ""
        return "", {}, "Okta: enter an API token, or the client ID and private key of an API service app."
    if mode == "chatgpt_compliance":
        token = _first_non_empty(secrets, ["api_key", "access_token", "token"])
        if not token:
            return "", {}, "ChatGPT Enterprise: enter the Compliance API key."
        return base_url, {"Authorization": f"Bearer {token}"}, ""
    if mode == "github":
        org = str(connector_config.get("org") or "").strip()
        github_headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": GITHUB_API_VERSION}
        token = _first_non_empty(secrets, ["access_token", "token"])
        if token:
            return base_url, {**github_headers, "Authorization": f"Bearer {token}"}, ""
        if _first_non_empty(secrets, ["private_key"]) and (_first_non_empty(connector_config, ["app_id"]) or _first_non_empty(secrets, ["app_id"])):
            token = _github_app_token(base_url, org, secrets, connector_config, destination_policy=destination_policy, destination_source=destination_source)
            return base_url, {**github_headers, "Authorization": f"Bearer {token}"}, ""
        return "", {}, "GitHub Copilot: enter a fine-grained token, or the App ID and private key of a GitHub App installed on the organization."
    if mode == "loganalytics":
        client_id = _first_non_empty(connector_config, ["client_id"]) or _first_non_empty(secrets, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        if not client_id or not client_secret:
            return "", {}, "Microsoft Sentinel: enter the app registration's Application (client) ID and client secret."
        tenant_id = str(connector_config.get("tenant_id") or "").strip()
        token = _oauth_client_credentials_token(
            token_url=f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            client_id=client_id,
            client_secret=client_secret,
            scope="https://api.loganalytics.io/.default",
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""
    if mode == "splunk_token":
        token = _first_non_empty(secrets, ["api_token", "token", "access_token"])
        if not token:
            return "", {}, "Splunk: enter an authentication token (Settings → Tokens)."
        return base_url, {"Authorization": f"Bearer {token.removeprefix('Bearer ').strip()}"}, ""
    token = _google_cloud_token(connector_config, secrets, destination_policy=destination_policy, destination_source=destination_source)
    return base_url, {"Authorization": f"Bearer {token}"}, ""


def _authenticate_http(
    provider: ProviderDefinition,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
) -> tuple[str, dict[str, str], str]:
    base_url = provider_base_url(provider, connector_config)
    if not base_url:
        return "", {}, f"{provider.display_name}: enter the address of your {provider.display_name} (base URL)."
    if not base_url.lower().startswith("https://"):
        return "", {}, "Transport security violation: base_url must use HTTPS/TLS."
    if provider.key == "microsoft_defender" and base_url.lower().endswith("/security"):
        # Saved by HK-00.03.29 and earlier as the Graph security root; the reads now name /security themselves.
        base_url = base_url[: -len("/security")]
    destination_source = _monitoring_destination_source(provider.key)
    destination_policy.validate(base_url, source=destination_source)

    if is_microsoft_graph_provider(provider.key):
        # Prefer OAuth client credentials for enterprise Microsoft Graph deployments.
        existing_token = _first_non_empty(secrets, ["access_token", "token"])
        if existing_token:
            return base_url, {"Authorization": f"Bearer {existing_token}"}, ""

        tenant_id = _first_non_empty(secrets, ["tenant_id"]) or _first_non_empty(connector_config, ["tenant_id"])
        client_id = _first_non_empty(secrets, ["client_id"]) or _first_non_empty(connector_config, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        client_assertion = _first_non_empty(secrets, ["client_assertion", "client_certificate_assertion"])
        client_assertion_type = _first_non_empty(
            secrets,
            ["client_assertion_type"],
        ) or "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        certificate_pem = _first_non_empty(secrets, ["certificate_pem"])
        private_key_pem = _first_non_empty(secrets, ["private_key_pem"])
        if not tenant_id or not client_id or (not client_secret and not client_assertion and not (certificate_pem and private_key_pem)):
            return "", {}, "Missing Microsoft Graph credentials. Provide access_token or tenant_id + client_id + (client_secret, or certificate_pem + private_key_pem)."

        token_url = _resolve_endpoint(microsoft_token_url(provider.key, connector_config, tenant_id), connector_config).strip()
        if not token_url.lower().startswith("https://"):
            return "", {}, "Transport security violation: token_url must use HTTPS/TLS."
        if not client_secret and certificate_pem and private_key_pem:
            # Certificate credentials: a fresh assertion (ten minutes) for this token request, signed with the key.
            from app.services.m365_graph_client import GraphCredentials, build_client_assertion

            try:
                client_assertion = build_client_assertion(
                    GraphCredentials(directory_tenant_id=tenant_id, client_id=client_id, certificate_pem=certificate_pem, private_key_pem=private_key_pem),
                    audience=token_url,
                )
            except Exception as exc:  # noqa: BLE001 - never echo the key
                return "", {}, f"{provider.display_name}: the certificate could not be read ({type(exc).__name__}). Paste the PEM certificate and its PEM private key."
            client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

        token = _oauth_client_credentials_token(
            token_url=token_url,
            client_id=client_id,
            client_secret=client_secret,
            client_assertion=client_assertion,
            client_assertion_type=client_assertion_type,
            scope=microsoft_graph_scope(base_url),
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    signed_in = _authenticate_new(provider, base_url, connector_config, secrets, destination_policy=destination_policy, destination_source=destination_source)
    if signed_in is not None:
        return signed_in

    if provider.auth_mode == "google_service_account":
        return _google_service_account_auth(provider, base_url, connector_config, secrets, destination_policy, destination_source)

    if provider.auth_mode == "azure_arm":
        tenant_id = _first_non_empty(connector_config, ["tenant_id"]) or _first_non_empty(secrets, ["tenant_id"])
        client_id = _first_non_empty(connector_config, ["client_id"]) or _first_non_empty(secrets, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        missing = [label for label, value in (("Directory (tenant) ID", tenant_id), ("Application (client) ID", client_id), ("client secret", client_secret), ("subscription ID", _first_non_empty(connector_config, ["subscription_id"]))) if not value]
        if missing:
            legacy = " The connector was saved with an endpoint and API key; Azure lists AI resources and deployments through Azure Resource Manager, so enter an app registration instead." if _first_non_empty(secrets, ["api_key", "access_token", "token"]) else ""
            return "", {}, f"{provider.display_name}: missing {', '.join(missing)}.{legacy}"
        token = _oauth_client_credentials_token(
            token_url=f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            client_id=client_id,
            client_secret=client_secret,
            scope="https://management.azure.com/.default",
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    if provider.auth_mode == "netskope_token":
        token = _first_non_empty(secrets, ["api_token", "access_token", "api_key", "token"])
        if not token:
            return "", {}, "Missing Netskope REST API v2 token."
        return base_url, {"Netskope-Api-Token": token}, ""

    if provider.auth_mode == "zscaler_oneapi":
        client_id = _first_non_empty(secrets, ["client_id"]) or _first_non_empty(connector_config, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        if not _first_non_empty(connector_config, ["vanity_domain"]) or not client_id or not client_secret:
            return "", {}, "Zscaler: enter the ZIdentity vanity domain, the API client ID and its secret (Zscaler OneAPI). The legacy ZIA API key is not supported."
        token = _oauth_client_credentials_token(
            token_url=_zscaler_token_url(connector_config),
            client_id=client_id,
            client_secret=client_secret,
            destination_policy=destination_policy,
            destination_source=destination_source,
            extra_form={"audience": "https://api.zscaler.com"},
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    if provider.key == "slack":
        token = _first_non_empty(secrets, ["access_token", "api_key", "token"])
        if not token:
            return "", {}, "Missing Slack user token (xoxp-…)."
        if token.startswith("xoxb-"):
            return "", {}, (
                "Slack: this is a bot token (xoxb-…). The Audit Logs API takes only a user token (xoxp-…) of the "
                "Enterprise organization's Owner, from an app installed on the organization with the scope auditlogs:read."
            )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    if provider.auth_mode == "jira_basic":
        email = _first_non_empty(secrets, ["email", "username"])
        token = _first_non_empty(secrets, ["api_token", "token"])
        if not email or not token:
            return "", {}, "Missing Jira email/api_token credentials."
        auth_value = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("utf-8")
        return base_url, {"Authorization": f"Basic {auth_value}"}, ""

    if provider.auth_mode == "anthropic_key":
        api_key = _first_non_empty(secrets, ["api_key", "token"])
        if not api_key:
            return "", {}, "Missing Anthropic API key."
        return base_url, {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, ""

    if provider.auth_mode == "gemini_api_key":
        api_key = _first_non_empty(secrets, ["api_key", "token"])
        if not api_key:
            return "", {}, "Missing Gemini API key."
        return base_url, {"x-goog-api-key": api_key}, ""

    if provider.auth_mode == "openai_admin":
        token = _first_non_empty(secrets, ["access_token", "api_key", "token"])
        if not token:
            return "", {}, "Missing OpenAI admin key/token."
        headers = {"Authorization": f"Bearer {token}"}
        org_id = _first_non_empty(secrets, ["organization_id", "org_id"])
        if org_id:
            headers["OpenAI-Organization"] = org_id
        return base_url, headers, ""

    if provider.auth_mode == "sailpoint_client_credentials":
        variant = _sailpoint_api_variant(connector_config, secrets)
        if variant == "iiq_scim":
            username = _first_non_empty(secrets, ["username", "user", "client_id"])
            password_or_key = _first_non_empty(secrets, ["password", "api_key", "client_secret"])
            bearer_token = _first_non_empty(secrets, ["access_token", "token", "api_key"])
            auth_scheme = str(connector_config.get("auth_scheme") or secrets.get("auth_scheme") or "").strip().lower()

            if username and password_or_key:
                basic_value = base64.b64encode(f"{username}:{password_or_key}".encode("utf-8")).decode("utf-8")
                return base_url, {"Authorization": f"Basic {basic_value}"}, ""
            if bearer_token:
                if auth_scheme == "x_api_key":
                    header_name = str(connector_config.get("api_key_header") or secrets.get("api_key_header") or "X-API-Key").strip()
                    return base_url, {header_name: bearer_token}, ""
                return base_url, {"Authorization": f"Bearer {bearer_token}"}, ""
            return "", {}, (
                "Missing SailPoint IdentityIQ SCIM credentials. Provide username+password/api_key "
                "or bearer token/api_key."
            )

        client_id = _first_non_empty(secrets, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        if not client_id or not client_secret:
            return "", {}, "Missing SailPoint client credentials."
        token_path = str(connector_config.get("token_path") or "/oauth/token")
        scope = _first_non_empty(secrets, ["scope"])
        token = _oauth_client_credentials_token(
            token_url=f"{base_url}{token_path}",
            client_id=client_id,
            client_secret=client_secret,
            scope=scope,
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    if provider.auth_mode == "crowdstrike_client_credentials":
        client_id = _first_non_empty(secrets, ["client_id"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        if not client_id or not client_secret:
            return "", {}, "Missing CrowdStrike client credentials."
        token_path = str(connector_config.get("token_path") or "/oauth2/token")
        token = _oauth_client_credentials_token(
            token_url=f"{base_url}{token_path}",
            client_id=client_id,
            client_secret=client_secret,
            scope=None,
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": f"Bearer {token}"}, ""

    if provider.auth_mode == "checkmarx_one_oauth":
        existing_token = _first_non_empty(secrets, ["access_token", "token"])
        has_oauth_credentials = bool(
            (_first_non_empty(secrets, ["client_id"]) and _first_non_empty(secrets, ["client_secret"]))
            or _first_non_empty(secrets, ["api_key", "refresh_token"])
        )
        if existing_token and not has_oauth_credentials:
            return base_url, {"Authorization": f"Bearer {existing_token}"}, ""

        from app.services.checkmarx_one_service import create_client_from_connector_config, CheckmarxAuthError
        try:
            cx_client = create_client_from_connector_config(
                connector_config,
                secrets,
                destination_policy=destination_policy,
            )
            token = cx_client.authenticate()
            # Use the CxOne API URL as base, not the generic base_url
            return cx_client.api_url, {"Authorization": f"Bearer {token}"}, ""
        except (ValueError, CheckmarxAuthError) as exc:
            return "", {}, f"Checkmarx One authentication failed: {exc}"

    if provider.auth_mode == "edgegrid":
        client_token = _first_non_empty(secrets, ["client_token"])
        client_secret = _first_non_empty(secrets, ["client_secret"])
        access_token = _first_non_empty(secrets, ["access_token"])
        if not client_token or not client_secret or not access_token:
            return "", {}, "Akamai: enter the API client's client token, client secret and access token (Identity & access → API clients → the client → Credentials)."
        if not urlsplit(base_url).netloc.lower().endswith(".akamaiapis.net"):
            return "", {}, "Akamai: the address is the API client's host, https://akab-….luna.akamaiapis.net."
        headers = SignedHeaders({"Accept": "application/json"})
        headers.auth = EdgeGridAuth(client_token=client_token, client_secret=client_secret, access_token=access_token)
        return base_url, headers, ""

    if provider.auth_mode == "cyberark_logon":
        token = _first_non_empty(secrets, ["access_token", "token"])
        if cyberark_variant(connector_config) == "privilege_cloud":
            # Privilege Cloud (Shared Services): a platform token from the Identity tenant, sent as a Bearer token.
            if token:
                return base_url, {"Authorization": f"Bearer {token.removeprefix('Bearer ').strip()}"}, ""
            identity = cyberark_identity_url(connector_config)
            client_id = _first_non_empty(secrets, ["client_id"]) or _first_non_empty(connector_config, ["client_id"])
            client_secret = _first_non_empty(secrets, ["client_secret"])
            if not identity or not client_id or not client_secret:
                return "", {}, (
                    "CyberArk Privilege Cloud: enter the Identity tenant (https://<tenant>.id.cyberark.cloud) and the client ID "
                    "and secret of a service user (OAuth2 confidential client) that can read the Safes to monitor."
                )
            token = _oauth_client_credentials_token(
                token_url=f"{identity}/oauth2/platformtoken",
                client_id=client_id,
                client_secret=client_secret,
                destination_policy=destination_policy,
                destination_source=destination_source,
            )
            return base_url, {"Authorization": f"Bearer {token}"}, ""
        if token:
            return base_url, {"Authorization": token}, ""
        username = _first_non_empty(secrets, ["username"])
        password = _first_non_empty(secrets, ["password"])
        if not username or not password:
            return "", {}, "Missing CyberArk token or username/password."
        logon_path = str(connector_config.get("logon_path") or "/PasswordVault/API/Auth/CyberArk/Logon")
        token = _cyberark_logon_token(
            base_url=base_url,
            username=username,
            password=password,
            logon_path=logon_path,
            destination_policy=destination_policy,
            destination_source=destination_source,
        )
        return base_url, {"Authorization": token}, ""

    token = _first_non_empty(secrets, ["access_token", "api_key", "token"])
    if not token:
        return "", {}, "Missing bearer token/api key."
    return base_url, {"Authorization": f"Bearer {token}"}, ""


def explain_connector_error(provider: ProviderDefinition | None, exc: BaseException, *, what: str = "", permission: str = "", not_found: str = "") -> str:
    """One failed read or sign-in, in words a person can act on: what was refused, by whom, and what to change."""

    from app.services.outbound_destination_policy import OutboundDestinationPolicyError

    name = provider.display_name if provider else "The provider"
    target = f" to {what}" if what else ""
    if isinstance(exc, OutboundDestinationPolicyError):
        code = str(exc)
        if code.startswith("destination_not_allowed:"):
            _, source, origin = code.split(":", 2)
            return (
                f"Hawk AI may not send {name} credentials to {origin}: that address is not one it knows for {name}. "
                f"If the address is right, an administrator adds it to OUTBOUND_DESTINATION_ALLOWLIST in deploy/.env "
                f'(for example {{"{source}": ["{origin}"]}}) and restarts Hawk AI.'
            )
        if code.startswith("dns_resolution_failed"):
            return f"Could not find the address of {name}'s server (DNS lookup failed). Check the address, and Settings → Network & proxy if this server reaches the internet through a proxy."
        if code.startswith("non_public_address"):
            return f"{name}'s address is a private or internal network address; Hawk AI sends connector credentials only to public addresses."
        if code == "https_required":
            return f"{name}'s address must start with https://."
        return f"Hawk AI refused to contact {name}: {code}."
    if isinstance(exc, VendorMalformedError):
        return f"{name} answered{target} with something Hawk AI cannot read ({exc}): not the answer its API documents. Nothing from this read was kept; the next pull tries again."
    if isinstance(exc, VendorRefusedError):
        hints = {
            "missing_scope": f"the token lacks the scope {exc.needed or 'this read needs'}",
            "not_allowed_token_type": "this read takes a different kind of token (Slack's Audit Logs API takes only an Enterprise organization Owner's user token, xoxp-…)",
            "feature_not_enabled": "the feature is not available on this plan (Slack's Audit Logs API needs Slack Enterprise)",
            "invalid_auth": "the token is not valid (revoked or mistyped)",
            "not_authed": "no token was accepted",
            "token_revoked": "the token was revoked",
            "account_inactive": "the token's user or app is deactivated",
            "ekm_access_denied": "Enterprise Key Management denied access",
        }
        grant = f" Grant {permission}." if permission and exc.code in {"missing_scope", "not_allowed_token_type"} else ""
        return f"{name} refused{target} ({exc.code}): {hints.get(exc.code, 'see the code')}.{grant}"
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code if exc.response is not None else 0
        vendor_message = ""
        try:
            body = exc.response.json()
            if isinstance(body, dict):
                err = body.get("error")
                if isinstance(err, dict):
                    vendor_message = str(err.get("message") or err.get("code") or "")
                elif isinstance(err, str):
                    vendor_message = str(body.get("error_description") or body.get("message") or err)
                else:
                    vendor_message = str(body.get("message") or body.get("errorSummary") or "")
        except Exception:  # noqa: BLE001
            vendor_message = ""
        if not vendor_message and exc.response is not None and "xml" in str(exc.response.headers.get("content-type") or ""):
            # Splunk answers its REST errors in XML: <response><messages><msg type="ERROR">…</msg></messages></response>
            found = re.search(r"<msg[^>]*>([^<]{1,300})</msg>", exc.response.text or "")
            vendor_message = found.group(1).strip() if found else ""
        if code == 403 and _connector_http.rate_limited_403(exc.response):
            return f"{name} is limiting requests (403, rate limit){target}; the next pull carries on from where this one stopped."
        said = f' ({name} said: "{vendor_message[:240]}")' if vendor_message else ""
        if code == 401:
            return f"{name} answered 401{target}: the credentials were not accepted.{said}"
        if code == 403:
            if permission:
                grant = permission
                if provider is not None and is_microsoft_graph_provider(provider.key):
                    grant += " (Entra admin center → App registrations → your app → API permissions → Add → Microsoft Graph → Application permissions, then Grant admin consent)"
                return f"{name} answered 403{target}: the connection lacks {permission}. Grant {grant}.{said}"
            return f"{name} answered 403{target}: the credentials lack a permission for this read.{said}"
        if code == 404:
            if not_found:
                return f"{name} answered 404{target}: {not_found}{said}"
            return f"{name} answered 404{target}: the address was not found. Check the base URL or region.{said}"
        if code == 429:
            return f"{name} is limiting requests (429){target}; the next pull tries again."
        if code >= 500:
            return f"{name} had an error ({code}){target}; the next pull tries again.{said}"
        return f"{name} answered {code}{target}.{said}"
    if isinstance(exc, httpx.TransportError):
        host = ""
        try:
            host = exc.request.url.host
        except Exception:  # noqa: BLE001
            host = ""
        where = host or f"{name}'s server"
        text = str(exc)
        if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text.lower():
            return (
                f"The certificate of {where} is not trusted. If a company proxy inspects HTTPS, add its CA certificate "
                "under Settings → Network & proxy → Trusted certificates."
            )
        if isinstance(exc, httpx.TimeoutException):
            return f"Timed out connecting to {where}. Check this server's internet access and Settings → Network & proxy."
        if isinstance(exc, httpx.ProxyError):
            return f"The proxy refused the connection to {where}: {text[:200]}. Check Settings → Network & proxy."
        return f"Could not connect to {where} ({text[:200] or type(exc).__name__}). Check this server's internet access and Settings → Network & proxy."
    return _unexplained_error(exc)


def _unexplained_error(exc: BaseException) -> str:
    """Any other failure: Hawk AI's own errors and invalid values are written for a person and are shown (secrets
    redacted); anything else (a library's or the database's error, whose text can carry hosts, paths or statements) is
    shown by its kind only, the whole error going to the server log."""

    from app.core.log_config import logged_failure, redact_text

    if isinstance(exc, ValueError) or type(exc).__module__.startswith("app."):
        return redact_text(str(exc), max_len=500) or type(exc).__name__
    return f"{logged_failure(exc, what='Connector read failed', logger=logger)}; the details are in the server log."


_ITEM_ID_KEYS = ("id", "uuid", "_id", "key", "name", "Id", "ID")
_ITEM_TITLE_KEYS = ("title", "displayName", "display_name", "name", "summary", "activityDisplayName", "appDisplayName", "app_name", "event_name", "action", "model", "description", "hostname", "app", "key", "eventType", "type", "value")
_ITEM_URL_KEYS = ("alertWebUrl", "incidentWebUrl", "webUrl", "falcon_host_link", "html_url", "self", "url", "link")
_ITEM_TIME_KEYS = ("lastUpdateDateTime", "createdDateTime", "activityDateTime", "lastModifiedDateTime", "updatedAt", "createdAt", "created", "created_timestamp", "creationDate", "timestamp", "time", "observed_time", "last_seen", "start")
_ITEM_SECRET_WORDS = ("token", "secret", "password", "apikey", "api_key", "credential", "private_key")


def _scalar_details(record: dict[str, Any], *, limit: int = 30) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in record.items():
        if len(out) >= limit:
            break
        lowered = str(key).lower()
        if any(word in lowered for word in _ITEM_SECRET_WORDS) or lowered in {"body", "content", "message", "prompt", "raw"}:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[str(key)] = value[:300] if isinstance(value, str) else value
    return out


def _record_item(provider: ProviderDefinition, mapping: SignalMapping, record: dict[str, Any], *, details: dict[str, Any]) -> dict[str, Any]:
    external_id = ""
    if mapping.id_fields:
        # A usage or cost bucket: the same bucket (start, model, project or workspace, key) read again updates its row.
        parts = [f"{k}={record.get(k)}" for k in mapping.id_fields if record.get(k) not in (None, "")]
        if parts:
            external_id = hashlib.sha256("|".join([mapping.signal_key, *parts]).encode("utf-8")).hexdigest()[:32]
    if not external_id:
        external_id = next((str(record[k]) for k in _ITEM_ID_KEYS if isinstance(record.get(k), (str, int)) and str(record.get(k)).strip()), "")
    if not external_id:
        import json as _json

        external_id = hashlib.sha256(_json.dumps(record, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]
    title = next((str(record[k]) for k in _ITEM_TITLE_KEYS if isinstance(record.get(k), str) and record.get(k).strip()), "") or external_id
    status_value = record.get("status")
    if isinstance(status_value, dict):
        status_value = status_value.get("errorCode") if status_value.get("errorCode") not in (None, 0) else "ok"
    severity_value = record.get("severity")
    if not isinstance(severity_value, str):
        severity_value = record.get("severity_name") or record.get("severityLevel") or record.get("risk_level")
    return {
        "item_type": mapping.signal_key,
        "external_id": external_id[:255],
        "title": title[:500],
        "severity": str(severity_value).lower() if isinstance(severity_value, str) else "",
        "status": str(status_value)[:64] if isinstance(status_value, (str, int)) else "",
        "category": str(record.get("category") or record.get("serviceSource") or record.get("appcategory") or record.get("kind") or record.get("applicationName") or "")[:128],
        "url": next((str(record[k]) for k in _ITEM_URL_KEYS if isinstance(record.get(k), str) and str(record.get(k)).startswith("https://")), ""),
        "observed_at": next((str(record[k]) for k in _ITEM_TIME_KEYS if isinstance(record.get(k), str) and record.get(k)), ""),
        "details": details,
    }


def _vendor_refusal(payload: Any) -> str:
    """Slack (and a few others) answer 200 with {"ok": false, "error": "..."}: a refusal all the same."""

    if isinstance(payload, dict) and payload.get("ok") is False:
        return str(payload.get("error") or "refused")
    return ""


class VendorMalformedError(RuntimeError):
    """The vendor answered 200 with something that is not what its API documents (not JSON, no list of records)."""


class VendorRefusedError(RuntimeError):
    """The vendor answered 200 but said no (Slack's {"ok": false, "error": "missing_scope"})."""

    def __init__(self, code: str, needed: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.needed = needed


def _with_query(url: str, **params: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    query.extend((k, v) for k, v in params.items())
    return urlunsplit(parts._replace(query=urlencode(query, safe="[]$,:'()")))


def _query_int(url: str, name: str, default: int = 0) -> int:
    from urllib.parse import parse_qsl

    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key == name and value.strip().lstrip("-").isdigit():
            return int(value)
    return default


def _without_query(url: str, *names: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlunsplit

    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in names]
    return urlunsplit(parts._replace(query=urlencode(query, safe="[]$,:'()")))


def _link_next(link_header: str) -> str:
    """The rel="next" target of an RFC 8288 Link header (Okta, GitHub): <https://…>; rel="next", <…>; rel="self"."""

    for part in str(link_header or "").split(","):
        found = re.match(r'\s*<([^>]+)>\s*;(.*)$', part)
        if found and re.search(r'rel\s*=\s*"?([^";]*\s)?next(\s[^";]*)?"?', found.group(2)):
            return found.group(1).strip()
    return ""


def _next_page_url(mapping: SignalMapping, url: str, payload: Any, records_on_page: int, link_header: str = "") -> str | None:
    """The next page of one read, as the vendor says it (same origin only)."""

    paging = mapping.paging
    if paging == "link":
        # Okta's System Log always links a next page while polling; an empty page is the end of what exists now.
        link = _link_next(link_header)
        if not records_on_page or not link.lower().startswith("https://") or _origin(link).lower() != _origin(url).lower():
            return None
        return link
    if paging == "limit_offset":
        # SailPoint Identity Security Cloud: a bare array; a full page (limit rows) means there may be more.
        limit = _query_int(url, "limit")
        if not records_on_page or (limit and records_on_page < limit):
            return None
        return _with_query(url, offset=str(_query_int(url, "offset") + records_on_page))
    if not isinstance(payload, dict):
        return None
    if paging == "odata":
        link = payload.get("@odata.nextLink") or payload.get("nextLink")
        if not isinstance(link, str) or not link.strip():
            return None
        if not link.lower().startswith("https://") and mapping.next_link_base:
            # CyberArk answers a relative nextLink ("api/Accounts?offset=…"), relative to {base}/PasswordVault/.
            from urllib.parse import urljoin

            link = urljoin(f"{_origin(url)}{mapping.next_link_base}", link.lstrip("/"))
        if link.lower().startswith("https://") and _origin(link).lower() == _origin(url).lower():
            return link
        return None
    if paging == "google":
        token = payload.get("nextPageToken")
        return _with_query(url, pageToken=str(token)) if token else None
    if paging == "openai_page":
        token = payload.get("next_page")
        return _with_query(url, page=str(token)) if payload.get("has_more") and token else None
    if paging == "after_id":
        last = payload.get("last_id")
        if payload.get("has_more") and last:
            # OpenAI's list reads take ?after=, Anthropic's ?after_id=.
            key = "after_id" if "after_id" in url or "anthropic" in url else "after"
            return _with_query(url, **{key: str(last)})
        return None
    if paging == "slack":
        meta = payload.get("response_metadata")
        cursor = meta.get("next_cursor") if isinstance(meta, dict) else None
        return _with_query(url, cursor=str(cursor)) if cursor else None
    if paging == "start_at":
        if payload.get("isLast") is True or not records_on_page:
            return None
        start = int(payload.get("startAt") or 0) + records_on_page
        total = payload.get("total")
        if isinstance(total, int) and start >= total:
            return None
        return _with_query(url, startAt=str(start))
    if paging == "offset":
        # CrowdStrike: meta.pagination {offset, limit, total}; Jira audit: offset/limit/total at the top. The next
        # offset is counted from the offset this page was asked for (CrowdStrike's meta.pagination.offset is not
        # documented as the next one), and CrowdStrike's query reads stop at offset + limit = 10,000.
        meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        pagination = meta.get("pagination") if isinstance(meta.get("pagination"), dict) else payload
        total = pagination.get("total")
        if not records_on_page:
            return None
        nxt = _query_int(url, "offset") + records_on_page
        if isinstance(total, int) and nxt >= total:
            return None
        if mapping.offset_limit and nxt + _query_int(url, "limit", 1) > mapping.offset_limit:
            return None
        return _with_query(url, offset=str(nxt))
    if paging == "scim":
        # SCIM 2.0 (RFC 7644 §3.4.2.4): startIndex is 1-based; totalResults is the number of matching resources.
        if not records_on_page:
            return None
        start = int(payload.get("startIndex") or _query_int(url, "startIndex", 1))
        nxt = start + records_on_page
        total = payload.get("totalResults")
        if isinstance(total, int) and nxt > total:
            return None
        return _with_query(url, startIndex=str(nxt))
    if paging == "netskope":
        # The data-export iterator answers up to 10,000 records a call; a full page means more are waiting.
        return _with_query(url, operation="next") if records_on_page >= NETSKOPE_PAGE else None
    if paging == "zoom":
        token = payload.get("next_page_token")
        return _with_query(url, next_page_token=str(token)) if isinstance(token, str) and token.strip() else None
    if paging == "fortios":
        # FortiOS log API: start (offset) and rows; a full page means there may be more. A session_id it answers
        # keeps the next pages on the same result set.
        rows = _query_int(url, "rows")
        if not records_on_page or (rows and records_on_page < rows):
            return None
        session = payload.get("session_id")
        extra = {"session_id": str(session)} if isinstance(session, (int, str)) and str(session).strip() else {}
        return _with_query(url, start=str(_query_int(url, "start") + records_on_page), **extra)
    if paging == "akamai_siem":
        meta = payload.get("_meta") if isinstance(payload.get("_meta"), dict) else {}
        limit = int(meta.get("limit") or _query_int(url, "limit") or 0)
        offset = meta.get("offset")
        if not offset or not records_on_page or (limit and records_on_page < limit):
            return None
        return _with_query(_without_query(url, "from", "to"), offset=str(offset))
    return None


NETSKOPE_PAGE = 10000


def _flatten(records: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for record in records:
        inner = record.get(key)
        if not isinstance(inner, list):
            continue
        parent = {k: v for k, v in record.items() if k != key and isinstance(v, (str, int, float, bool))}
        for row in inner:
            if isinstance(row, dict):
                merged = {**{f"bucket_{k}" if k in row else k: v for k, v in parent.items()}, **row}
                out.append(merged)
    return out


def _epoch_iso(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number > 1e12:  # milliseconds
        number /= 1000
    return datetime.fromtimestamp(number, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if number > 0 else ""


def _normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    """Lift the fields a person reads (who, what, when, which app) out of the vendors' nested shapes, keeping the
    record: Google activity (id/actor/events), Azure Resource Manager (properties, sku), Slack and OpenAI audit
    entries (actor, entity/app), usage buckets (epoch times)."""

    out = dict(record)
    rid = record.get("id")
    if isinstance(rid, dict):  # Google Reports activity
        out["id"] = f"{rid.get('time', '')}-{rid.get('uniqueQualifier', '')}"
        out.setdefault("time", rid.get("time"))
        out.setdefault("applicationName", rid.get("applicationName"))
    actor = record.get("actor")
    if isinstance(actor, dict):
        user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
        session = actor.get("session") if isinstance(actor.get("session"), dict) else {}
        session_user = session.get("user") if isinstance(session.get("user"), dict) else {}
        api_key = actor.get("api_key") if isinstance(actor.get("api_key"), dict) else {}
        api_key_user = api_key.get("user") if isinstance(api_key.get("user"), dict) else {}
        email = actor.get("email") or user.get("email") or session_user.get("email") or api_key_user.get("email")
        if not email and isinstance(actor.get("alternateId"), str) and "@" in actor["alternateId"]:
            email = actor["alternateId"]  # Okta System Log
        if email:
            out.setdefault("actor_email", email)
    elif isinstance(actor, str) and actor:
        out.setdefault("actor_login", actor)  # GitHub audit log
    targets = record.get("target")
    if isinstance(targets, list) and record.get("eventType"):  # Okta System Log
        names = [str(t.get("displayName") or "") for t in targets if isinstance(t, dict) and t.get("displayName")]
        if names:
            out.setdefault("target_names", ", ".join(names[:10]))
        outcome = record.get("outcome")
        if isinstance(outcome, dict) and outcome.get("result"):
            out.setdefault("outcome_result", outcome.get("result"))
        client = record.get("client")
        if isinstance(client, dict) and client.get("ipAddress"):
            out.setdefault("client_ip", client.get("ipAddress"))
        if record.get("displayMessage") and not out.get("title"):
            apps = [str(t.get("displayName")) for t in targets if isinstance(t, dict) and t.get("type") == "AppInstance" and t.get("displayName")]
            out["title"] = f"{record['displayMessage']}: {apps[0]}" if apps else str(record["displayMessage"])
        if record.get("published"):
            out.setdefault("observed_time", record.get("published"))
    events = record.get("events")
    if isinstance(events, list) and events and isinstance(events[0], dict):
        first = events[0]
        out.setdefault("event_name", first.get("name"))
        out.setdefault("event_type", first.get("type"))
        for param in first.get("parameters") or []:
            if isinstance(param, dict) and param.get("name"):
                value = param.get("value", param.get("intValue", param.get("boolValue")))
                if value is None and isinstance(param.get("multiValue"), list):
                    value = ", ".join(str(v) for v in param["multiValue"][:10])
                if isinstance(value, (str, int, float, bool)):
                    out.setdefault(str(param["name"]), value)
        subject = out.get("app_name") or out.get("doc_title")
        if first.get("name") and not out.get("title"):
            out["title"] = f"{first.get('name')}: {subject}" if subject else str(first.get("name"))
    entity = record.get("entity")
    if isinstance(entity, dict):  # Slack audit
        out.setdefault("entity_type", entity.get("type"))
        for kind in ("app", "workspace", "user", "channel", "file", "workflow"):
            inner = entity.get(kind)
            if isinstance(inner, dict) and inner.get("name"):
                out.setdefault(f"{kind}_name", inner.get("name"))
                if kind == "app" and isinstance(inner.get("scopes"), list):
                    out.setdefault("app_scopes", ", ".join(str(x) for x in inner["scopes"][:30]))
    props = record.get("properties")
    if isinstance(props, dict):  # Azure Resource Manager
        for key, value in props.items():
            if isinstance(value, (str, int, float, bool)):
                out.setdefault(key, value)
        model = props.get("model")
        if isinstance(model, dict):
            out.setdefault("model", "/".join(str(model.get(k)) for k in ("name", "version") if model.get(k)))
    sku = record.get("sku")
    if isinstance(sku, dict) and sku.get("name"):
        out.setdefault("sku_name", sku.get("name"))
    for key in ("effective_at", "date_create", "start_time", "bucket_start_time", "created_at"):
        if isinstance(record.get(key), (int, float)) and not out.get("observed_time"):
            out["observed_time"] = _epoch_iso(record[key])
    return out


def _matches(record: dict[str, Any], words: tuple[str, ...], fields: tuple[str, ...], *, whole_words: bool = False) -> bool:
    values = [record.get(f) for f in fields] if fields else list(record.values())
    text = " ".join(str(v) for v in values if isinstance(v, (str, int))).lower()
    if whole_words:
        return any(re.search(r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])", text) for word in words)
    return any(word.lower() in text for word in words)


def _fetch_raw(
    provider: ProviderDefinition,
    mapping: SignalMapping,
    *,
    url: str,
    headers: dict[str, str],
    destination_policy: OutboundDestinationPolicy,
    outcome: dict[str, Any] | None = None,
    base_url: str = "",
    max_pages: int | None = None,
    window_bounds: tuple[datetime, datetime] | None = None,
) -> list[dict[str, Any]]:
    """Every record of one read (flattened and normalized, not yet filtered by match_any), following the vendor's
    next pages (same origin only) until there are none or the read's safety cap (max_records, or max_pages pages) is
    reached. ``outcome`` is told whether the read was read to its end (``complete``), where it stopped
    (``next_url``), and the newest and oldest values of the read's cursor field among the records."""

    records: list[dict[str, Any]] = []
    next_url: str | None = url
    pages = 0
    page_cap = max(1, int(max_pages or MAX_PAGES_PER_READ))
    source = _monitoring_destination_source(provider.key)
    complete = True
    while next_url:
        if len(records) >= mapping.max_records or pages >= page_cap:
            complete = False
            break
        pages += 1
        response = _send("GET", next_url, source=source, policy=destination_policy, headers=headers)
        response.raise_for_status()
        try:
            payload = _response_payload(response, mapping)
        except ValueError as exc:
            raise VendorMalformedError("not JSON") from exc
        if not isinstance(payload, (dict, list)) or (
            mapping.list_key and isinstance(payload, dict) and payload.get(mapping.list_key) is not None and not isinstance(payload.get(mapping.list_key), list)
        ):
            raise VendorMalformedError(f"no list of records{' under ' + mapping.list_key if mapping.list_key else ''}")
        refused = _vendor_refusal(payload)
        if refused:
            needed = payload.get("needed") if isinstance(payload, dict) else ""
            raise VendorRefusedError(refused, str(needed or ""))
        page = _extract_records(payload, mapping.list_key)
        if mapping.detail_endpoint and page:
            ids = [str(row.get("value") if "value" in row and len(row) == 1 else row.get("id") or "") for row in page]
            ids = [i for i in ids if i]
            if ids:
                parts = urlsplit(next_url)
                detail = _send(
                    "POST",
                    f"{parts.scheme}://{parts.netloc}{mapping.detail_endpoint}",
                    source=source,
                    policy=destination_policy,
                    headers={**headers, "Content-Type": "application/json"},
                    json={mapping.detail_body_key: ids},
                )
                detail.raise_for_status()
                page = _extract_records(detail.json(), mapping.list_key)
        following = _next_page_url(mapping, next_url, payload, len(page), _response_link(response))
        if window_bounds is not None:
            # Newest first, no server-side time filter: keep the window's records; a record from before the window
            # means every later page is older still.
            start, end = window_bounds
            kept_page: list[dict[str, Any]] = []
            for row in page:
                moment = record_moment(mapping, row)
                if moment is not None and moment < start:
                    following = None
                    continue
                if moment is not None and moment > end:
                    continue
                kept_page.append(row)
            page = kept_page
        records.extend(page)
        if following and mapping.paging == "netskope":
            # Netskope says how long to wait before asking the iterator again (wait_time, in seconds).
            try:
                wait = float(payload.get("wait_time") or 0) if isinstance(payload, dict) else 0.0
            except (TypeError, ValueError):
                wait = 0.0
            if wait > 0:
                _pause(min(wait, 30.0))
        next_url = following
    if mapping.detail_get and records:
        if len(records) > mapping.detail_max:
            complete = False
            records = records[: mapping.detail_max]
        records = _fetch_details(provider, mapping, records, base_url=base_url or _origin(url), headers=headers, destination_policy=destination_policy)
    if outcome is not None:
        newest: datetime | None = None
        oldest: datetime | None = None
        if mapping.cursor_field:
            for row in records:
                moment = record_moment(mapping, row)
                if moment is None:
                    continue
                newest = moment if newest is None or moment > newest else newest
                oldest = moment if oldest is None or moment < oldest else oldest
        outcome.update(complete=complete, next_url=next_url if not complete else None, newest=newest, oldest=oldest, pages=pages)
    if mapping.flatten_key:
        records = _flatten(records, mapping.flatten_key)
    return [_apply_paths(mapping, _normalize_record(row)) for row in records]


def fortios_time(record: dict[str, Any]) -> datetime | None:
    """When a FortiOS log record happened: eventtime (epoch seconds, ms, µs or ns, by its size), else date + time
    with the record's tz (+0100), else UTC."""

    raw = str(record.get("eventtime") or "").strip()
    if raw.isdigit():
        number = int(raw)
        for limit, divisor in ((10**17, 10**9), (10**14, 10**6), (10**11, 10**3)):
            if number > limit:
                return datetime.fromtimestamp(number / divisor, tz=timezone.utc)
        return datetime.fromtimestamp(number, tz=timezone.utc) if number > 0 else None
    date, clock = str(record.get("date") or "").strip(), str(record.get("time") or "").strip()
    if not date or not clock:
        return None
    zone = str(record.get("tz") or "").strip().strip('"')
    offset = zone if re.fullmatch(r"[+-]\d{4}", zone) else "Z"
    return _parse_time(f"{date}T{clock}{offset}")


def record_moment(mapping: SignalMapping, row: dict[str, Any]) -> datetime | None:
    """The time a raw record of this read stands at (its cursor field)."""

    if mapping.paging == "fortios":
        return fortios_time(row)
    return _parse_time(_dig(row, mapping.cursor_field)) if mapping.cursor_field else None


def _response_link(response: Any) -> str:
    headers = getattr(response, "headers", None)
    try:
        return str(headers.get("Link") or headers.get("link") or "") if headers is not None else ""
    except Exception:  # noqa: BLE001
        return ""


def _apply_paths(mapping: SignalMapping, record: dict[str, Any]) -> dict[str, Any]:
    """A read's nested id and title (id_path, title_path), and its cursor time as observed_time."""

    if mapping.id_path:
        value = _dig(record, mapping.id_path)
        if isinstance(value, (str, int)) and str(value).strip():
            record["id"] = str(value)
    if mapping.title_path:
        value = _dig(record, mapping.title_path)
        if isinstance(value, (str, int)) and str(value).strip():
            record["title"] = str(value)
    if mapping.paging == "fortios" and not record.get("log_time"):
        moment = fortios_time(record)
        if moment is not None:
            record["log_time"] = _iso(moment)
    if mapping.cursor_field and not record.get("observed_time"):
        moment = _parse_time(_dig(record, mapping.cursor_field))
        if moment is not None:
            record["observed_time"] = _iso(moment)
    return record


def _fetch_records(
    provider: ProviderDefinition,
    mapping: SignalMapping,
    *,
    url: str,
    headers: dict[str, str],
    destination_policy: OutboundDestinationPolicy,
    outcome: dict[str, Any] | None = None,
    base_url: str = "",
    max_pages: int | None = None,
) -> list[dict[str, Any]]:
    """The records of one read (see _fetch_raw), keeping only those naming one of match_any."""

    records = _fetch_raw(provider, mapping, url=url, headers=headers, destination_policy=destination_policy, outcome=outcome, base_url=base_url, max_pages=max_pages)
    if mapping.match_any:
        records = [row for row in records if _matches(row, mapping.match_any, mapping.match_fields, whole_words=mapping.match_whole_words)]
    return records


def _response_payload(response: Any, mapping: SignalMapping) -> Any:
    if mapping.paging != "akamai_siem":
        return response.json()
    # Akamai SIEM answers one JSON object per line: the security events, then {total, offset, limit}.
    import json as _json

    rows: list[Any] = []
    for line in str(response.text or "").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(_json.loads(line))
            except ValueError:
                continue
    meta = rows.pop() if rows and isinstance(rows[-1], dict) and "offset" in rows[-1] else {}
    return {"events": [row for row in rows if isinstance(row, dict)], "_meta": meta}


def _fetch_details(
    provider: ProviderDefinition,
    mapping: SignalMapping,
    records: list[dict[str, Any]],
    *,
    base_url: str,
    headers: dict[str, str],
    destination_policy: OutboundDestinationPolicy,
) -> list[dict[str, Any]]:
    """One GET per record for what the list leaves out (Gmail's messages.list answers ids only: the Subject, From, To
    and Date headers come from messages.get with format=metadata)."""

    from urllib.parse import quote

    source = _monitoring_destination_source(provider.key)
    out: list[dict[str, Any]] = []
    for row in records:
        rid = str(row.get("id") or "").strip()
        if not rid:
            continue
        response = _send("GET", f"{base_url}{mapping.detail_get.replace('{{id}}', quote(rid, safe=''))}", source=source, policy=destination_policy, headers=headers)
        if response.status_code == 404:  # gone since it was listed
            continue
        response.raise_for_status()
        detail = response.json()
        if isinstance(detail, dict):
            out.append(_message_metadata(detail) if provider.key == "gmail" else detail)
    return out


def _message_metadata(message: dict[str, Any]) -> dict[str, Any]:
    """A Gmail message as metadata only: its ids, labels, size and the Subject/From/To/Date headers."""

    out: dict[str, Any] = {k: message.get(k) for k in ("id", "threadId", "labelIds", "internalDate", "sizeEstimate") if k in message}
    headers = (message.get("payload") or {}).get("headers") if isinstance(message.get("payload"), dict) else None
    for header in headers or []:
        if isinstance(header, dict) and str(header.get("name") or "").lower() in {"subject", "from", "to", "date"}:
            out[str(header["name"]).lower()] = str(header.get("value") or "")[:500]
    if isinstance(out.get("labelIds"), list):
        out["labelIds"] = ", ".join(str(x) for x in out["labelIds"][:20])
    if out.get("subject"):
        out["title"] = out["subject"]
    if out.get("internalDate"):
        out["observed_time"] = _epoch_iso(out["internalDate"])
    return out


def _dig(record: dict[str, Any], path: str) -> Any:
    """A field of a record, dotted for nested ones (Google Reports: id.time)."""

    value: Any = record
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


# ── Incremental cursors ─────────────────────────────────────────────────────────────────────────────────────────
#
# Each timed read keeps where it got to in the connector's metadata_json.pull_state["reads"][<key>], as Microsoft
# Defender for Endpoint does: {"since": ISO, "until": ISO (a backlog still to read), "hwm": ISO}. The first pull looks
# back lookback_days (7); later pulls read everything newer than the cursor less an overlap (records that arrive late
# are not lost; reading one twice updates it in place). A read that reaches its safety cap carries on from there at
# the next pull instead of dropping the rest: a newest-first read keeps its "since" and reads below the oldest record
# it got ("until"), an oldest-first read moves "since" to the newest record it got.

CURSOR_FIRST_LOOKBACK_DAYS = 7
CURSOR_MAX_AGE_DAYS = 30
MAX_PAGES_PER_READ = 200
#: A capped unordered read is halved until its window is this short.
UNORDERED_MIN_WINDOW = timedelta(minutes=1)


@dataclass
class ReadWindow:
    since: datetime
    until: datetime
    hwm: datetime | None = None
    started: bool = False
    #: A piece of a capped unordered read (cursor_order "none"): when it is done, the read goes on from its end.
    split: bool = False


def _parse_time(value: Any) -> datetime | None:
    """A record's time: ISO 8601 (Graph's 7 fractional digits, offsets with or without a colon) or epoch seconds or
    milliseconds."""

    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", value.strip())):
        number = float(value)
        if number > 1e12:
            number /= 1000
        return datetime.fromtimestamp(number, tz=timezone.utc) if number > 0 else None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace(" ", "T", 1) if re.match(r"\d{4}-\d\d-\d\d \d", value.strip()) else value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lookback_days(connector_config: dict[str, Any]) -> int:
    try:
        return max(1, min(int(connector_config.get("lookback_days") or CURSOR_FIRST_LOOKBACK_DAYS), CURSOR_MAX_AGE_DAYS))
    except (TypeError, ValueError):
        return CURSOR_FIRST_LOOKBACK_DAYS


def read_state_key(provider_key: str, endpoint: str) -> str:
    return hashlib.sha256(f"{provider_key}|{endpoint}".encode("utf-8")).hexdigest()[:16]


def _is_timed(mapping: SignalMapping) -> bool:
    return bool(mapping.cursor_field) or mapping.paging == "netskope" or "{{since_" in mapping.endpoint or "{{until_" in mapping.endpoint


def read_window(entry: Any, *, now: datetime, lookback_days: int, max_age_seconds: int = 0) -> ReadWindow:
    entry = entry if isinstance(entry, dict) else {}
    floor = now - (timedelta(seconds=max_age_seconds) if max_age_seconds else timedelta(days=CURSOR_MAX_AGE_DAYS))
    since = _parse_time(entry.get("since")) or (now - timedelta(days=lookback_days))
    since = min(max(since, floor), now)
    until = _parse_time(entry.get("until"))
    if until is None or until <= since or until > now:
        until = now
    return ReadWindow(since=since, until=until, hwm=_parse_time(entry.get("hwm")), started=bool(entry.get("started")), split=bool(entry.get("split")) and until < now)


def window_fields(window: ReadWindow) -> dict[str, str]:
    """The {{since_*}} and {{until_*}} templates of one read."""

    since, until = window.since, window.until
    return {
        "since_iso": _iso(since),
        "since_unix": str(int(since.timestamp())),
        "since_ms": str(int(since.timestamp() * 1000)),
        "since_date": since.strftime("%Y-%m-%d"),
        "until_iso": _iso(until),
        "until_unix": str(int(until.timestamp())),
        "until_ms": str(int(until.timestamp() * 1000)),
        "until_date": until.strftime("%Y-%m-%d"),
    }


def advance_window(mapping: SignalMapping, window: ReadWindow, outcome: dict[str, Any], *, now: datetime) -> dict[str, Any]:
    """Where the read starts next time, after a successful read."""

    if mapping.paging == "netskope":
        # Netskope's iterator remembers where the index stopped; the first pull starts it at the lookback time.
        return {"started": True}
    overlap = timedelta(seconds=max(0, int(mapping.cursor_overlap)))
    floor = now - (timedelta(seconds=mapping.cursor_max_age_seconds) if mapping.cursor_max_age_seconds else timedelta(days=CURSOR_MAX_AGE_DAYS))
    newest, oldest = outcome.get("newest"), outcome.get("oldest")
    if mapping.cursor_order == "none":
        # No order: a capped read says nothing about which records of the window were read (HK-00.03.71: Graph
        # alerts_v2 used to be read as newest first and lost the rest of a busy window).
        if outcome.get("complete", True):
            if window.split:
                return {"since": _iso(window.until)}
            return {"since": _iso(max(min(window.until, now) - overlap, floor))}
        span = window.until - window.since
        if span > UNORDERED_MIN_WINDOW:
            return {"since": _iso(window.since), "until": _iso(window.since + span / 2), "split": True}
        # A window of a minute holds more than the cap: its first records are kept and the read goes on.
        logger.warning("Connector read capped within one minute", extra={"reason_code": "cursor_window_full", "endpoint": mapping.endpoint.split("?")[0]})
        return {"since": _iso(window.until)}
    if outcome.get("complete", True):
        top = window.hwm or window.until
        return {"since": _iso(max(min(top, now) - overlap, floor))}
    if mapping.cursor_order == "asc":
        since = newest if newest is not None and newest > window.since else window.since
        return {"since": _iso(max(since, floor))}
    # Newest first and capped: the records between "since" and the oldest one read are next.
    hwm = window.hwm or window.until
    if oldest is None or oldest >= window.until:
        oldest = window.until - timedelta(seconds=1)
    if oldest <= window.since:
        return {"since": _iso(max(min(hwm, now) - overlap, floor))}
    return {"since": _iso(window.since), "until": _iso(oldest), "hwm": _iso(hwm)}


# ── One HTTP client per pull ────────────────────────────────────────────────────────────────────────────────────

_PULL_HTTP: contextvars.ContextVar[ConnectorHttp | None] = contextvars.ContextVar("connector_pull_http", default=None)


@contextmanager
def connector_http_session(policy: OutboundDestinationPolicy, *, source: str, verify: Any = True) -> Iterator[ConnectorHttp]:
    """The client the requests of one pull (or Test connection, or health probe) share; see connector_http.py."""

    current = _PULL_HTTP.get()
    if current is not None and current.policy is policy and current.verify is verify:
        yield current
        return
    http = ConnectorHttp(policy=policy, source=source, verify=verify)
    token = _PULL_HTTP.set(http)
    try:
        yield http
    finally:
        _PULL_HTTP.reset(token)
        http.close()


def _send(
    method: str,
    url: str,
    *,
    source: str,
    policy: OutboundDestinationPolicy,
    timeout: float = 30.0,
    retry: bool = True,
    retry_if: Any = None,
    **kwargs: Any,
) -> Any:
    """One request of a connector, through the pull's client when there is one (retries, Retry-After, timeouts; the
    destination policy checked on the request and each redirect)."""

    signer = getattr(kwargs.get("headers"), "auth", None)
    if signer is not None:
        # Signed per request (Akamai EdgeGrid): the signature covers the path, the query and a fresh timestamp.
        kwargs["headers"] = dict(kwargs["headers"])
        kwargs["auth"] = signer
    http = _PULL_HTTP.get()
    if http is not None and http.policy is policy:
        return http.request(method, url, timeout=timeout, retry=retry, retry_if=retry_if, **kwargs)
    with ConnectorHttp(policy=policy, source=source) as one:
        return one.request(method, url, timeout=timeout, retry=retry, retry_if=retry_if, **kwargs)


def _pause(seconds: float) -> None:
    http = _PULL_HTTP.get()
    if http is not None:
        http.sleep(seconds)
    else:
        _connector_http._sleep(seconds)


class SignedHeaders(dict):
    """Headers whose requests are also signed one by one (``auth``: an httpx.Auth)."""

    auth: Any = None


class EdgeGridAuth(httpx.Auth):
    """Akamai EdgeGrid (EG1-HMAC-SHA256), as techdocs.akamai.com/developer/docs/authenticate-with-edgegrid describes:
    the signing key is HMAC-SHA256(client_secret, timestamp) in base64; the signature is HMAC-SHA256(signing key, the
    tab-joined method, scheme, host, path and query, canonical headers (none), the body's SHA-256 in base64 (POST
    only) and the Authorization header so far) in base64."""

    MAX_BODY = 131072

    def __init__(self, *, client_token: str, client_secret: str, access_token: str) -> None:
        self.client_token, self.client_secret, self.access_token = client_token, client_secret, access_token

    def header(self, method: str, url: str, body: bytes = b"", *, timestamp: str | None = None, nonce: str | None = None) -> str:
        import hmac
        import uuid

        moment = timestamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H:%M:%S+0000")
        unsigned = f"EG1-HMAC-SHA256 client_token={self.client_token};access_token={self.access_token};timestamp={moment};nonce={nonce or uuid.uuid4()};"
        parts = urlsplit(url)
        content_hash = ""
        if method.upper() == "POST" and body:
            content_hash = base64.b64encode(hashlib.sha256(body[: self.MAX_BODY]).digest()).decode()
        data = "\t".join([method.upper(), parts.scheme, parts.netloc.lower(), parts.path + (f"?{parts.query}" if parts.query else ""), "", content_hash, unsigned])
        signing_key = base64.b64encode(hmac.new(self.client_secret.encode(), moment.encode(), hashlib.sha256).digest())
        signature = base64.b64encode(hmac.new(signing_key, data.encode(), hashlib.sha256).digest()).decode()
        return f"{unsigned}signature={signature}"

    def auth_flow(self, request: httpx.Request) -> Any:
        request.headers["Authorization"] = self.header(request.method, str(request.url), request.content or b"")
        yield request


def _connector_verify(provider: ProviderDefinition, connector_config: dict[str, Any]) -> Any:
    """TLS verification for the connector: the public roots (and the administrator's trusted certificates), or, for
    a self-hosted Fortinet with its own certificate, that certificate or private CA (PEM) as the only trust anchor.
    The address is still checked by the destination policy (allowlist, public addresses) as for every connector."""

    pem = str(connector_config.get("ca_certificate") or "").strip()
    if provider.key not in {"fortinet", "splunk"} or not pem:
        return True
    import ssl

    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise ValueError(f"{provider.display_name}: the certificate must be in PEM form (-----BEGIN CERTIFICATE----- …).")
    context = tls.client_context(cadata=pem)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


#: Defaults for the templates of some reads, overridden by the connector's config.
_READ_DEFAULTS: dict[str, str] = {"log_device": "memory", "vdom": "root"}


def _time_fields(connector_config: dict[str, Any]) -> dict[str, str]:
    """Templates the reads may use for "since when" without a cursor: the last lookback_days (7) up to now."""

    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=_lookback_days(connector_config))).replace(minute=0, second=0, microsecond=0)
    return window_fields(ReadWindow(since=since, until=now))


def read_context(connector_config: dict[str, Any], secrets: dict[str, Any]) -> dict[str, Any]:
    """What the reads' {{templates}} are filled from."""

    return {**_READ_DEFAULTS, **_time_fields(connector_config), **connector_config, **secrets}


def _mapping_fields(mapping: SignalMapping, fields: dict[str, Any], window: ReadWindow | None = None, *, probe: bool = False) -> dict[str, Any]:
    out = dict(fields)
    if window is not None:
        out.update(window_fields(window))
    if mapping.paging == "netskope":
        kind = mapping.endpoint.split("/dataexport/events/")[-1].split("?")[0]
        if probe:
            # Its own index, started a minute ago: the pull's iterator is never moved by the health probe.
            out.update(netskope_index=f"hawkaihealth_{kind}", netskope_operation=str(int(datetime.now(timezone.utc).timestamp()) - 60))
        else:
            started = bool(window and window.started)
            out.update(netskope_index=f"hawkai_{kind}", netskope_operation="next" if started else str(int((window.since if window else datetime.now(timezone.utc)).timestamp())))
    return out


def small_page_endpoint(endpoint: str) -> str:
    """The same read with a page of one (Test connection and the health probe): every other parameter as the pull
    sends it, so a parameter the vendor refuses shows."""

    endpoint = re.sub(r"(\$top=)\d+", r"\g<1>1", endpoint)
    # Netskope's data-export iterator remembers where an index stopped: a test reads its own index, not the pull's.
    endpoint = endpoint.replace("index=hawkai_", "index=hawkaitest_")
    return re.sub(r"(?<![a-z_])(limit=|maxResults=|count=|pageSize=|rows=|MaxResults=|per_page=)\d+", r"\g<1>1", endpoint)


def _endpoint_urls(
    mapping: SignalMapping,
    *,
    base_url: str,
    context_fields: dict[str, Any],
    parents: dict[str, list[dict[str, Any]] | None],
) -> list[str]:
    if mapping.paging == "netskope" and "netskope_index" not in context_fields:
        context_fields = _mapping_fields(mapping, context_fields)
    endpoint = _resolve_endpoint(mapping.endpoint, context_fields)
    if not mapping.per_parent:
        return [endpoint if endpoint.startswith("https://") else f"{base_url}{endpoint}"]
    urls = []
    for parent in (parents.get(mapping.per_parent) or [])[:MAX_PARENTS]:
        parent_id = str(parent.get(mapping.parent_id_key) or "")
        if parent_id:
            resolved = endpoint.replace("{{parent_id}}", parent_id.rstrip("/"))
            for key, value in parent.items():
                if isinstance(value, (str, int)) and "{{parent." in resolved:
                    resolved = resolved.replace("{{parent." + str(key) + "}}", str(value))
            urls.append(resolved if resolved.startswith("https://") else f"{base_url}{resolved}")
    return urls


MAX_PARENTS = 50


def config_on(connector_config: dict[str, Any], key: str) -> bool:
    """Whether the connector names a setting: a value, and not one of the form's "off" choices."""

    value = str(connector_config.get(key) or "").strip().lower()
    return bool(value) and value not in {"off", "false", "0", "no", "none"}


def _query_read(mapping: SignalMapping) -> Any:
    if not mapping.endpoint.startswith("custom:"):
        return None
    from app.services.connector_query_reads import QUERY_READS

    return QUERY_READS.get(mapping.endpoint.removeprefix("custom:"))


#: How Test connection and the card name a query read.
_QUERY_READ_LABELS = {
    "sentinel_query": "the saved KQL query (Log Analytics query API)",
    "splunk_search": "the saved search (/services/search/jobs/export)",
    "gcp_audit_logs": "Vertex AI audit logs (Cloud Logging entries:list)",
    "chatgpt_dlp": "message text checks (DLP)",
}


def query_read_label(mapping: SignalMapping) -> str:
    return _QUERY_READ_LABELS.get(mapping.endpoint.removeprefix("custom:"), mapping.signal_key.replace("_", " "))


def _pull_http_signals(
    provider: ProviderDefinition,
    *,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    headers: dict[str, str],
    base_url: str,
    mappings: tuple[SignalMapping, ...] | None = None,
    destination_policy: OutboundDestinationPolicy,
    items: list[dict[str, Any]] | None = None,
    errors: list[str] | None = None,
    state: dict[str, Any] | None = None,
    new_state: dict[str, Any] | None = None,
    stats: dict[str, int] | None = None,
) -> list[PullSignal]:
    """Each read on its own: one refused read (a permission not granted) does not lose the others. Failures go to
    ``errors`` in plain words; when ``errors`` is None the first failure is raised. Timed reads start from their cursor
    in ``state["reads"]`` and leave the next one in ``new_state["reads"]`` (a failed read keeps its cursor)."""

    output: list[PullSignal] = []
    now = datetime.now(timezone.utc)
    lookback = _lookback_days(connector_config)
    context_fields = read_context(connector_config, secrets)
    forbidden_query_markers = ("access_token=", "token=", "api_key=", "client_secret=", "password=")
    selected_mappings = tuple(m for m in (mappings or provider.signal_mappings) if not m.source)
    old_reads = (state or {}).get("reads") if isinstance((state or {}).get("reads"), dict) else {}
    next_reads: dict[str, Any] = dict(old_reads)
    fetched: dict[tuple[str, ...], list[dict[str, Any]] | None] = {}
    itemized: set[tuple[str, ...]] = set()
    by_signal: dict[str, list[dict[str, Any]] | None] = {}
    for mapping in selected_mappings:
        query_read = _query_read(mapping)
        if mapping.endpoint.startswith("custom:") and query_read is None:
            continue
        window: ReadWindow | None = None
        key = ""
        if _is_timed(mapping) and not mapping.per_parent:
            key = read_state_key(provider.key, mapping.endpoint)
            window = read_window(old_reads.get(key), now=now, lookback_days=lookback, max_age_seconds=mapping.cursor_max_age_seconds)
        if mapping.needs_config and not config_on(connector_config, mapping.needs_config):
            continue  # an optional read the connector has not been set up for
        if query_read is not None:
            # A POSTed query (Sentinel KQL, Splunk search, Cloud Logging) or a check of what another read fetched.
            try:
                records, outcome = query_read(
                    provider=provider,
                    mapping=mapping,
                    base_url=base_url,
                    headers=headers,
                    connector_config=connector_config,
                    window=window or ReadWindow(since=now - timedelta(days=lookback), until=now),
                    policy=destination_policy,
                    parents=by_signal,
                )
                if stats is not None:
                    stats["ok"] = stats.get("ok", 0) + 1
                if key and window is not None:
                    next_reads[key] = advance_window(mapping, window, outcome, now=now)
            except Exception as exc:  # noqa: BLE001 - said on the connector, per read
                by_signal[mapping.signal_key] = None
                if errors is None:
                    raise
                errors.append(explain_connector_error(provider, exc, what=query_read_label(mapping), permission=mapping.permission, not_found=mapping.not_found))
                continue
            by_signal[mapping.signal_key] = records
            if records and items is not None:
                items.extend(_record_item(provider, mapping, record, details=_scalar_details(record)) for record in records)
            if records:
                output.append(PullSignal(signal_key=mapping.signal_key, payload={**records[0], "_record_count": len(records)} if len(records) > 1 else records[0], observed_at=datetime.now(timezone.utc)))
            continue
        fields = _mapping_fields(mapping, context_fields, window)
        urls = _endpoint_urls(mapping, base_url=base_url, context_fields=fields, parents=by_signal)
        if mapping.per_parent and by_signal.get(mapping.per_parent) is None and errors is not None:
            # Its parent read failed: this one could not be asked either (counted, so all-failed is an error).
            errors.append(errors[-1] if errors else f"{provider.display_name}: {mapping.per_parent} could not be read.")
            by_signal[mapping.signal_key] = None
            continue
        for url in urls:
            lowered = url.lower()
            if "?" in lowered and any(marker in lowered.split("?", 1)[1] for marker in forbidden_query_markers):
                raise ValueError(
                    f"Transport security violation for provider {provider.key}: sensitive token material in query string."
                )
        # The same read asked by two mappings is fetched once; each keeps the records naming its words (match_any).
        raw_key = (mapping.endpoint, *urls, mapping.flatten_key)
        if raw_key not in fetched:
            raw: list[dict[str, Any]] = []
            try:
                outcome: dict[str, Any] = {}
                bounds = (window.since, window.until) if mapping.window_client_side and window is not None else None
                for url in urls:
                    raw.extend(
                        _fetch_raw(provider, mapping, url=url, headers=headers, destination_policy=destination_policy, outcome=outcome, base_url=base_url, window_bounds=bounds)
                    )
                fetched[raw_key] = raw
                if stats is not None:
                    stats["ok"] = stats.get("ok", 0) + 1
                if key and window is not None:
                    next_reads[key] = advance_window(mapping, window, outcome, now=now)
            except Exception as exc:  # noqa: BLE001 - said on the connector, per read
                fetched[raw_key] = None
                by_signal[mapping.signal_key] = None
                if errors is None:
                    raise
                label = _resolve_endpoint(mapping.endpoint, fields).split("?")[0].replace("{{parent_id}}", "(each account)")
                errors.append(explain_connector_error(provider, exc, what=label, permission=mapping.permission, not_found=mapping.not_found))
                continue
        raw_records = fetched[raw_key]
        if raw_records is None:
            by_signal[mapping.signal_key] = None
            continue
        records = [row for row in raw_records if _matches(row, mapping.match_any, mapping.match_fields, whole_words=mapping.match_whole_words)] if mapping.match_any else raw_records
        by_signal[mapping.signal_key] = records
        if not records:
            continue
        item_key = (*raw_key, *mapping.match_any)
        if item_key not in itemized and items is not None:
            itemized.add(item_key)
            for record in records:
                if is_microsoft_graph_provider(provider.key):
                    details = metadata_only_graph_record(record=record, provider_key=provider.key, signal_type=mapping.signal_type)
                else:
                    details = _scalar_details(record)
                items.append(_record_item(provider, mapping, record, details=details))
        output.append(
            PullSignal(
                signal_key=mapping.signal_key,
                payload={**records[0], "_record_count": len(records)} if len(records) > 1 else records[0],
                observed_at=datetime.now(timezone.utc),
            )
        )
    if new_state is not None:
        new_state["reads"] = next_reads
    return output


PURVIEW_QUERY_PREFIX = "Hawk AI AI interactions"
#: Operations of Microsoft Purview audit records for Copilot and other AI apps (keywordless, indexed).
PURVIEW_AI_OPERATIONS = ["CopilotInteraction", "AIAppInteraction", "ConnectedAIAppInteraction"]
PURVIEW_MAX_RECORDS = 10000


@dataclass(frozen=True)
class PurviewRead:
    """One Purview audit read (a Graph auditLogQuery of its own): which records it asks for, and, for Copilot
    interactions, which app they must have happened in (auditData.CopilotEventData.AppHost, matched as words)."""

    label: str
    operations: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    app_hosts: tuple[str, ...] = ()


#: The Purview audit reads, by (provider, signal key): the mappings whose endpoint is custom:purview_audit. Microsoft
#: 365's read keeps the name and cursor it had (pull_state["purview"]); the others have pull_state["purview:<key>"].
#: Record shapes and filters as documented for the Graph Audit Log Query API and the Purview audit schema (December
#: 2026); not run against a live tenant.
PURVIEW_READS: dict[tuple[str, str], PurviewRead] = {
    ("microsoft_365", "purview_audit"): PurviewRead("Copilot and AI app interactions", operations=tuple(PURVIEW_AI_OPERATIONS)),
    ("outlook", "mail_activity"): PurviewRead("mail sent as, on behalf of or by delegates (Exchange mailbox audit)", operations=("Send", "SendAs", "SendOnBehalf"), services=("Exchange",)),
    ("outlook", "mailbox_rules"): PurviewRead(
        "inbox rules and mail forwarding (Exchange)",
        operations=("New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Remove-InboxRule", "UpdateInboxRules", "Set-Mailbox", "New-TransportRule", "Set-TransportRule"),
        services=("Exchange",),
    ),
    ("outlook", "ai_usage"): PurviewRead("Copilot interactions in Outlook", operations=("CopilotInteraction",), app_hosts=("Outlook",)),
    ("office_apps", "copilot_usage"): PurviewRead("Copilot interactions in Word, Excel, PowerPoint, OneNote and Loop", operations=("CopilotInteraction",), app_hosts=("Word", "Excel", "PowerPoint", "OneNote", "Loop", "Whiteboard")),
    ("office_apps", "document_activity"): PurviewRead(
        "Office documents shared, downloaded or relabelled (SharePoint and OneDrive)",
        operations=("SharingSet", "AnonymousLinkCreated", "CompanyLinkCreated", "SecureLinkCreated", "AddedToSecureLink", "FileDownloaded", "FileSensitivityLabelRemoved", "FileSensitivityLabelChanged"),
        services=("SharePoint", "OneDrive"),
    ),
    ("office_apps", "sensitive_content"): PurviewRead("data loss prevention rule matches in Office documents", operations=("DLPRuleMatch",)),
    ("power_platform", "usage"): PurviewRead("Power Apps activity (apps created, launched, shared, deleted)", services=("PowerApps",)),
    ("power_platform", "flow_activity"): PurviewRead("Power Automate flows created, edited, shared or deleted", services=("MicrosoftFlow",)),
    ("power_platform", "ai_workflow_risk"): PurviewRead("Copilot interactions in Copilot Studio agents, Power Apps and Power Automate", operations=("CopilotInteraction",), app_hosts=("Copilot Studio", "Power Apps", "Power Automate", "PowerApps", "Dynamics")),
}


def purview_reads(provider_key: str) -> list[tuple[SignalMapping, PurviewRead]]:
    provider = PROVIDERS.get(provider_key)
    if provider is None:
        return []
    return [(m, PURVIEW_READS[(provider_key, m.signal_key)]) for m in provider.signal_mappings if m.endpoint == "custom:purview_audit" and (provider_key, m.signal_key) in PURVIEW_READS]


def _purview_state_key(provider_key: str, signal_key: str) -> str:
    return "purview" if provider_key == "microsoft_365" else f"purview:{signal_key}"


def _purview_prefix(provider_key: str, signal_key: str) -> str:
    return PURVIEW_QUERY_PREFIX if provider_key == "microsoft_365" else f"Hawk AI {provider_key} {signal_key}"


def _purview_app_host(record: dict[str, Any]) -> str:
    data = record.get("auditData") if isinstance(record.get("auditData"), dict) else {}
    event = data.get("CopilotEventData") if isinstance(data.get("CopilotEventData"), dict) else {}
    return str(event.get("AppHost") or data.get("AppHost") or "")


def purview_record_matches(read: PurviewRead, record: dict[str, Any]) -> bool:
    """The query asks Purview for the operations and services; the app a Copilot interaction happened in is checked
    here (Purview has no filter for it)."""

    if not read.app_hosts:
        return True
    host = _purview_app_host(record).lower()
    return any(re.search(r"(?<![a-z])" + re.escape(name.lower()) + r"(?![a-z])", host) for name in read.app_hosts)


def purview_query_body(read: PurviewRead, *, display_name: str, since: datetime, until: datetime) -> dict[str, Any]:
    body: dict[str, Any] = {
        "@odata.type": "#microsoft.graph.security.auditLogQuery",
        "displayName": display_name,
        "filterStartDateTime": _iso(since),
        "filterEndDateTime": _iso(until),
    }
    if read.operations:
        body["operationFilters"] = list(read.operations)
    if read.services:
        body["serviceFilters"] = list(read.services)
    return body


def _pull_purview_audit(
    provider: ProviderDefinition,
    *,
    base_url: str,
    headers: dict[str, str],
    connector_config: dict[str, Any],
    destination_policy: OutboundDestinationPolicy,
    items: list[dict[str, Any]],
    errors: list[str],
    state: dict[str, Any] | None = None,
    new_state: dict[str, Any] | None = None,
    stats: dict[str, int] | None = None,
    mappings: tuple[SignalMapping, ...] | None = None,
) -> list[PullSignal]:
    """Microsoft Purview audit through the Graph Audit Log Query API, one query of its own per read (PURVIEW_READS),
    which answers asynchronously: each pull reads the records of that read's latest finished query (every page, up to
    10,000 a pull; the rest at the next pull) and starts its next query (unless one is still running) from where the
    last one ended, so records arrive one pull after they are asked for. The first query looks back lookback_days.
    Each read's cursor is pull_state["purview"] (Microsoft 365) or pull_state["purview:<signal key>"]."""

    selected = {m.signal_key for m in mappings} if mappings else None
    signals: list[PullSignal] = []
    for mapping, read in purview_reads(provider.key):
        if selected is not None and mapping.signal_key not in selected:
            continue
        signals.extend(
            _pull_one_purview_read(
                provider,
                mapping,
                read,
                base_url=base_url,
                headers=headers,
                connector_config=connector_config,
                destination_policy=destination_policy,
                items=items,
                errors=errors,
                state=state,
                new_state=new_state,
                stats=stats,
            )
        )
    return signals


def _pull_one_purview_read(
    provider: ProviderDefinition,
    mapping: SignalMapping,
    read: PurviewRead,
    *,
    base_url: str,
    headers: dict[str, str],
    connector_config: dict[str, Any],
    destination_policy: OutboundDestinationPolicy,
    items: list[dict[str, Any]],
    errors: list[str],
    state: dict[str, Any] | None,
    new_state: dict[str, Any] | None,
    stats: dict[str, int] | None,
) -> list[PullSignal]:
    source = _monitoring_destination_source(provider.key)
    queries_url = f"{base_url}/security/auditLog/queries"
    state_key = _purview_state_key(provider.key, mapping.signal_key)
    prefix = _purview_prefix(provider.key, mapping.signal_key)
    prior = (state or {}).get(state_key) if isinstance((state or {}).get(state_key), dict) else {}
    cursor = dict(prior)
    now = datetime.now(timezone.utc)
    records: list[dict[str, Any]] = []
    try:
        listing = _fetch_raw(provider, replace(mapping, endpoint="", paging="odata", max_records=1000, cursor_field=""), url=queries_url, headers=headers, destination_policy=destination_policy)
        # "Hawk AI outlook ai_usage 2026-…" must not be taken for "Hawk AI outlook ai_usage_x …": the prefix ends at a space.
        ours = [q for q in listing if str(q.get("displayName") or "").startswith(prefix + " ")]
        ours.sort(key=lambda q: str(q.get("displayName") or ""), reverse=True)
        by_id = {str(q.get("id") or ""): q for q in ours}
        pending = any(q.get("status") in {"notStarted", "running"} for q in ours)
        target: dict[str, Any] | None = None
        url = ""
        resume = str(cursor.get("records_next") or "")
        if resume and str(cursor.get("query_id") or "") in by_id and _origin(resume) == _origin(queries_url):
            target, url = by_id[str(cursor["query_id"])], resume
        else:
            cursor.pop("records_next", None)
            cursor.pop("query_id", None)
            target = next((q for q in ours if q.get("status") == "succeeded" and str(q.get("id")) != str(cursor.get("done_id") or "")), None)
            if target is not None:
                url = f"{queries_url}/{target['id']}/records?$top=1000"
        if target is not None and url:
            outcome: dict[str, Any] = {}
            records = _fetch_raw(
                provider,
                replace(mapping, endpoint="", paging="odata", max_records=PURVIEW_MAX_RECORDS, cursor_field=""),
                url=url,
                headers=headers,
                destination_policy=destination_policy,
                outcome=outcome,
            )
            if outcome.get("complete", True):
                cursor["done_id"] = str(target.get("id") or "")
                cursor.pop("records_next", None)
                cursor.pop("query_id", None)
                end = _parse_time(target.get("filterEndDateTime"))
                if end is not None:
                    cursor["since"] = _iso(end - timedelta(minutes=15))
            else:
                cursor["query_id"] = str(target.get("id") or "")
                cursor["records_next"] = str(outcome.get("next_url") or "")
        if not pending and not cursor.get("records_next"):
            window = read_window({"since": cursor.get("since")}, now=now, lookback_days=_lookback_days(connector_config))
            created = _send(
                "POST",
                queries_url,
                source=source,
                policy=destination_policy,
                headers={**headers, "Content-Type": "application/json"},
                json=purview_query_body(read, display_name=f"{prefix} {_iso(now)}", since=window.since, until=now),
            )
            created.raise_for_status()
    except Exception as exc:  # noqa: BLE001 - said on the connector; the cursor stays where it was
        errors.append(explain_connector_error(provider, exc, what=f"Purview audit: {read.label} (/security/auditLog/queries)", permission=mapping.permission))
        return []
    if stats is not None:
        stats["ok"] = stats.get("ok", 0) + 1
    if new_state is not None:
        new_state[state_key] = cursor
    # The overlap of 15 minutes reads some records twice: each is one item (by its id), and counted once here.
    seen: set[str] = set()
    kept: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict) or not purview_record_matches(read, record):
            continue
        record_id = str(record.get("id") or "")
        if record_id and record_id in seen:
            continue
        seen.add(record_id)
        kept.append(record)
        items.append(_record_item(provider, mapping, record, details=metadata_only_graph_record(record=record, provider_key=provider.key, signal_type=mapping.signal_type)))
    if not kept:
        return []
    return [PullSignal(signal_key=mapping.signal_key, payload={**kept[0], "_record_count": len(kept)}, observed_at=datetime.now(timezone.utc))]


def _pull_checkmarx(
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
) -> tuple[list[PullSignal], list[dict[str, Any]], list[str]]:
    """Checkmarx One: projects → latest completed scan → its results (paged), through the same client the Checkmarx
    pages use. Before HK-00.03.30 the pull asked /api/results and /api/scan-summary without a scan id, which Checkmarx
    One refuses, so no pull ever succeeded."""

    from app.services.checkmarx_one_service import collect_connector_items, create_client_from_connector_config

    client = create_client_from_connector_config(connector_config, secrets, destination_policy=destination_policy)
    collected = collect_connector_items(
        client,
        max_projects=int(connector_config.get("max_projects") or 500),
        max_results_per_scan=int(connector_config.get("max_results_per_scan") or 1000),
    )
    items: list[dict[str, Any]] = list(collected["items"])
    now = datetime.now(timezone.utc)
    by_type: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        by_type.setdefault(item["item_type"], []).append(item)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings = sorted(by_type.get("finding", []), key=lambda row: rank.get(row["severity"], 9))
    counts: dict[str, int] = {}
    for row in findings:
        counts[row["severity"] or "unknown"] = counts.get(row["severity"] or "unknown", 0) + 1
    signals: list[PullSignal] = []
    if by_type.get("scan"):
        signals.append(PullSignal("scans", {**by_type["scan"][0], "_record_count": len(by_type["scan"])}, now))
    if by_type.get("project"):
        signals.append(PullSignal("projects", {**by_type["project"][0], "_record_count": len(by_type["project"])}, now))
    if findings:
        signals.append(PullSignal("findings", {**findings[0], "_record_count": len(findings)}, now))
        signals.append(PullSignal("results_summary", {"severity_counts": counts, "findings": len(findings), "projects": collected["projects"], "scans": collected["scans"]}, now))
    return signals, items, list(collected["warnings"])


def _pull_defender_endpoint(
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
    state: dict[str, Any] | None,
    graph_headers: dict[str, str] | None,
) -> Any:
    """Microsoft Defender for Endpoint, with the same app registration as Graph. None when the API region is Off."""

    from app.services.defender_endpoint_service import (
        DefenderEndpointError,
        EndpointCollection,
        client_from_connector,
        collect,
        endpoint_api_enabled,
    )

    if not endpoint_api_enabled(connector_config):
        return None
    try:
        client = client_from_connector(connector_config, secrets, destination_policy=destination_policy)
    except DefenderEndpointError as exc:
        return EndpointCollection(warnings=[exc.message], parts={"devices": "failed"}, state=dict(state or {}))
    except ValueError as exc:
        return EndpointCollection(warnings=[str(exc)], parts={"devices": "failed"}, state=dict(state or {}))
    except Exception as exc:  # noqa: BLE001 - e.g. the address refused by the destination policy
        return EndpointCollection(
            warnings=["Defender for Endpoint: " + explain_connector_error(PROVIDERS["microsoft_defender"], exc)],
            parts={"devices": "failed"},
            state=dict(state or {}),
        )
    return collect(client, connector_config=connector_config, state=state, graph_headers=graph_headers)


def _drop_duplicate_endpoint_alerts(graph_items: list[dict[str, Any]], collection: Any) -> None:
    """A Defender for Endpoint alert is also in Microsoft Graph alerts_v2 (serviceSource
    microsoftDefenderForEndpoint, its id or providerAlertId the endpoint alert's id): it is kept once, as the Graph
    alert, and the endpoint read's copy is dropped (counted in the alerts summary)."""

    known: set[str] = set()
    for item in graph_items:
        if item.get("item_type") != "alerts":
            continue
        known.add(str(item.get("external_id") or ""))
        provider_id = str((item.get("details") or {}).get("providerAlertId") or "")
        if provider_id:
            known.add(provider_id)
    known.discard("")
    if not known:
        return
    kept = [item for item in collection.items if not (item.get("item_type") == "endpoint_alert" and str(item.get("external_id") or "") in known)]
    dropped = len(collection.items) - len(kept)
    if dropped:
        collection.items[:] = kept
        summary = collection.summaries.setdefault("alerts", {})
        summary["also_in_graph"] = dropped
        summary["updated_alerts"] = max(0, int(summary.get("updated_alerts") or 0) - dropped)
        counts = collection.state.get("last_counts")
        if isinstance(counts, dict) and "endpoint_alert" in counts:
            counts["endpoint_alert"] = max(0, int(counts["endpoint_alert"]) - dropped)
            if not counts["endpoint_alert"]:
                counts.pop("endpoint_alert")


def defender_status(
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    *,
    graph_headers: dict[str, str] | None,
    endpoint_collection: Any,
    errors: list[str],
) -> dict[str, Any]:
    """What the console's Defender status block shows: each permission, granted or not (from the tokens' roles), what
    the last pull made of the part it serves, the cloud, and the admin consent address of the app registration."""

    from app.services.defender_endpoint_service import admin_consent_url_for, cloud_for, cloud_key, permission_status, token_roles

    graph_roles = token_roles(str((graph_headers or {}).get("Authorization") or "").removeprefix("Bearer ")) if graph_headers else None
    joined = " ".join(errors)
    parts: dict[str, str] = {
        "graph_alerts": "failed" if "/security/alerts_v2" in joined else "ok",
        "graph_incidents": "failed" if "/security/incidents" in joined else "ok",
    }
    if endpoint_collection is not None:
        parts.update(dict(endpoint_collection.parts))
        for part in getattr(endpoint_collection, "truncated", []) or []:
            if parts.get(part) == "ok":
                parts[part] = "partial"
    # Sending Hawk AI's blocks to Defender is opt-in (app/services/defender_indicator_service.py): "off" until it is on.
    from app.services.defender_indicator_service import indicator_settings

    parts["indicators"] = "on" if indicator_settings(connector_config)["enabled"] else "off"
    try:
        key = cloud_key(connector_config)
        cloud = cloud_for(connector_config)
    except ValueError:
        key, cloud = "commercial", cloud_for({})
    tenant = str(secrets.get("tenant_id") or connector_config.get("tenant_id") or "").strip()
    client = str(secrets.get("client_id") or connector_config.get("client_id") or "").strip()
    return {
        "cloud": key,
        "cloud_label": cloud["label"],
        "portal": cloud["portal"],
        "endpoint_api": "off" if endpoint_collection is None else "on",
        "admin_consent_url": admin_consent_url_for(connector_config, tenant_id=tenant, client_id=client) if tenant and client else "",
        "permissions": permission_status(
            graph_roles=graph_roles,
            mde_roles=getattr(endpoint_collection, "mde_roles", None) if endpoint_collection is not None else None,
            parts=parts,
        ),
    }


def _defender_endpoint_signals(collection: Any) -> list[PullSignal]:
    """One signal per Defender for Endpoint read that found something this time (devices alone raise none)."""

    now = datetime.now(timezone.utc)
    by_type: dict[str, list[dict[str, Any]]] = {}
    for item in collection.items:
        by_type.setdefault(item["item_type"], []).append(item)
    out: list[PullSignal] = []
    for signal_key, item_type, part in (
        ("endpoint_ai_apps", "ai_app", "software"),
        ("endpoint_vulnerabilities", "vulnerability", "vulnerabilities"),
        ("endpoint_alerts", "endpoint_alert", "alerts"),
        ("endpoint_ai_traffic", "ai_traffic", "hunting"),
    ):
        rows = by_type.get(item_type) or []
        if not rows:
            continue
        payload = {
            "source": "microsoft_defender_for_endpoint",
            "summary": dict(collection.summaries.get(part) or {}),
            "_record_count": len(rows),
            "examples": [{"title": row["title"], "severity": row["severity"], "category": row["category"]} for row in rows[:5]],
        }
        out.append(PullSignal(signal_key=signal_key, payload=payload, observed_at=now))
    return out


#: CloudTrail events of one read in one region per pull (at 2 LookupEvents a second, 50 events each: under a minute);
#: the rest is read at the next pull, from where this one stopped.
AWS_MAX_EVENTS = 5000
AWS_MAX_REGIONS = 20


def _aws_regions(connector_config: dict[str, Any], secrets: dict[str, Any]) -> list[str]:
    raw = connector_config.get("regions") or connector_config.get("region") or secrets.get("region") or "us-east-1"
    values = raw if isinstance(raw, list) else re.split(r"[,\s]+", str(raw))
    return list(dict.fromkeys(str(v).strip().lower() for v in values if str(v).strip()))


def aws_client_from_connector(
    secrets: dict[str, Any],
    connector_config: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy,
    http: Any = None,
) -> tuple[Any, list[str], str | None]:
    """The AWS client of a connector (its access key, or the role it assumes with an external ID), its regions, or
    what is wrong in plain words."""

    from app.services.aws_connector_service import AwsClient

    access_key = _first_non_empty(secrets, ["access_key_id", "aws_access_key_id"])
    secret_key = _first_non_empty(secrets, ["secret_access_key", "aws_secret_access_key"])
    session_token = _first_non_empty(secrets, ["session_token", "aws_session_token"]) or ""
    regions = _aws_regions(connector_config, secrets)
    if not access_key or not secret_key:
        return None, regions, "AWS: enter the access key ID and secret access key of the Hawk AI IAM user."
    bad = [r for r in regions if not re.fullmatch(r"[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d", r)]
    if bad or not regions:
        return None, regions, f"AWS: '{(bad or [''])[0]}' is not an AWS region (for example us-east-1, eu-west-1)."
    if len(regions) > AWS_MAX_REGIONS:
        return None, regions, f"AWS: at most {AWS_MAX_REGIONS} regions."
    client = AwsClient(access_key=access_key, secret_key=secret_key, session_token=session_token, region=regions[0], policy=destination_policy, http=http)
    role_arn = str(connector_config.get("role_arn") or "").strip()
    if role_arn:
        external_id = str(connector_config.get("external_id") or secrets.get("external_id") or "").strip()
        client = client.assume_role(role_arn=role_arn, external_id=external_id)
    return client, regions, None


def _aws_cursor_mapping() -> SignalMapping:
    return replace(PROVIDERS["aws"].signal_mappings[0], cursor_field="time", cursor_order="desc", cursor_overlap=1800)


def _pull_aws_signals(
    secrets: dict[str, Any],
    connector_config: dict[str, Any],
    *,
    destination_policy: OutboundDestinationPolicy | None = None,
    items: list[dict[str, Any]] | None = None,
    errors: list[str] | None = None,
    state: dict[str, Any] | None = None,
    new_state: dict[str, Any] | None = None,
) -> tuple[list[PullSignal], str | None]:
    """CloudTrail (all, and Amazon Bedrock's) per region from its cursor in pull_state["aws"], IAM roles once, and
    Bedrock posture per region; each read on its own. LookupEvents is paced to 2 calls a second per region and a
    throttled call is tried again."""

    provider = PROVIDERS["aws"]
    policy = destination_policy or build_monitoring_destination_policy()
    http = _PULL_HTTP.get()
    try:
        client, regions, problem = aws_client_from_connector(secrets, connector_config, destination_policy=policy, http=http if http is not None and http.policy is policy else None)
    except Exception as exc:  # noqa: BLE001 - AssumeRole refused, or the network
        return [], str(exc) if type(exc).__name__ == "AwsError" else explain_connector_error(provider, exc, what="sts:AssumeRole")
    if problem:
        return [], problem
    now = datetime.now(timezone.utc)
    lookback = _lookback_days(connector_config)
    old_reads = ((state or {}).get("aws") or {}).get("reads") if isinstance((state or {}).get("aws"), dict) else None
    old_reads = old_reads if isinstance(old_reads, dict) else {}
    next_reads: dict[str, Any] = dict(old_reads)
    cursor_mapping = _aws_cursor_mapping()
    by_key: dict[str, list[dict[str, Any]]] = {m.signal_key: [] for m in provider.signal_mappings}
    failures: list[str] = []
    worked = 0

    def run(label: str, fn: Any) -> Any:
        nonlocal worked
        try:
            out = fn()
            worked += 1
            return out
        except Exception as exc:  # noqa: BLE001 - said per read
            failures.append(str(exc) if type(exc).__name__ == "AwsError" else explain_connector_error(provider, exc, what=label))
            return None

    for region in regions:
        regional = client.in_region(region)
        for signal_key, event_source in (("cloudtrail_events", ""), ("bedrock_events", "bedrock.amazonaws.com")):
            key = f"{region}|{event_source or 'all'}"
            window = read_window(old_reads.get(key), now=now, lookback_days=lookback)
            got = run(f"{signal_key} ({region})", lambda: regional.lookup_window(start=window.since, end=window.until, event_source=event_source, max_records=AWS_MAX_EVENTS))
            if got is None:
                continue
            events, complete = got
            times = [t for t in (_parse_time(e.get("time")) for e in events) if t is not None]
            outcome = {"complete": complete, "newest": max(times) if times else None, "oldest": min(times) if times else None}
            next_reads[key] = advance_window(cursor_mapping, window, outcome, now=now)
            by_key[signal_key].extend(events)
        logging_row = run(f"bedrock_logging ({region})", regional.bedrock_logging)
        if logging_row:
            by_key["bedrock_logging"].append(logging_row)
        guardrails = run(f"bedrock_guardrails ({region})", regional.list_guardrails)
        if guardrails:
            by_key["bedrock_guardrails"].extend(guardrails)
    roles = run("iam_roles", client.list_roles)
    if roles:
        by_key["iam_roles"].extend(roles)

    failures = list(dict.fromkeys(failures))
    if failures and not worked:
        return [], " ".join(failures)
    if new_state is not None:
        new_state["aws"] = {"reads": next_reads}
    pulled: list[PullSignal] = []
    for mapping in provider.signal_mappings:
        records = by_key.get(mapping.signal_key) or []
        if not records:
            continue
        if items is not None:
            for record in records:
                items.append(_record_item(provider, mapping, record, details=_scalar_details(record)))
        pulled.append(PullSignal(signal_key=mapping.signal_key, payload={**records[0], "_record_count": len(records)}, observed_at=now))
    if errors is not None:
        errors.extend(failures)
    return pulled, None


def aws_test_steps(secrets: dict[str, Any], connector_config: dict[str, Any], *, destination_policy: OutboundDestinationPolicy) -> list[dict[str, Any]]:
    """Test connection for AWS: sign in (and assume the role), then each read once per region with the pull's own
    parameters and a page of one. No pull runs and nothing is kept."""

    provider = PROVIDERS["aws"]
    http = _PULL_HTTP.get()
    try:
        client, regions, problem = aws_client_from_connector(secrets, connector_config, destination_policy=destination_policy, http=http if http is not None and http.policy is destination_policy else None)
    except Exception as exc:  # noqa: BLE001
        return [{"step": "Sign-in", "ok": False, "message": str(exc) if type(exc).__name__ == "AwsError" else explain_connector_error(provider, exc)}]
    if problem:
        return [{"step": "Configuration", "ok": False, "message": problem}]
    steps: list[dict[str, Any]] = []
    if str(connector_config.get("role_arn") or "").strip():
        steps.append({"step": "Sign-in", "ok": True, "message": f"AWS accepted the access key and Hawk AI assumed {connector_config.get('role_arn')}."})
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=_lookback_days(connector_config))

    def check(label: str, fn: Any) -> None:
        try:
            fn()
            steps.append({"step": label, "ok": True, "message": f"Read {label}."})
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": label, "ok": False, "message": str(exc) if type(exc).__name__ == "AwsError" else explain_connector_error(provider, exc, what=label)})

    for region in regions:
        regional = client.in_region(region)
        check(f"CloudTrail events in {region}", lambda: regional.lookup_window(start=since, end=now, max_records=1, page_size=1, max_pages=1))
        check(f"Bedrock events in {region}", lambda: regional.lookup_window(start=since, end=now, event_source="bedrock.amazonaws.com", max_records=1, page_size=1, max_pages=1))
        check(f"Bedrock invocation logging in {region}", regional.bedrock_logging)
        check(f"Bedrock guardrails in {region}", lambda: regional.list_guardrails(max_records=1, page_size=1))
    check("IAM roles", lambda: client.list_roles(max_records=1, page_size=1))
    if not any(step["step"] == "Sign-in" for step in steps):
        signed = any(step["ok"] for step in steps)
        steps.insert(0, {"step": "Sign-in", "ok": signed, "message": "AWS accepted the access key." if signed else "No read answered."})
    return steps


def _merged_state(state: dict[str, Any] | None, endpoint_collection: Any, new_state: dict[str, Any]) -> dict[str, Any] | None:
    """The connector's pull_state after a pull: Defender for Endpoint's own keys, the reads' cursors ("reads"),
    Purview's ("purview") and AWS's ("aws"); what this pull did not touch is kept."""

    if endpoint_collection is not None and getattr(endpoint_collection, "state", None) is not None:
        merged = dict(endpoint_collection.state)
    else:
        merged = dict(state or {})
    merged.update(new_state)
    return merged if (merged or state is not None) else None


def run_provider_pull(
    *,
    provider_key: str,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    destination_policy: OutboundDestinationPolicy | None = None,
    state: dict[str, Any] | None = None,
) -> ConnectorPullResult:
    provider = PROVIDERS.get(provider_key)
    if provider is None:
        logger.warning("Connector pull failed: unknown provider", extra={"provider_key": provider_key, "reason_code": "unknown_provider"})
        return ConnectorPullResult(
            status="error",
            is_stub=False,
            stub_reason="",
            error="Unknown provider key.",
            pulled_count=0,
            normalized_signals=[],
        )

    if not provider.supports_live_pull:
        return ConnectorPullResult(
            status="stub",
            is_stub=True,
            stub_reason=provider.stub_reason,
            error=None,
            pulled_count=0,
            normalized_signals=[],
        )

    pulled: list[PullSignal]
    active_mappings: tuple[SignalMapping, ...] = provider.signal_mappings
    items: list[dict[str, Any]] = []
    read_errors: list[str] = []
    endpoint_collection: Any = None
    new_state: dict[str, Any] = {}
    stats: dict[str, int] = {"ok": 0}
    try:
        with ExitStack() as stack:
            if provider.auth_mode == "aws_sdk":
                aws_policy = destination_policy or build_monitoring_destination_policy()
                stack.enter_context(connector_http_session(aws_policy, source=_monitoring_destination_source(provider_key)))
                pulled, aws_error = _pull_aws_signals(secrets, connector_config, destination_policy=aws_policy, items=items, errors=read_errors, state=state, new_state=new_state)
                if aws_error:
                    logger.warning("Connector pull failed: %s: %s", provider_key, aws_error, extra={"provider_key": provider_key, "reason_code": "aws_pull_error"})
                    return ConnectorPullResult(
                        status="error",
                        is_stub=False,
                        stub_reason="",
                        error=aws_error,
                        pulled_count=0,
                        normalized_signals=[],
                    )
            elif provider.auth_mode == "checkmarx_one_oauth":
                policy = validate_monitoring_connector_destination(
                    provider_key=provider_key,
                    connector_config=connector_config,
                    destination_policy=destination_policy,
                )
                pulled, items, read_errors = _pull_checkmarx(connector_config, secrets, destination_policy=policy)
            else:
                policy = validate_monitoring_connector_destination(
                    provider_key=provider_key,
                    connector_config=connector_config,
                    destination_policy=destination_policy,
                )
                stack.enter_context(
                    connector_http_session(policy, source=_monitoring_destination_source(provider_key), verify=_connector_verify(provider, connector_config))
                )
                base_url, headers, auth_error = _authenticate_http(
                    provider,
                    connector_config,
                    secrets,
                    destination_policy=policy,
                )
                if auth_error:
                    logger.warning("Connector sign-in failed: %s: %s", provider_key, auth_error, extra={"provider_key": provider_key, "reason_code": "auth_error"})
                    return ConnectorPullResult(
                        status="error",
                        is_stub=False,
                        stub_reason="",
                        error=auth_error,
                        pulled_count=0,
                        normalized_signals=[],
                    )
                if provider.key == "sailpoint":
                    active_mappings = _sailpoint_signal_mappings(connector_config, secrets)
                pulled = _pull_http_signals(
                    provider,
                    connector_config=connector_config,
                    secrets=secrets,
                    headers=headers,
                    base_url=base_url,
                    destination_policy=policy,
                    mappings=active_mappings,
                    items=items,
                    errors=read_errors,
                    state=state,
                    new_state=new_state,
                    stats=stats,
                )
                if purview_reads(provider.key):
                    pulled.extend(_pull_purview_audit(provider, base_url=base_url, headers=headers, connector_config=connector_config, destination_policy=policy, items=items, errors=read_errors, state=state, new_state=new_state, stats=stats, mappings=active_mappings))
                # Every read failed (none answered): the pull failed. Some failed: it is partial.
                graph_failed = bool(read_errors) and not stats.get("ok")
                if provider.key == "microsoft_defender":
                    endpoint_collection = _pull_defender_endpoint(
                        connector_config, secrets, destination_policy=policy, state=state, graph_headers=headers
                    )
                    if endpoint_collection is not None:
                        _drop_duplicate_endpoint_alerts(items, endpoint_collection)
                        items.extend(endpoint_collection.items)
                        pulled.extend(_defender_endpoint_signals(endpoint_collection))
                        endpoint_worked = any(value == "ok" for value in endpoint_collection.parts.values())
                        read_errors.extend(endpoint_collection.warnings)
                        if graph_failed and endpoint_worked:
                            graph_failed = False
                if provider.key == "microsoft_defender":
                    new_state["defender"] = defender_status(connector_config, secrets, graph_headers=headers, endpoint_collection=endpoint_collection, errors=read_errors)
                if read_errors and graph_failed:
                    error_text = " ".join(dict.fromkeys(read_errors))
                    logger.warning("Connector pull failed: %s: %s", provider_key, error_text, extra={"provider_key": provider_key, "reason_code": "pull_error"})
                    return ConnectorPullResult(
                        status="error",
                        is_stub=False,
                        stub_reason="",
                        error=error_text,
                        pulled_count=0,
                        normalized_signals=[],
                        state=_merged_state(state, endpoint_collection, new_state),
                    )
    except Exception as exc:  # noqa: BLE001
        message = explain_connector_error(provider, exc)
        logger.warning(
            "Connector pull failed: %s: %s",
            provider_key,
            message,
            exc_info=True,
            extra={"provider_key": provider_key, "reason_code": "pull_error", "error_type": type(exc).__name__},
        )
        return ConnectorPullResult(
            status="error",
            is_stub=False,
            stub_reason="",
            error=message,
            pulled_count=0,
            normalized_signals=[],
        )

    mapping_by_key = {row.signal_key: row for row in active_mappings}
    normalized: list[NormalizedSignal] = []
    microsoft_permission_mode = normalize_permission_mode(connector_config.get("permission_mode"))
    microsoft_scope_resolution = None
    metadata_only_ingestion = bool(connector_config.get("metadata_only_ingestion", True))
    if is_microsoft_graph_provider(provider.key):
        microsoft_scope_resolution = resolve_microsoft_graph_scopes(
            provider_key=provider.key,
            permission_mode=microsoft_permission_mode,
            include_optional=True,
        )
    include_content_scan = bool(connector_config.get("content_scanning_enabled", False))
    content_storage_policy = str(connector_config.get("content_storage_policy") or "").strip().lower()
    content_storage_allowed = bool(
        include_content_scan
        and content_storage_policy in {"allow_preview", "policy_content_scan", "redacted_preview"}
    )

    for signal in pulled:
        mapping = mapping_by_key.get(signal.signal_key)
        if not mapping:
            continue
        raw_record_payload = signal.payload if isinstance(signal.payload, dict) else {"value": signal.payload}
        record_payload = raw_record_payload
        if is_microsoft_graph_provider(provider.key) and not mapping.source:
            record_payload = metadata_only_graph_record(
                record=record_payload,
                provider_key=provider.key,
                signal_type=mapping.signal_type,
                include_content=content_storage_allowed,
            )

        source_metadata = {
            "provider_key": provider.key,
            "provider_name": provider.display_name,
            "provider_category": provider.category,
            "auth_method": provider.connector_spec.auth_method,
            "transport_security": microsoft_graph_security_profile() if is_microsoft_graph_provider(provider.key) else {"tls_minimum": "1.2+"},
        }
        if provider.key == "sailpoint":
            source_metadata["sailpoint_api_variant"] = _sailpoint_api_variant(connector_config, secrets)
        if microsoft_scope_resolution is not None:
            source_metadata["permission_mode"] = microsoft_scope_resolution["permission_mode"]
            source_metadata["resolved_scopes"] = list(microsoft_scope_resolution["selected_scopes"])
            source_metadata["metadata_only_ingestion"] = bool(metadata_only_ingestion and not content_storage_allowed)
            source_metadata["content_storage_policy"] = (
                content_storage_policy if content_storage_allowed else "metadata_only"
            )
            tenant_id = str(connector_config.get("tenant_id") or secrets.get("tenant_id") or "").strip()
            client_id = str(connector_config.get("client_id") or secrets.get("client_id") or "").strip()
            redirect_uri = str(connector_config.get("redirect_uri") or "").strip()
            if tenant_id and client_id and redirect_uri:
                try:
                    source_metadata["admin_consent_url"] = build_microsoft_admin_consent_url(
                        tenant_id=tenant_id,
                        client_id=client_id,
                        redirect_uri=redirect_uri,
                    )
                except ValueError:
                    pass

        provider_supports_oauth_enrichment = is_microsoft_graph_provider(provider.key) or provider.key == "google_workspace"
        enrichment_record_payload = raw_record_payload if provider_supports_oauth_enrichment else record_payload
        systems_accessed = _extract_accessed_systems(enrichment_record_payload)
        secret_exposure = _extract_secret_exposure(enrichment_record_payload)
        oauth_app: dict[str, Any] | None = None
        high_privilege_scopes: list[str] = []
        oauth_relationships: list[dict[str, Any]] = []
        oauth_new_app = False
        abnormal_access_pattern = False
        if provider_supports_oauth_enrichment:
            oauth_app, high_privilege_scopes = _extract_oauth_app(
                record=enrichment_record_payload,
                provider_key=provider.key,
                signal_type=mapping.signal_type,
                observed_at=signal.observed_at,
            )
            if oauth_app is not None:
                oauth_new_app = _is_new_oauth_app_event(record=enrichment_record_payload, signal_type=mapping.signal_type)
                abnormal_access_pattern = _is_abnormal_oauth_access(
                    record=enrichment_record_payload,
                    systems_accessed=systems_accessed,
                    secret_exposure=secret_exposure,
                )
                oauth_relationships = _oauth_relationships_for_app(
                    oauth_app=oauth_app,
                    anomaly_flag=abnormal_access_pattern,
                )
                source_metadata["oauth_app_discovered"] = True
                source_metadata["oauth_app_id"] = oauth_app.get("app_id")
                source_metadata["oauth_app_risk_score"] = oauth_app.get("risk_score")

        normalized_payload: dict[str, Any] = {
            "source_metadata": source_metadata,
            "control_id": mapping.control_id,
            "signal_key": mapping.signal_key,
            "observed_at": signal.observed_at.isoformat(),
            "record": record_payload,
            "systems_accessed": systems_accessed,
            "env_variables": list(secret_exposure.get("env_variables") or []),
            "secrets": list(secret_exposure.get("secrets") or []),
            "sensitivity_flags": list(secret_exposure.get("sensitivity_flags") or []),
            "unprotected_secrets_accessed": bool(secret_exposure.get("unprotected_secrets_accessed")),
        }
        if oauth_app is not None:
            normalized_payload["oauth_app"] = oauth_app
            normalized_payload["oauth_relationships"] = oauth_relationships
            normalized_payload["high_privilege_scopes"] = high_privilege_scopes
            normalized_payload["oauth_high_risk_scopes"] = bool(high_privilege_scopes)
            normalized_payload["oauth_new_app"] = bool(oauth_new_app)
            normalized_payload["abnormal_access_pattern"] = bool(abnormal_access_pattern)
            primary_users = [str(item.get("user_id") or "").strip() for item in oauth_relationships if isinstance(item, dict)]
            primary_users = [item for item in primary_users if item]
            if primary_users and not str(normalized_payload.get("user_id") or "").strip():
                normalized_payload["user_id"] = primary_users[0]
            app_id = str(oauth_app.get("app_id") or "").strip()
            if app_id:
                correlation_id = _oauth_correlation_id(provider_key=provider.key, app_id=app_id, users=primary_users)
                normalized_payload["correlation_id"] = correlation_id
                normalized_payload["context_id"] = correlation_id
                normalized_payload["chain_id"] = correlation_id
                normalized_payload["entity_type"] = "tool"
                normalized_payload["entity_id"] = app_id
            if bool(oauth_new_app) and bool(high_privilege_scopes) and bool(abnormal_access_pattern):
                normalized_payload["reason_code"] = "oauth_supply_chain_attack"
                normalized_payload["connector_risk_exposed"] = True
            elif bool(high_privilege_scopes):
                normalized_payload["reason_code"] = "connector_risk_oauth_high_privilege_scope"
                normalized_payload["connector_risk_exposed"] = True
            normalized_payload["risk_score"] = float(oauth_app.get("risk_score") or 0.0)
        if bool(secret_exposure.get("unprotected_secrets_accessed")):
            normalized_payload["reason_code"] = str(normalized_payload.get("reason_code") or "connector_risk_unprotected_secrets")
            normalized_payload["connector_risk_exposed"] = True

        normalized.append(
            NormalizedSignal(
                signal_type=mapping.signal_type,
                severity=mapping.severity,
                payload=normalized_payload,
                control_id=mapping.control_id,
                evidence_signal_type=mapping.evidence_signal_type,
                drift_title=mapping.drift_title,
            )
        )

    warnings = list(dict.fromkeys(read_errors))
    return ConnectorPullResult(
        status="partial" if warnings else "success",
        is_stub=False,
        stub_reason="",
        error=" ".join(warnings) if warnings else None,
        pulled_count=len(items) if items else len(pulled),
        normalized_signals=normalized,
        items=items,
        warnings=warnings,
        state=_merged_state(state, endpoint_collection, new_state),
        discovery=list(endpoint_collection.discovery) if endpoint_collection is not None else [],
        carried_counts=dict(endpoint_collection.carried_counts) if endpoint_collection is not None else {},
    )


class ConnectorHealthError(RuntimeError):
    """A connector's health check failed; ``http_status`` is what the far side answered, when it answered."""

    def __init__(self, message: str, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


def has_health_check(provider_key: str) -> bool:
    """Whether this provider's connector can be checked: it signs in and reads over HTTP (the live pull's own way)."""

    provider = PROVIDERS.get(str(provider_key or ""))
    return bool(provider and provider.supports_live_pull and provider.auth_mode != "aws_sdk" and provider.signal_mappings)


def _probe_mapping(mappings: tuple[SignalMapping, ...]) -> SignalMapping | None:
    return next((m for m in mappings if not m.source and m.endpoint and not m.endpoint.startswith("custom:") and not m.per_parent), None)


def probe_url(provider: ProviderDefinition, mapping: SignalMapping, *, base_url: str, fields: dict[str, Any]) -> str:
    """The health probe's one read: the first read of the pull over the last hour, a page of one, no server-side
    filter, and for Netskope an index of its own started a minute ago (never the pull's iterator, never "next")."""

    now = datetime.now(timezone.utc)
    resolved = _mapping_fields(mapping, fields, ReadWindow(since=now - timedelta(hours=1), until=now), probe=True)
    endpoint = small_page_endpoint(_resolve_endpoint(mapping.endpoint, resolved))
    return endpoint if endpoint.startswith("https://") else f"{base_url}{endpoint}"


def check_connector_health(
    *,
    provider_key: str,
    connector_config: dict[str, Any],
    secrets: dict[str, Any],
    destination_policy: OutboundDestinationPolicy | None = None,
) -> None:
    """A light look with the connector's own credentials, every few minutes: sign in, then one tiny read (a page of
    one, the last hour). Nothing is kept and nothing moves: no pull cursor, no vendor iterator. Raises
    ConnectorHealthError (with the far side's status when it answered); the timeouts and refused connections of httpx
    are left as they are, so the self-check can tell an outage from a refusal."""

    provider = PROVIDERS.get(provider_key)
    if provider is None or not has_health_check(provider_key):
        raise ConnectorHealthError(f"No health check for provider {provider_key}.")
    policy = validate_monitoring_connector_destination(
        provider_key=provider_key,
        connector_config=connector_config,
        destination_policy=destination_policy,
    )
    source = _monitoring_destination_source(provider.key)
    with connector_http_session(policy, source=source, verify=_connector_verify(provider, connector_config)):
        base_url, headers, auth_error = _authenticate_http(provider, connector_config, secrets, destination_policy=policy)
        if auth_error:
            found = re.search(r"\((\d{3})\)", auth_error)
            raise ConnectorHealthError(auth_error, int(found.group(1)) if found else None)
        mappings = _sailpoint_signal_mappings(connector_config, secrets) if provider.key == "sailpoint" else provider.signal_mappings
        mapping = _probe_mapping(tuple(mappings))
        if mapping is None:
            return
        url = probe_url(provider, mapping, base_url=base_url, fields=read_context(connector_config, secrets))
        response = _send("GET", url, source=source, policy=policy, timeout=20.0, retry=False, headers=headers)
    if response.status_code >= 400:
        raise ConnectorHealthError(f"{provider.display_name} answered {response.status_code}.", response.status_code)


# ── Meeting controls: the tenant's own connector credentials (HK-00.03.74) ──────────────────────────────────────────


def tenant_connector_credentials(db: Any, tenant_id: str, provider_key: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The settings and secrets of the tenant's enabled connector of this kind (the newest), or None."""

    from app.db.models.monitoring import Connector
    from app.services.connector_secret_service import decrypt_connector_secrets

    row = (
        db.query(Connector)
        .filter(Connector.tenant_id == tenant_id, Connector.provider_key == provider_key, Connector.enabled.is_(True))
        .order_by(Connector.created_at.desc())
        .first()
    )
    if row is None:
        return None
    return dict(row.config or {}), decrypt_connector_secrets(row.encrypted_secrets)


def meeting_control_request(provider_key: str, method: str, url: str, *, headers: dict[str, str], json_body: Any = None) -> Any:
    """One meeting-control call, through the connector HTTP layer and the monitoring destination policy."""

    policy = build_monitoring_destination_policy()
    return _send(method, url, source=_monitoring_destination_source(provider_key), policy=policy, timeout=10.0, retry=False, headers=headers, json=json_body)


def meeting_control_token(provider_key: str, connector_config: dict[str, Any], secrets: dict[str, Any], *, subject: str = "", scope: str = "") -> tuple[str, str]:
    """An access token for a meeting control from the tenant's connector: Zoom Server-to-Server OAuth, or the Google
    Workspace service account acting as the organizer. Answers (token, "") or ("", reason)."""

    policy = build_monitoring_destination_policy()
    source = _monitoring_destination_source(provider_key)
    if provider_key == "zoom":
        return zoom_access_token(connector_config, secrets, destination_policy=policy, destination_source=source)
    provider = PROVIDERS["google_workspace"]
    if not secrets.get("service_account_json"):
        return "", "google_workspace_service_account_required"
    try:
        _base, headers, problem = _google_service_account_auth(
            provider, provider.base_url or "", connector_config, secrets, policy, source, scope_override=scope, subject_override=subject
        )
    except ConnectorSignInError as exc:
        return "", str(exc)
    if problem:
        return "", problem
    return headers.get("Authorization", "").removeprefix("Bearer ").strip(), ""
