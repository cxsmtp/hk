from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import OperationalError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.envelopes import MAX_PAGE, MAX_PAGE_SIZE, ListEnvelope, paginate_query, paginate_rows
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.monitoring import Connector, DriftAlert
from app.db.session import get_db
from app.services.connector_secret_service import encrypt_connector_secrets
from app.services.connector_evaluation_service import connector_evaluation
from app.services.audit_service import write_audit_log
from app.services.monitoring_service import (
    connector_catalog,
    connector_coverage_summary,
    connector_control_coverage,
    ingest_monitoring_signal,
    ingest_shadow_event,
    record_connector_failure,
    run_connector_once,
)
from app.services.integration_connector_service import PROVIDER_SETUP_GUIDES, connector_setup_problems, cyberark_saved_config
from app.services.microsoft_graph_integration_service import (
    microsoft_graph_app_registration_template,
    build_microsoft_admin_consent_url,
    is_microsoft_graph_provider,
    microsoft_graph_security_profile,
    microsoft_permission_modes,
    normalize_permission_mode,
    resolve_microsoft_graph_scopes,
)


router = APIRouter(prefix="/monitoring", tags=["monitoring"])
SQLITE_LOCK_RETRY_ATTEMPTS = 4
SQLITE_LOCK_RETRY_BACKOFF_SECONDS = 0.35


class ConnectorCreate(BaseModel):
    name: str
    provider_key: str | None = None
    connector_type: str | None = None
    auth_type: str = "bearer"
    enabled: bool = True
    polling_interval_minutes: int = 15
    config: dict = {}
    secrets: dict = {}
    kms_key_ref: str | None = None


class SlackConnectorBootstrapRequest(BaseModel):
    name: str = "Slack Connector"
    workspace_domain: str | None = None
    client_id: str
    client_secret: str
    redirect_uri: str
    signing_secret: str | None = None
    state: str | None = None
    create_connector: bool = True
    enabled: bool = True
    polling_interval_minutes: int = 15
    app_token: str | None = None
    bot_token: str | None = None
    scopes: list[str] | None = None


class MicrosoftConnectorBootstrapRequest(BaseModel):
    connector_id: str | None = Field(default=None, max_length=36)
    name: str = "Microsoft 365 Connector"
    provider_key: str = "microsoft_365"
    tenant_id: str
    client_id: str
    redirect_uri: str
    permission_mode: str = "poc_safe"
    include_optional_scopes: bool = True
    create_connector: bool = True
    enabled: bool = True
    polling_interval_minutes: int = 15
    credential_mode: str = "client_secret"  # client_secret | certificate | client_assertion
    client_secret: str | None = None
    #: credential_mode "certificate": the app registration's certificate and its private key (PEM). Hawk AI signs a
    #: fresh client assertion with them for every token request (Microsoft identity platform certificate credentials).
    certificate_pem: str | None = Field(default=None, max_length=20000)
    private_key_pem: str | None = Field(default=None, max_length=20000)
    client_assertion: str | None = None
    client_assertion_type: str | None = None
    state: str | None = None
    #: Microsoft Defender only: the Defender for Endpoint API server (global, us, eu, uk, au, swa, ina, aea) or off.
    defender_endpoint_region: str | None = Field(default=None, max_length=16)
    #: Microsoft Defender only: the Microsoft cloud (commercial, gcc, gcc_high, dod).
    defender_cloud: str | None = Field(default=None, max_length=16)


class MicrosoftScopeResolveRequest(BaseModel):
    provider_key: str
    permission_mode: str = "poc_safe"
    include_optional: bool = True


class MicrosoftConsentUrlRequest(BaseModel):
    tenant_id: str
    client_id: str
    redirect_uri: str
    state: str | None = None


class MicrosoftScopesResponse(BaseModel):
    provider_key: str
    permission_mode: str
    required_scopes: list[str]
    optional_scopes: list[str]
    selected_scopes: list[str]
    security_profile: dict


class MicrosoftConsentUrlResponse(BaseModel):
    consent_url: str
    tenant_id: str
    client_id: str
    redirect_uri: str


class MicrosoftAppRegistrationTemplateResponse(BaseModel):
    app_registration_mode: str
    oauth_supported: list[str]
    required_fields: list[str]
    credential_options: list[str]
    admin_consent_required_for_application_permissions: bool
    graph_resource: str
    security_baseline: dict


class ConnectorBootstrapResponse(BaseModel):
    provider_key: str
    connector_id: str | None = None
    created: bool
    updated: bool = False
    install_url: str | None = None
    consent_url: str | None = None
    required_scopes: list[str] = []
    selected_scopes: list[str] = []
    connector: ConnectorResponse | None = None


class SignalIngestRequest(BaseModel):
    ai_system_id: str | None = None
    signal_type: str
    severity: str = "low"
    payload: dict = {}


class ShadowEventRequest(BaseModel):
    ai_system_id: str | None = None
    event_type: str
    payload: dict = {}


class ConnectorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    name: str
    connector_type: str
    provider_key: str
    auth_type: str
    enabled: bool
    status: str
    config: dict
    is_stub: bool
    stub_reason: str
    last_pull_status: str
    last_pull_error: str | None = None
    last_signal_count: int
    polling_interval_minutes: int
    metadata_json: dict
    has_secrets: bool
    last_run_at: datetime | None = None
    # The card's plain-words line (app/services/monitoring_service.py record_pull_outcome).
    last_success_at: str | None = None
    last_item_count: int = 0
    last_pull_message: str = ""
    last_pull_warnings: list[str] = []
    item_counts: dict[str, int] = {}
    items_href: str = ""
    setup_guide_href: str = ""
    #: Microsoft Defender: each permission granted or not and what the last pull made of it, the cloud and the admin
    #: consent address (pull_state["defender"], integration_connector_service.defender_status).
    defender_status: dict | None = None


class ConnectorUpdate(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    polling_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    #: Merged into the saved configuration (a key set to null is removed).
    config: dict | None = None
    #: Merged into the saved, encrypted secrets (a key set to null or "" is removed); never returned.
    secrets: dict | None = None


class ConnectorTestStep(BaseModel):
    step: str
    ok: bool
    message: str
    #: Not checked, and why (an optional read whose permission is not granted); counts as passing.
    skipped: bool = False


class ConnectorTestResponse(BaseModel):
    ok: bool
    message: str
    steps: list[ConnectorTestStep]


class ConnectorEvaluationConnectorResponse(BaseModel):
    id: str = Field(max_length=36)
    provider_key: str = Field(max_length=64)
    connector_type: str = Field(max_length=64)
    name: str = Field(max_length=255)
    enabled: bool
    status: str = Field(max_length=32)
    is_stub: bool
    stub_reason: str = Field(max_length=256)
    last_pull_status: str = Field(max_length=32)
    last_pull_error: str | None = Field(default=None, max_length=512)
    has_secrets: bool


class ConnectorEvaluationPullResponse(BaseModel):
    status: str = Field(max_length=32)
    normalized_signal_count: int = Field(ge=0)
    correlation_id: str | None = Field(default=None, max_length=64)
    evidence_root_id: str | None = Field(default=None, max_length=36)
    error: str | None = Field(default=None, max_length=512)
    created_at: datetime


class ConnectorEvaluationConnectorPathResponse(BaseModel):
    mode: str = Field(max_length=32)
    discovery: str = Field(max_length=32)
    authorization: str = Field(max_length=32)
    prove: str = Field(max_length=32)


class ConnectorEvaluationBrowserPathResponse(BaseModel):
    canonical_domain: str | None = Field(default=None, max_length=255)
    search_status: str = Field(max_length=32)
    mode: str = Field(max_length=32)
    discovery: str = Field(max_length=32)
    authorization: str = Field(max_length=32)
    prove: str = Field(max_length=32)


class ConnectorEvaluationBrowserActionResponse(BaseModel):
    event_id: str = Field(max_length=36)
    source: str = Field(max_length=32)
    application: str | None = Field(default=None, max_length=255)
    action_type: str | None = Field(default=None, max_length=128)
    reason: str | None = Field(default=None, max_length=128)
    control_mode: str = Field(max_length=32)
    decision_badge: str | None = Field(default=None, max_length=64)
    decision: str | None = Field(default=None, max_length=32)
    domain: str | None = Field(default=None, max_length=255)
    user: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=64)
    evidence_node_ids: list[str] = Field(max_length=25)
    evidence_linked: bool
    evidence_link_count: int = Field(ge=0, le=25)
    evidence_integrity_status: str = Field(max_length=32)
    created_at: datetime


class ConnectorEvaluationEvidenceItemResponse(BaseModel):
    id: str = Field(max_length=36)
    node_type: str = Field(max_length=64)
    signal_type: str = Field(max_length=128)
    correlation_id: str | None = Field(default=None, max_length=64)
    created_at: datetime


class ConnectorEvaluationEvidenceResponse(BaseModel):
    root_id: str | None = Field(default=None, max_length=36)
    integrity_status: str = Field(max_length=32)
    count: int = Field(ge=0, le=25)
    items: list[ConnectorEvaluationEvidenceItemResponse] = Field(max_length=25)


class ConnectorEvaluationResponse(BaseModel):
    connector: ConnectorEvaluationConnectorResponse
    latest_pull: ConnectorEvaluationPullResponse | None = None
    connector_path: ConnectorEvaluationConnectorPathResponse
    browser_path: ConnectorEvaluationBrowserPathResponse
    latest_browser_action: ConnectorEvaluationBrowserActionResponse | None = None
    evidence: ConnectorEvaluationEvidenceResponse
    limitations: list[str] = Field(max_length=10)


def _connector_response_payload(row: Connector) -> dict:
    last_pull = dict((row.metadata_json or {}).get("last_pull") or {})
    provider_key = row.provider_key or row.connector_type
    return {
        "last_success_at": last_pull.get("last_success_at"),
        "last_item_count": int(last_pull.get("item_count") or 0),
        "last_pull_message": str(last_pull.get("message") or (row.last_pull_error or "")),
        "last_pull_warnings": [str(w) for w in (last_pull.get("warnings") or [])],
        "item_counts": {str(k): int(v) for k, v in dict(last_pull.get("item_counts") or {}).items()},
        "items_href": f"/integrations?connector={row.id}#fetched-items",
        "setup_guide_href": PROVIDER_SETUP_GUIDES.get(provider_key, "https://docs.cyquake.com/t/integrations"),
        "defender_status": (((row.metadata_json or {}).get("pull_state") or {}).get("defender") if provider_key == "microsoft_defender" else None) or None,
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "connector_type": row.connector_type,
        "provider_key": row.provider_key,
        "auth_type": row.auth_type,
        "enabled": row.enabled,
        "status": row.status,
        "config": row.config,
        "is_stub": row.is_stub,
        "stub_reason": row.stub_reason,
        "last_pull_status": row.last_pull_status,
        "last_pull_error": row.last_pull_error,
        "last_signal_count": row.last_signal_count,
        "polling_interval_minutes": row.polling_interval_minutes,
        "metadata_json": row.metadata_json,
        "has_secrets": bool(row.encrypted_secrets),
        "last_run_at": row.last_run_at,
    }


def _create_connector_record(
    *,
    db: Session,
    ctx: TenantContext,
    payload: ConnectorCreate,
) -> Connector:
    provider_key = (payload.provider_key or payload.connector_type or "").strip()
    if not provider_key:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="provider_key or connector_type is required")
    config = dict(payload.config or {})
    metadata_json: dict = {}
    normalized_provider_key = provider_key.lower()
    if normalized_provider_key == "cyberark":
        config = cyberark_saved_config(config)

    if is_microsoft_graph_provider(normalized_provider_key):
        permission_mode = normalize_permission_mode(config.get("permission_mode"))
        config.setdefault("permission_mode", permission_mode)
        config.setdefault("metadata_only_ingestion", True)
        config.setdefault("app_registration_mode", "single_tenant")
        config.setdefault("oauth_flow", "client_credentials")
        config.setdefault("base_url", "https://graph.microsoft.com/v1.0")
        scope_resolution = resolve_microsoft_graph_scopes(
            provider_key=normalized_provider_key,
            permission_mode=permission_mode,
            include_optional=True,
        )
        metadata_json.update(
            {
                "microsoft_graph": {
                    "permission_mode": scope_resolution["permission_mode"],
                    "required_scopes": list(scope_resolution["required_scopes"]),
                    "selected_scopes": list(scope_resolution["selected_scopes"]),
                    "metadata_only_ingestion": bool(config.get("metadata_only_ingestion", True)),
                    "security_profile": microsoft_graph_security_profile(),
                }
            }
        )
        tenant_id = str(config.get("tenant_id") or payload.secrets.get("tenant_id") or "").strip()
        client_id = str(config.get("client_id") or payload.secrets.get("client_id") or "").strip()
        redirect_uri = str(config.get("redirect_uri") or "").strip()
        if tenant_id and client_id and redirect_uri:
            try:
                metadata_json["microsoft_graph"]["admin_consent_url"] = build_microsoft_admin_consent_url(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    redirect_uri=redirect_uri,
                )
            except ValueError:
                pass

    encrypted_secrets = encrypt_connector_secrets(payload.secrets)
    row = Connector(
        tenant_id=ctx.tenant.id,
        name=payload.name,
        connector_type=provider_key,
        provider_key=provider_key,
        auth_type=payload.auth_type,
        enabled=payload.enabled,
        polling_interval_minutes=payload.polling_interval_minutes,
        config=config,
        encrypted_secrets=encrypted_secrets,
        kms_key_ref=payload.kms_key_ref,
        status="active",
        metadata_json=metadata_json,
    )
    db.add(row)
    db.flush()

    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=(ctx.user.id if ctx.user is not None else None),
        actor_type="human",
        action="monitoring.connector.create",
        resource_type="connector",
        resource_id=row.id,
        payload={
            "provider_key": row.provider_key,
            "auth_type": row.auth_type,
            "enabled": row.enabled,
            "polling_interval_minutes": row.polling_interval_minutes,
            "has_secrets": bool(encrypted_secrets),
            "metadata_json": metadata_json,
        },
    )
    return row


def _is_sqlite_lock_error(exc: Exception) -> bool:
    return "database is locked" in str(exc).lower()


class MonitoringSignalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    ai_system_id: str | None = None
    signal_type: str
    severity: str
    payload: dict
    created_at: datetime


class DriftAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    ai_system_id: str | None = None
    title: str
    status: str
    details: str
    created_at: datetime
    updated_at: datetime


class ConnectorCoverageResponse(BaseModel):
    provider_key: str
    provider_name: str
    provider_category: str
    signal_key: str
    signal_type: str
    control_id: str
    severity: str
    evidence_signal_type: str
    drift_title: str
    modules: list[str]
    observed_count: int
    last_seen_at: datetime | None = None
    connector_count: int
    enabled_connector_count: int
    framework_names: list[str] = []
    live_evidence_count: int = 0
    live_evidence_last_seen_at: datetime | None = None
    has_live_evidence: bool = False


class ConnectorCoverageControlMapRow(BaseModel):
    control_id: str
    framework_names: list[str]
    signal_types: list[str]
    providers: list[str]
    live_evidence_count: int
    last_evidence_at: datetime | None = None


class ConnectorCoverageFrameworkRow(BaseModel):
    framework_name: str
    control_count: int
    signal_count: int
    live_evidence_count: int
    last_evidence_at: datetime | None = None


class ConnectorCoverageSummaryResponse(BaseModel):
    total_signal_rows: int
    controls_covered: int
    frameworks_with_live_evidence: int
    signals_with_live_evidence: int
    control_signal_map: list[ConnectorCoverageControlMapRow]
    framework_live_evidence: list[ConnectorCoverageFrameworkRow]


@router.get("/connectors", response_model=ListEnvelope[ConnectorResponse])
def list_connectors(
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    page_items, total, safe_page, safe_page_size = paginate_query(
        db,
        select(Connector).where(Connector.tenant_id == ctx.tenant.id),
        page=page,
        page_size=page_size,
        transform=lambda row: ConnectorResponse.model_validate(_connector_response_payload(row)),
    )
    return ListEnvelope[ConnectorResponse](
        items=page_items,
        total=total,
        page=safe_page,
        page_size=safe_page_size,
    )


@router.get("/connectors/providers", response_model=ListEnvelope[dict])
def list_connector_providers(
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
):
    items = connector_catalog()
    page_items, total, safe_page, safe_page_size = paginate_rows(items, page=page, page_size=page_size)
    return ListEnvelope[dict](items=page_items, total=total, page=safe_page, page_size=safe_page_size)


@router.get("/connectors/microsoft/permission-modes", response_model=ListEnvelope[dict])
def list_microsoft_permission_modes(
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
):
    del ctx
    items = microsoft_permission_modes()
    page_items, total, safe_page, safe_page_size = paginate_rows(items, page=page, page_size=page_size)
    return ListEnvelope[dict](items=page_items, total=total, page=safe_page, page_size=safe_page_size)


@router.post("/connectors/microsoft/resolve-scopes", response_model=MicrosoftScopesResponse)
def resolve_microsoft_scopes(
    payload: MicrosoftScopeResolveRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
):
    del ctx
    provider_key = str(payload.provider_key or "").strip().lower()
    if not is_microsoft_graph_provider(provider_key):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="provider_key must be one of entra_id, microsoft_365, outlook, teams, onedrive_sharepoint, office_apps, microsoft_defender, power_platform",
        )
    try:
        resolved = resolve_microsoft_graph_scopes(
            provider_key=provider_key,
            permission_mode=payload.permission_mode,
            include_optional=bool(payload.include_optional),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return MicrosoftScopesResponse(
        provider_key=resolved["provider_key"],
        permission_mode=resolved["permission_mode"],
        required_scopes=list(resolved["required_scopes"]),
        optional_scopes=list(resolved["optional_scopes"]),
        selected_scopes=list(resolved["selected_scopes"]),
        security_profile=microsoft_graph_security_profile(),
    )


@router.post("/connectors/microsoft/admin-consent-url", response_model=MicrosoftConsentUrlResponse)
def microsoft_admin_consent_url(
    payload: MicrosoftConsentUrlRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
):
    del ctx
    try:
        consent_url = build_microsoft_admin_consent_url(
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            redirect_uri=payload.redirect_uri,
            state=payload.state,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return MicrosoftConsentUrlResponse(
        consent_url=consent_url,
        tenant_id=payload.tenant_id,
        client_id=payload.client_id,
        redirect_uri=payload.redirect_uri,
    )


@router.get("/connectors/microsoft/app-registration-template", response_model=MicrosoftAppRegistrationTemplateResponse)
def microsoft_app_registration_template(
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
):
    del ctx
    return MicrosoftAppRegistrationTemplateResponse.model_validate(microsoft_graph_app_registration_template())


#: Connector settings that send decisions to a security tool or act on devices. Each has its own route that checks the
#: values and audits them before and after; the general connector create and update refuse them.
GUARDED_CONFIG_KEYS = {
    "defender_indicators": "PUT /monitoring/connectors/{id}/defender/indicators/settings",
    "defender_response": "PUT /monitoring/connectors/{id}/defender/response/settings",
    "defender_cloud_apps": "PUT /monitoring/connectors/{id}/defender/cloud-apps/settings",
    "crowdstrike_iocs": "PUT /monitoring/connectors/{id}/crowdstrike/iocs/settings",
}


def _refuse_guarded_config(config: dict | None) -> None:
    guarded = sorted(str(key) for key in (config or {}) if str(key) in GUARDED_CONFIG_KEYS)
    if guarded:
        routes = "; ".join(f"{key}: {GUARDED_CONFIG_KEYS[key]}" for key in guarded)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"These settings are changed on their own page (Integrations → the connector), not here: {routes}.",
        )


@router.post("/connectors", response_model=ConnectorResponse)
def create_connector(
    payload: ConnectorCreate,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    if not (payload.name or "").strip():
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Enter a name for the connector.")
    _refuse_guarded_config(payload.config)
    # A connector that cannot sign in is refused here, in plain words, not saved to fail at its first pull.
    problems = connector_setup_problems(
        (payload.provider_key or payload.connector_type or "").strip(),
        cyberark_saved_config(dict(payload.config or {})) if (payload.provider_key or payload.connector_type or "").strip().lower() == "cyberark" else dict(payload.config or {}),
        dict(payload.secrets or {}),
    )
    if problems:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=" ".join(problems))
    row = _create_connector_record(db=db, ctx=ctx, payload=payload)

    db.commit()
    db.refresh(row)
    return ConnectorResponse.model_validate(_connector_response_payload(row))


@router.post("/connectors/bootstrap/slack", response_model=ConnectorBootstrapResponse)
def bootstrap_slack_connector(
    payload: SlackConnectorBootstrapRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    scopes = [scope.strip() for scope in (payload.scopes or ["channels:history", "groups:history", "search:read", "users:read"]) if scope and scope.strip()]
    oauth_params = {
        "client_id": payload.client_id,
        "scope": ",".join(scopes),
        "redirect_uri": payload.redirect_uri,
    }
    if payload.state:
        oauth_params["state"] = payload.state
    install_url = f"https://slack.com/oauth/v2/authorize?{urlencode(oauth_params, doseq=False)}"

    connector_response: ConnectorResponse | None = None
    connector_id: str | None = None
    if payload.create_connector:
        config = {
            "oauth_flow": "slack_oauth_v2",
            "redirect_uri": payload.redirect_uri,
            "workspace_domain": payload.workspace_domain,
            "required_scopes": scopes,
        }
        secrets = {
            "client_id": payload.client_id,
            "client_secret": payload.client_secret,
        }
        if payload.signing_secret:
            secrets["signing_secret"] = payload.signing_secret
        if payload.app_token:
            secrets["app_token"] = payload.app_token
        if payload.bot_token:
            secrets["bot_token"] = payload.bot_token
        row = _create_connector_record(
            db=db,
            ctx=ctx,
            payload=ConnectorCreate(
                name=payload.name,
                provider_key="slack",
                connector_type="slack",
                auth_type="bearer",
                enabled=payload.enabled,
                polling_interval_minutes=payload.polling_interval_minutes,
                config=config,
                secrets=secrets,
            ),
        )
        db.commit()
        db.refresh(row)
        connector_id = row.id
        connector_response = ConnectorResponse.model_validate(_connector_response_payload(row))
    else:
        db.commit()

    return ConnectorBootstrapResponse(
        provider_key="slack",
        connector_id=connector_id,
        created=bool(payload.create_connector),
        install_url=install_url,
        required_scopes=scopes,
        selected_scopes=scopes,
        connector=connector_response,
    )


@router.post("/connectors/bootstrap/microsoft", response_model=ConnectorBootstrapResponse)
def bootstrap_microsoft_connector(
    payload: MicrosoftConnectorBootstrapRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    provider_key = str(payload.provider_key or "").strip().lower()
    if not is_microsoft_graph_provider(provider_key):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="provider_key must be one of entra_id, microsoft_365, outlook, teams, onedrive_sharepoint, office_apps, microsoft_defender, power_platform",
        )
    try:
        scope_resolution = resolve_microsoft_graph_scopes(
            provider_key=provider_key,
            permission_mode=payload.permission_mode,
            include_optional=bool(payload.include_optional_scopes),
        )
        consent_url = build_microsoft_admin_consent_url(
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            redirect_uri=payload.redirect_uri,
            state=payload.state,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    connector_response: ConnectorResponse | None = None
    connector_id: str | None = None
    connector_created = False
    connector_updated = False
    if payload.create_connector:
        secrets: dict[str, str] = {
            "tenant_id": payload.tenant_id,
            "client_id": payload.client_id,
        }
        credential_mode = str(payload.credential_mode or "client_secret").strip().lower()
        if credential_mode == "certificate":
            certificate_pem = str(payload.certificate_pem or "").strip()
            private_key_pem = str(payload.private_key_pem or "").strip()
            if not certificate_pem or not private_key_pem:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="certificate_pem and private_key_pem are required when credential_mode=certificate")
            from app.services.m365_graph_client import GraphCredentials, build_client_assertion

            try:
                build_client_assertion(GraphCredentials(directory_tenant_id=payload.tenant_id, client_id=payload.client_id, certificate_pem=certificate_pem, private_key_pem=private_key_pem))
            except Exception:  # noqa: BLE001 - never echo the key
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="The certificate or its private key could not be read: paste the PEM certificate (-----BEGIN CERTIFICATE-----) and its unencrypted PEM private key (the text that starts with BEGIN PRIVATE KEY).",
                ) from None
            secrets["certificate_pem"] = certificate_pem
            secrets["private_key_pem"] = private_key_pem
        elif credential_mode == "client_assertion":
            if not str(payload.client_assertion or "").strip():
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="client_assertion is required when credential_mode=client_assertion")
            secrets["client_assertion"] = str(payload.client_assertion or "").strip()
            if payload.client_assertion_type:
                secrets["client_assertion_type"] = str(payload.client_assertion_type).strip()
        else:
            if not str(payload.client_secret or "").strip():
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="client_secret is required when credential_mode=client_secret")
            secrets["client_secret"] = str(payload.client_secret or "").strip()

        connector_config = {
            "tenant_id": payload.tenant_id,
            "client_id": payload.client_id,
            "redirect_uri": payload.redirect_uri,
            "permission_mode": scope_resolution["permission_mode"],
            "oauth_flow": "client_credentials",
            "app_registration_mode": "single_tenant",
            "metadata_only_ingestion": True,
            "base_url": "https://graph.microsoft.com/v1.0",
            "required_scopes": list(scope_resolution["required_scopes"]),
            "selected_scopes": list(scope_resolution["selected_scopes"]),
        }
        if provider_key == "microsoft_defender":
            from app.services.defender_endpoint_service import MDE_REGIONS, REGION_OFF

            region = str(payload.defender_endpoint_region or "").strip().lower()
            if region and region not in MDE_REGIONS and region != REGION_OFF:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"defender_endpoint_region must be one of {', '.join([*MDE_REGIONS, REGION_OFF])}",
                )
            if not region and payload.connector_id:
                existing = db.scalar(select(Connector).where(Connector.tenant_id == ctx.tenant.id, Connector.id == payload.connector_id))
                region = str(((existing.config or {}) if existing is not None else {}).get("defender_endpoint_region") or "")
            connector_config["defender_endpoint_region"] = region or "global"
            from app.services.defender_endpoint_service import CLOUDS, clear_token_cache, cloud_key, graph_base_for

            cloud = str(payload.defender_cloud or "").strip().lower()
            if not cloud and payload.connector_id:
                existing = db.scalar(select(Connector).where(Connector.tenant_id == ctx.tenant.id, Connector.id == payload.connector_id))
                cloud = str(((existing.config or {}) if existing is not None else {}).get("defender_cloud") or "")
            try:
                cloud = cloud_key({"defender_cloud": cloud})
            except ValueError:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"defender_cloud must be one of {', '.join(CLOUDS)}") from None
            connector_config["defender_cloud"] = cloud
            connector_config["base_url"] = graph_base_for(connector_config)
            login = CLOUDS[cloud]["login"]
            if consent_url.startswith("https://login.microsoftonline.com/") and login != "https://login.microsoftonline.com":
                consent_url = login + consent_url[len("https://login.microsoftonline.com") :]
            # New credentials or a new cloud: no token signed in with the old ones is used again.
            clear_token_cache()
        if payload.connector_id:
            row = db.scalar(
                select(Connector).where(
                    Connector.tenant_id == ctx.tenant.id,
                    Connector.id == payload.connector_id,
                )
            )
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Connector not found",
                )
            if not is_microsoft_graph_provider(row.provider_key) or row.provider_key != provider_key:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Existing connector provider does not match the Microsoft bootstrap request",
                )
            row.name = payload.name
            row.auth_type = "bearer"
            row.enabled = payload.enabled
            row.polling_interval_minutes = payload.polling_interval_minutes
            row.config = connector_config
            row.encrypted_secrets = encrypt_connector_secrets(secrets)
            row.status = "active"
            row.last_pull_status = "never"
            row.last_pull_error = None
            row.last_signal_count = 0
            row.last_run_at = None
            row.metadata_json = {
                "microsoft_graph": {
                    "permission_mode": scope_resolution["permission_mode"],
                    "required_scopes": list(scope_resolution["required_scopes"]),
                    "selected_scopes": list(scope_resolution["selected_scopes"]),
                    "metadata_only_ingestion": True,
                    "security_profile": microsoft_graph_security_profile(),
                    "admin_consent_url": consent_url,
                }
            }
            db.flush()
            write_audit_log(
                db,
                tenant_id=ctx.tenant.id,
                actor_user_id=(ctx.user.id if ctx.user is not None else None),
                actor_type="human",
                action="monitoring.connector.credentials_rotated",
                resource_type="connector",
                resource_id=row.id,
                payload={
                    "provider_key": provider_key,
                    "permission_mode": scope_resolution["permission_mode"],
                    "enabled": payload.enabled,
                    "has_secrets": True,
                },
            )
            connector_updated = True
        else:
            row = _create_connector_record(
                db=db,
                ctx=ctx,
                payload=ConnectorCreate(
                    name=payload.name,
                    provider_key=provider_key,
                    connector_type=provider_key,
                    auth_type="bearer",
                    enabled=payload.enabled,
                    polling_interval_minutes=payload.polling_interval_minutes,
                    config=connector_config,
                    secrets=secrets,
                ),
            )
            connector_created = True
        db.commit()
        db.refresh(row)
        connector_id = row.id
        connector_response = ConnectorResponse.model_validate(_connector_response_payload(row))
    else:
        db.commit()

    return ConnectorBootstrapResponse(
        provider_key=provider_key,
        connector_id=connector_id,
        created=connector_created,
        updated=connector_updated,
        consent_url=consent_url,
        required_scopes=list(scope_resolution["required_scopes"]),
        selected_scopes=list(scope_resolution["selected_scopes"]),
        connector=connector_response,
    )


@router.post("/connectors/{connector_id}/pull", response_model=ConnectorResponse)
def pull_connector_now(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    attempt = 0
    while attempt < SQLITE_LOCK_RETRY_ATTEMPTS:
        attempt += 1
        row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
        connector_id_value = row.id
        try:
            run_connector_once(db, tenant_id=ctx.tenant.id, connector=row)
            db.commit()
            db.refresh(row)
            return ConnectorResponse.model_validate(_connector_response_payload(row))
        except ValueError as exc:
            # The pull could not start (its address not allowed, its configuration incomplete): said on the
            # connector, as the schedule would, rather than an unexplained server error.
            db.rollback()
            failed = record_connector_failure(db, tenant_id=ctx.tenant.id, connector_id=connector_id_value, error=exc)
            db.commit()
            if failed is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found") from exc
            db.refresh(failed)
            return ConnectorResponse.model_validate(_connector_response_payload(failed))
        except OperationalError as exc:
            db.rollback()
            if _is_sqlite_lock_error(exc) and attempt < SQLITE_LOCK_RETRY_ATTEMPTS:
                time.sleep(SQLITE_LOCK_RETRY_BACKOFF_SECONDS * attempt)
                continue
            if _is_sqlite_lock_error(exc):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Database busy while running connector pull. Retry in a few seconds.",
                ) from exc
            raise

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Connector pull could not acquire database lock after retries.",
    )


@router.post("/connectors/{connector_id}/test", response_model=ConnectorTestResponse)
def test_connector(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Test connection: sign in, then one small read per kind of data, each step said in plain words (which
    permission to grant, which region or address to fix). Stores nothing."""

    from app.services.connector_test_service import check_connector_connection

    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    result = check_connector_connection(row)
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=(ctx.user.id if ctx.user is not None else None),
        actor_type="human",
        action="monitoring.connector.test",
        resource_type="connector",
        resource_id=row.id,
        payload={"provider_key": row.provider_key, "ok": result["ok"]},
    )
    db.commit()
    return ConnectorTestResponse.model_validate(result)


@router.get("/connectors/{connector_id}/items")
def list_connector_items(
    connector_id: str,
    item_type: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """What this connector fetched (findings, alerts, incidents, projects…), most recently seen first."""

    from app.services.connector_item_service import list_items

    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    return list_items(db, tenant_id=ctx.tenant.id, connector_id=row.id, item_type=item_type, severity=severity, limit=limit, offset=offset)


# ── Microsoft Defender: enforcement (custom indicators) and coverage (HK-00.03.72) ────────────────────────────────


class DefenderIndicatorSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    block: bool | None = None
    warn: bool | None = None
    audit: bool | None = None
    expiry_days: int | None = None
    device_groups: list[str] | str | None = None
    generate_alert: bool | None = None
    preview_threshold: int | None = None


class DefenderIndicatorSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: The plan_hash of the preview the administrator approved (needed for the first sync and for big changes).
    approved_plan: str | None = Field(default=None, max_length=64)


def _defender_connector(db: Session, ctx: TenantContext, connector_id: str) -> Connector:
    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    if (row.provider_key or row.connector_type) != "microsoft_defender":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only a Microsoft Defender connector has this.")
    return row


@router.get("/connectors/{connector_id}/defender/indicators")
def defender_indicators_view(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """The indicator settings, what Hawk AI has in Defender (its own indicators only), and the last sync."""

    from app.services.defender_indicator_service import overview

    return overview(db, connector=_defender_connector(db, ctx, connector_id))


@router.put("/connectors/{connector_id}/defender/indicators/settings")
def defender_indicators_settings(
    connector_id: str,
    payload: DefenderIndicatorSettings,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_indicator_service import clean_settings, overview

    row = _defender_connector(db, ctx, connector_id)
    current = dict((row.config or {}).get("defender_indicators") or {})
    try:
        merged = clean_settings(payload.model_dump(exclude_unset=True), current)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    row.config = {**(row.config or {}), "defender_indicators": merged}
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=(ctx.user.id if ctx.user is not None else None),
        actor_type="human",
        action="defender.indicators.settings",
        resource_type="connector",
        resource_id=row.id,
        payload={"before": current, "after": merged},
    )
    db.commit()
    db.refresh(row)
    return overview(db, connector=row)


@router.post("/connectors/{connector_id}/defender/indicators/preview")
def defender_indicators_preview(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """What a sync would add, change and remove in Defender now. Sends nothing."""

    from app.services.defender_indicator_service import preview

    row = _defender_connector(db, ctx, connector_id)
    body = preview(db, connector=row)
    db.commit()
    return body


@router.post("/connectors/{connector_id}/defender/indicators/sync")
def defender_indicators_sync(
    connector_id: str,
    payload: DefenderIndicatorSyncRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Send Hawk AI's decisions to Defender now. The first sync, and one that changes more than the preview threshold,
    needs the plan_hash of the preview the administrator approved."""

    from app.services.connector_activity import connector_scope
    from app.services.connector_secret_service import decrypt_connector_secrets
    from app.services.defender_indicator_service import IndicatorSyncError, sync
    from app.services.integration_connector_service import validate_monitoring_connector_destination

    row = _defender_connector(db, ctx, connector_id)
    try:
        policy = validate_monitoring_connector_destination(provider_key="microsoft_defender", connector_config=dict(row.config or {}))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    try:
        with connector_scope(tenant_id=ctx.tenant.id, connector=row.name or "microsoft_defender", connector_id=row.id):
            result = sync(
                db,
                connector=row,
                secrets=decrypt_connector_secrets(row.encrypted_secrets),
                destination_policy=policy,
                approved_plan=payload.approved_plan,
                actor_user_id=(ctx.user.id if ctx.user is not None else None),
            )
    except IndicatorSyncError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.message) from exc
    db.commit()
    return result


@router.get("/connectors/{connector_id}/defender/coverage")
def defender_coverage_view(
    connector_id: str,
    include_servers: bool = False,
    platform: str | None = Query(default=None, pattern="^(windows|macos)$"),
    search: str | None = Query(default=None, max_length=128),
    format: str | None = Query(default=None, pattern="^(json|csv)$"),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """"N of M active Defender devices have Hawk AI", and the active Windows and macOS devices without it
    (?format=csv for a spreadsheet)."""

    from fastapi.responses import Response

    from app.services.defender_coverage_service import coverage, coverage_csv

    row = _defender_connector(db, ctx, connector_id)
    result = coverage(db, connector=row, include_servers=include_servers, platform=platform, search=search, limit=5000 if format == "csv" else 500)
    if format == "csv":
        return Response(
            content=coverage_csv(result),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="defender-devices-without-hawk-ai.csv"', "Cache-Control": "no-store"},
        )
    return result


@router.get("/defender/coverage")
def defender_coverage_for_rollout(
    include_servers: bool = False,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """The rollout page's line: coverage of the first Defender connector with devices, or null without one."""

    from app.services.defender_coverage_service import coverage_for_tenant

    return {"coverage": coverage_for_tenant(db, tenant_id=ctx.tenant.id, include_servers=include_servers)}


# ── HK-00.03.76: Defender for Cloud Apps, Defender response actions, CrowdStrike parity ─────────────────────────────


def _actor(ctx: TenantContext) -> str | None:
    return ctx.user.id if ctx.user is not None else None


def _connector_secrets_and_policy(row: Connector, provider_key: str) -> tuple[dict, object]:
    from app.services.connector_secret_service import decrypt_connector_secrets
    from app.services.integration_connector_service import validate_monitoring_connector_destination

    try:
        policy = validate_monitoring_connector_destination(provider_key=provider_key, connector_config=dict(row.config or {}))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return (decrypt_connector_secrets(row.encrypted_secrets) if row.encrypted_secrets else {}), policy


class DefenderCloudAppsSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


class PlanApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_hash: str = Field(min_length=8, max_length=64, pattern="^[0-9a-f]+$")


@router.get("/connectors/{connector_id}/defender/cloud-apps")
def defender_cloud_apps_view(
    connector_id: str,
    format: str | None = Query(default=None, pattern="^(json|csv)$"),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """AI apps found by Defender for Cloud Apps' Cloud Discovery, Hawk AI's decision and the matching tag."""

    from fastapi.responses import Response

    from app.services.defender_cloud_apps_service import tag_ledger, tag_plan, tag_plan_csv

    row = _defender_connector(db, ctx, connector_id)
    plan = tag_plan(db, connector=row)
    if format == "csv":
        return Response(
            content=tag_plan_csv(plan),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="defender-cloud-apps-ai-tags.csv"', "Cache-Control": "no-store"},
        )
    return {**plan, "ledger": tag_ledger(db, connector=row)}


@router.put("/connectors/{connector_id}/defender/cloud-apps/settings")
def defender_cloud_apps_settings(
    connector_id: str,
    payload: DefenderCloudAppsSettings,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_cloud_apps_service import clean_settings, tag_plan

    row = _defender_connector(db, ctx, connector_id)
    before = dict((row.config or {}).get("defender_cloud_apps") or {})
    try:
        merged = clean_settings(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    row.config = {**(row.config or {}), "defender_cloud_apps": merged}
    write_audit_log(
        db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), actor_type="human", action="defender.cloud_apps.settings",
        resource_type="connector", resource_id=row.id, payload={"before": before, "after": merged},
    )
    db.commit()
    db.refresh(row)
    return tag_plan(db, connector=row)


@router.post("/connectors/{connector_id}/defender/cloud-apps/refresh")
def defender_cloud_apps_refresh(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Read Cloud Discovery now (also done after each pull while turned on)."""

    from app.services.connector_activity import connector_scope
    from app.services.defender_cloud_apps_service import refresh, settings_of

    row = _defender_connector(db, ctx, connector_id)
    if not settings_of(row.config)["enabled"]:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Reading Defender for Cloud Apps discovery is off for this connector.")
    secrets, policy = _connector_secrets_and_policy(row, "microsoft_defender")
    with connector_scope(tenant_id=ctx.tenant.id, connector=row.name or "microsoft_defender", connector_id=row.id):
        result = refresh(db, connector=row, secrets=secrets, destination_policy=policy)
    db.commit()
    return result


@router.post("/connectors/{connector_id}/defender/cloud-apps/tags/preview")
def defender_cloud_apps_tag_preview(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_cloud_apps_service import tag_preview

    row = _defender_connector(db, ctx, connector_id)
    body = tag_preview(db, connector=row)
    db.commit()
    return body


@router.post("/connectors/{connector_id}/defender/cloud-apps/tags/approve")
def defender_cloud_apps_tag_approve(
    connector_id: str,
    payload: PlanApproval,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_cloud_apps_service import tag_approve

    row = _defender_connector(db, ctx, connector_id)
    result = tag_approve(db, connector=row, plan_hash=payload.plan_hash, actor_user_id=_actor(ctx))
    if result["status"] != "approved":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=result["message"])
    db.commit()
    return result


class DefenderResponseSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    allow_self_approval: bool | None = None
    allowed_actions: list[str] | None = Field(default=None, max_length=10)


class DefenderResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(max_length=48)
    device_id: str | None = Field(default=None, max_length=64, pattern="^[0-9A-Fa-f]{40}$")
    finding_id: str | None = Field(default=None, max_length=64, pattern="^[A-Za-z0-9-]{1,64}$")
    comment: str = Field(min_length=3, max_length=1000)
    isolation_type: str | None = Field(default=None, pattern="^(Selective|Full)$")
    scan_type: str | None = Field(default=None, pattern="^(Quick|Full)$")


class DefenderResponseDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


def _response_error(exc: Exception) -> HTTPException:
    return HTTPException(status_code=getattr(exc, "status", 400), detail=getattr(exc, "message", "Response action refused."))


@router.get("/connectors/{connector_id}/defender/response")
def defender_response_view(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    from app.services.defender_response_service import overview

    return overview(db, connector=_defender_connector(db, ctx, connector_id))


@router.put("/connectors/{connector_id}/defender/response/settings")
def defender_response_settings(
    connector_id: str,
    payload: DefenderResponseSettings,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_response_service import clean_settings, overview

    row = _defender_connector(db, ctx, connector_id)
    before = dict((row.config or {}).get("defender_response") or {})
    try:
        merged = clean_settings(payload.model_dump(exclude_unset=True), before)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    row.config = {**(row.config or {}), "defender_response": merged}
    write_audit_log(
        db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), actor_type="human", action="defender.response.settings",
        resource_type="connector", resource_id=row.id, payload={"before": before, "after": merged},
    )
    db.commit()
    db.refresh(row)
    return overview(db, connector=row)


@router.post("/connectors/{connector_id}/defender/response/actions", status_code=status.HTTP_201_CREATED)
def defender_response_request(
    connector_id: str,
    payload: DefenderResponseRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Ask for a response action on a device; nothing is sent to Defender until an administrator approves it."""

    from app.services.defender_response_service import ResponseActionError, public, request_action

    row = _defender_connector(db, ctx, connector_id)
    params = {k: v for k, v in (("isolation_type", payload.isolation_type), ("scan_type", payload.scan_type)) if v}
    try:
        action = request_action(
            db, connector=row, action=payload.action, device_id=payload.device_id, finding_id=payload.finding_id,
            comment=payload.comment, params=params, actor_user_id=_actor(ctx),
        )
    except ResponseActionError as exc:
        raise _response_error(exc) from exc
    db.commit()
    return public(action)


@router.post("/connectors/{connector_id}/defender/response/actions/{action_id}/approve")
def defender_response_approve(
    connector_id: str,
    action_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.connector_activity import connector_scope
    from app.services.defender_response_service import ResponseActionError, approve_action, public

    row = _defender_connector(db, ctx, connector_id)
    secrets, policy = _connector_secrets_and_policy(row, "microsoft_defender")
    try:
        with connector_scope(tenant_id=ctx.tenant.id, connector=row.name or "microsoft_defender", connector_id=row.id):
            action = approve_action(db, connector=row, action_id=action_id, actor_user_id=_actor(ctx), secrets=secrets, destination_policy=policy)
    except ResponseActionError as exc:
        raise _response_error(exc) from exc
    db.commit()
    return public(action)


@router.post("/connectors/{connector_id}/defender/response/actions/{action_id}/reject")
def defender_response_reject(
    connector_id: str,
    action_id: str,
    payload: DefenderResponseDecision,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.defender_response_service import ResponseActionError, public, reject_action

    row = _defender_connector(db, ctx, connector_id)
    try:
        action = reject_action(db, connector=row, action_id=action_id, actor_user_id=_actor(ctx), reason=payload.reason or "")
    except ResponseActionError as exc:
        raise _response_error(exc) from exc
    db.commit()
    return public(action)


@router.post("/connectors/{connector_id}/defender/response/actions/{action_id}/refresh")
def defender_response_refresh(
    connector_id: str,
    action_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Read the action's status in Defender now (also done after each pull)."""

    from app.services.connector_activity import connector_scope
    from app.services.defender_response_service import ResponseActionError, poll_action, public

    row = _defender_connector(db, ctx, connector_id)
    secrets, policy = _connector_secrets_and_policy(row, "microsoft_defender")
    try:
        with connector_scope(tenant_id=ctx.tenant.id, connector=row.name or "microsoft_defender", connector_id=row.id):
            action = poll_action(db, connector=row, action_id=action_id, secrets=secrets, destination_policy=policy)
    except ResponseActionError as exc:
        raise _response_error(exc) from exc
    db.commit()
    return public(action)


def _crowdstrike_connector(db: Session, ctx: TenantContext, connector_id: str) -> Connector:
    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    if (row.provider_key or row.connector_type) != "crowdstrike":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only a CrowdStrike connector has this.")
    return row


class CrowdStrikeIocSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    block: bool | None = None
    warn: bool | None = None
    block_action: str | None = Field(default=None, pattern="^(detect|prevent)$")
    expiry_days: int | None = None
    preview_threshold: int | None = None


class CrowdStrikeIocSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved_plan: str | None = Field(default=None, max_length=64)


@router.get("/connectors/{connector_id}/crowdstrike/coverage")
def crowdstrike_coverage_view(
    connector_id: str,
    include_servers: bool = False,
    search: str | None = Query(default=None, max_length=128),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    """"N of M active Falcon hosts have Hawk AI", and the active Windows and macOS hosts without it."""

    from app.services.crowdstrike_service import coverage

    return coverage(db, connector=_crowdstrike_connector(db, ctx, connector_id), include_servers=include_servers, search=search)


@router.get("/connectors/{connector_id}/crowdstrike/iocs")
def crowdstrike_iocs_view(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    from app.services.crowdstrike_service import overview

    return overview(db, connector=_crowdstrike_connector(db, ctx, connector_id))


@router.put("/connectors/{connector_id}/crowdstrike/iocs/settings")
def crowdstrike_iocs_settings(
    connector_id: str,
    payload: CrowdStrikeIocSettings,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.crowdstrike_service import clean_ioc_settings, overview

    row = _crowdstrike_connector(db, ctx, connector_id)
    before = dict((row.config or {}).get("crowdstrike_iocs") or {})
    try:
        merged = clean_ioc_settings(payload.model_dump(exclude_unset=True), before)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    row.config = {**(row.config or {}), "crowdstrike_iocs": merged}
    write_audit_log(
        db, tenant_id=ctx.tenant.id, actor_user_id=_actor(ctx), actor_type="human", action="crowdstrike.iocs.settings",
        resource_type="connector", resource_id=row.id, payload={"before": before, "after": merged},
    )
    db.commit()
    db.refresh(row)
    return overview(db, connector=row)


@router.post("/connectors/{connector_id}/crowdstrike/iocs/preview")
def crowdstrike_iocs_preview(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.crowdstrike_service import preview

    row = _crowdstrike_connector(db, ctx, connector_id)
    body = preview(db, connector=row)
    db.commit()
    return body


@router.post("/connectors/{connector_id}/crowdstrike/iocs/sync")
def crowdstrike_iocs_sync(
    connector_id: str,
    payload: CrowdStrikeIocSyncRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.services.connector_activity import connector_scope
    from app.services.crowdstrike_service import CrowdStrikeError, sync

    row = _crowdstrike_connector(db, ctx, connector_id)
    secrets, policy = _connector_secrets_and_policy(row, "crowdstrike")
    try:
        with connector_scope(tenant_id=ctx.tenant.id, connector=row.name or "crowdstrike", connector_id=row.id):
            result = sync(db, connector=row, secrets=secrets, destination_policy=policy, approved_plan=payload.approved_plan, actor_user_id=_actor(ctx))
    except CrowdStrikeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.message) from exc
    db.commit()
    return result


@router.patch("/connectors/{connector_id}", response_model=ConnectorResponse)
def update_connector(
    connector_id: str,
    payload: ConnectorUpdate,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    """Fix a connector in place: its name, schedule, configuration (region, tenant, address) or credentials. Secrets
    are merged into the encrypted store and never returned."""

    from app.services.connector_secret_service import decrypt_connector_secrets

    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    _refuse_guarded_config(payload.config)
    changed: list[str] = []
    if payload.name is not None and payload.name.strip():
        row.name = payload.name.strip()
        changed.append("name")
    if payload.enabled is not None:
        row.enabled = bool(payload.enabled)
        changed.append("enabled")
    if payload.polling_interval_minutes is not None:
        row.polling_interval_minutes = int(payload.polling_interval_minutes)
        changed.append("polling_interval_minutes")
    if payload.config is not None:
        config = dict(row.config or {})
        for key, value in payload.config.items():
            if value is None or value == "":
                config.pop(str(key), None)
            else:
                config[str(key)] = value
        if (row.provider_key or row.connector_type or "").lower() == "cyberark":
            config = cyberark_saved_config(config, previous=dict(row.config or {}))
        row.config = config
        changed.append("config")
    if payload.secrets is not None:
        secrets = decrypt_connector_secrets(row.encrypted_secrets) if row.encrypted_secrets else {}
        for key, value in payload.secrets.items():
            if value is None or str(value).strip() == "":
                secrets.pop(str(key), None)
            else:
                secrets[str(key)] = str(value).strip()
        row.encrypted_secrets = encrypt_connector_secrets(secrets)
        changed.append("secrets")
    if "config" in changed or "secrets" in changed:
        # The connector as it would be saved must still be able to sign in (a required setting or the only
        # credential cleared, a malformed ID): refused in plain words, and nothing is changed.
        problems = connector_setup_problems(row.provider_key or row.connector_type or "", dict(row.config or {}), decrypt_connector_secrets(row.encrypted_secrets) if row.encrypted_secrets else {})
        if problems:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=" ".join(problems))
        if (row.provider_key or row.connector_type) == "microsoft_defender":
            from app.services.defender_endpoint_service import CLOUDS, clear_token_cache, cloud_key

            try:
                cloud_key(dict(row.config or {}))
            except ValueError:
                db.rollback()
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"defender_cloud must be one of {', '.join(CLOUDS)}") from None
            # New credentials or a new cloud: no token signed in with the old ones is used again.
            clear_token_cache()
    if row.status == "revoked" and changed:
        row.status = "active"
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=(ctx.user.id if ctx.user is not None else None),
        actor_type="human",
        action="monitoring.connector.update",
        resource_type="connector",
        resource_id=row.id,
        payload={"provider_key": row.provider_key, "changed": changed, "config_keys": sorted((payload.config or {}).keys()), "secret_keys": sorted((payload.secrets or {}).keys())},
    )
    db.commit()
    db.refresh(row)
    return ConnectorResponse.model_validate(_connector_response_payload(row))


@router.delete("/connectors/{connector_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_connector(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.manage")),
    db: Session = Depends(get_db),
):
    from app.db.models.monitoring import ConnectorItem
    from sqlalchemy import delete as sa_delete

    row = db.scalar(select(Connector).where(Connector.id == connector_id, Connector.tenant_id == ctx.tenant.id))
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    db.execute(sa_delete(ConnectorItem).where(ConnectorItem.connector_id == row.id))
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=(ctx.user.id if ctx.user is not None else None),
        actor_type="human",
        action="monitoring.connector.delete",
        resource_type="connector",
        resource_id=row.id,
        payload={"provider_key": row.provider_key, "name": row.name},
    )
    db.delete(row)
    db.commit()
    return None


@router.get("/connectors/{connector_id}/evaluation", response_model=ConnectorEvaluationResponse)
def evaluate_connector(
    connector_id: str,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    evaluation = connector_evaluation(
        db,
        tenant_id=ctx.tenant.id,
        connector_id=connector_id,
    )
    if evaluation is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
    return ConnectorEvaluationResponse.model_validate(evaluation)


@router.post("/signals", response_model=MonitoringSignalResponse)
def ingest_signal(
    payload: SignalIngestRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.operate")),
    db: Session = Depends(get_db),
):
    try:
        signal = ingest_monitoring_signal(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=payload.ai_system_id,
            signal_type=payload.signal_type,
            severity=payload.severity,
            payload=payload.payload,
            actor_user_id=None,
        )
        db.commit()
        db.refresh(signal)
        return MonitoringSignalResponse.model_validate(signal)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/shadow-events", response_model=MonitoringSignalResponse)
def ingest_shadow(
    payload: ShadowEventRequest,
    ctx: TenantContext = Depends(require_permission("monitoring.operate")),
    db: Session = Depends(get_db),
):
    try:
        signal = ingest_shadow_event(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=payload.ai_system_id,
            event_type=payload.event_type,
            payload=payload.payload,
            actor_user_id=None,
        )
        db.commit()
        db.refresh(signal)
        return MonitoringSignalResponse.model_validate(signal)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/drift-alerts", response_model=ListEnvelope[DriftAlertResponse])
def list_drift_alerts(
    status_filter: str | None = None,
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("monitoring.review")),
    db: Session = Depends(get_db),
):
    query = select(DriftAlert).where(DriftAlert.tenant_id == ctx.tenant.id)
    if status_filter:
        query = query.where(DriftAlert.status == status_filter)
    page_items, total, safe_page, safe_page_size = paginate_query(
        db,
        query.order_by(DriftAlert.created_at.desc()),
        page=page,
        page_size=page_size,
        transform=lambda row: DriftAlertResponse.model_validate(row),
    )
    return ListEnvelope[DriftAlertResponse](
        items=page_items,
        total=total,
        page=safe_page,
        page_size=safe_page_size,
    )


@router.get("/connectors/coverage", response_model=ListEnvelope[ConnectorCoverageResponse])
def list_connector_coverage(
    provider_key: str | None = None,
    page: int = Query(1, ge=1, le=MAX_PAGE),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    rows = connector_control_coverage(
        db,
        tenant_id=ctx.tenant.id,
        provider_key=provider_key,
    )
    dto_rows = [ConnectorCoverageResponse.model_validate(row) for row in rows]
    page_items, total, safe_page, safe_page_size = paginate_rows(dto_rows, page=page, page_size=page_size)
    return ListEnvelope[ConnectorCoverageResponse](
        items=page_items,
        total=total,
        page=safe_page,
        page_size=safe_page_size,
    )


@router.get("/connectors/coverage/summary", response_model=ConnectorCoverageSummaryResponse)
def connector_coverage_summary_view(
    provider_key: str | None = None,
    ctx: TenantContext = Depends(require_permission("monitoring.view")),
    db: Session = Depends(get_db),
):
    payload = connector_coverage_summary(
        db,
        tenant_id=ctx.tenant.id,
        provider_key=provider_key,
    )
    return ConnectorCoverageSummaryResponse.model_validate(payload)
