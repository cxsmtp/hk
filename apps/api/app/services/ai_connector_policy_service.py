"""AI connector connections: whether employees may connect company data sources to AI assistants in the browser.

"Connect Google Drive" (or Gmail, OneDrive / SharePoint, Outlook, GitHub, Slack, Dropbox, Box, Notion, ...) in ChatGPT,
Claude, Gemini, Copilot and the other AI assistants is an OAuth consent: once given, the AI vendor reads the data from its
own servers, where nothing on the device can intercept it. Afterwards Hawk AI can only find and revoke the grant
(app/services/google_drive_agent_access_service.py, app/services/m365_agent_access_service.py). This policy acts before:

- **Policy** (this module): per data source, and optionally per AI app, ``allow`` | ``warn`` | ``block``; default
  ``warn`` for every company data source. Edited on the Policies page (GET/PUT /ai-connector-policy, audit-logged as
  ``policy.ai_connector_policy_updated``) and synced to the browser extension (``ai_connector_policy`` in
  GET /extension/policy-sync).
- **Detection** (the extension, extension/src/ai-connector-guard.ts): the consent page on the identity provider whose
  redirect_uri (or client id) belongs to an AI vendor, from the connector catalogue (app/services/ai_connector_catalogue.py).
  Block: the consent page is replaced by Hawk AI's blocked page. Warn: an interstitial with Continue / Cancel.
- **Telemetry** (``record_connect_attempt``): the extension reports ``ai_connector_connect_attempt`` with the data
  source, the AI app, the provider and the decision; the consent URL arrives without its query values (no code, state
  or token) and is stripped again here. It becomes a monitoring signal, an evidence node, an activity event and a
  finding that links to the pages where an existing grant is revoked.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.observability import log_structured
from app.db.models.ai_connector_policy import TenantAIConnectorPolicy
from app.db.models.monitoring import MonitoringSignal
from app.services.ai_connector_catalogue import CONNECTOR_CATALOGUE, DATA_SOURCES, ai_app_names
from app.services.audit_service import write_audit_log

ACTIONS = ("allow", "warn", "block")
DEFAULT_ACTION = "warn"
EVENT_TYPE = "ai_connector_connect_attempt"
SIGNAL_TYPE = f"browser.{EVENT_TYPE}"
#: What the extension reports it did: the policy's action, or what the person chose on the warning.
DECISIONS = ("allow", "warn", "warn_continued", "warn_cancelled", "block")
MATCHED_BY = ("redirect_uri", "client_id", "connector_ui")
#: A decision after which the data source may now be connected (the person went on to the consent page).
PROCEEDED = {"allow", "warn_continued"}

_ID = re.compile(r"^[a-z0-9][a-z0-9_]{1,39}$")
_HOST = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_QUERY_KEY = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,40}$")

#: Where an already granted connection is reviewed and revoked (the console's agent access pages).
REVOKE_LINKS: dict[str, dict[str, str]] = {
    "google_drive": {"href": "/integrations#agent-access", "label": "Integrations → Google Workspace agent access"},
    "gmail": {"href": "/integrations#agent-access", "label": "Integrations → Google Workspace agent access"},
    "onedrive_sharepoint": {"href": "/integrations/microsoft-365", "label": "Integrations → Microsoft 365 agent access"},
    "outlook": {"href": "/integrations/microsoft-365", "label": "Integrations → Microsoft 365 agent access"},
    "github": {"href": "/control-coverage/source-control/github-repository-boundary", "label": "GitHub repository boundary"},
}
_DEFAULT_REVOKE_LINK = {"href": "/integrations", "label": "Integrations"}


class AIConnectorPolicyError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _app_ids() -> list[str]:
    return [app["id"] for app in CONNECTOR_CATALOGUE["ai_apps"]]


def _defaults(tenant_id: str) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "enabled": True,
        "default_action": DEFAULT_ACTION,
        "source_actions": {},
        "app_actions": {},
        "updated_by_email": "",
        "updated_at": None,
    }


def get_policy(db: Session, *, tenant_id: str) -> dict[str, Any]:
    row = db.get(TenantAIConnectorPolicy, tenant_id)
    if row is None:
        return _defaults(tenant_id)
    return {
        "tenant_id": tenant_id,
        "enabled": bool(row.enabled),
        "default_action": row.default_action if row.default_action in ACTIONS else DEFAULT_ACTION,
        "source_actions": {k: v for k, v in dict(row.source_actions or {}).items() if k in DATA_SOURCES and v in ACTIONS},
        "app_actions": {
            app: {k: v for k, v in dict(actions or {}).items() if k in DATA_SOURCES and v in ACTIONS}
            for app, actions in dict(row.app_actions or {}).items()
            if isinstance(actions, dict)
        },
        "updated_by_email": row.updated_by_email or "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def resolve_action(policy: dict[str, Any], *, source: str, ai_app: str | None) -> str:
    """The action for one data source and AI app: the app's own rule, else the data source's, else the default
    (the same order as the extension's connectorDecision)."""

    if not policy.get("enabled", True):
        return "allow"
    app_rule = (policy.get("app_actions") or {}).get(ai_app or "", {}).get(source)
    if app_rule in ACTIONS:
        return app_rule
    source_rule = (policy.get("source_actions") or {}).get(source)
    if source_rule in ACTIONS:
        return source_rule
    default = policy.get("default_action")
    return default if default in ACTIONS else DEFAULT_ACTION


def _clean_action(value: Any, *, field: str) -> str:
    action = str(value or "").strip().lower()
    if action not in ACTIONS:
        raise AIConnectorPolicyError(f"{field} must be allow, warn or block")
    return action


def _clean_sources(values: Any, *, field: str) -> dict[str, str]:
    if values is None:
        return {}
    if not isinstance(values, dict):
        raise AIConnectorPolicyError(f"{field} must be an object keyed by data source")
    out: dict[str, str] = {}
    for source, action in values.items():
        if source not in DATA_SOURCES:
            raise AIConnectorPolicyError(f"{field}: unknown data source '{str(source)[:40]}' (expected one of {', '.join(DATA_SOURCES)})")
        if action in (None, ""):
            continue
        out[source] = _clean_action(action, field=f"{field}.{source}")
    return out


def _clean_apps(values: Any) -> dict[str, dict[str, str]]:
    if values is None:
        return {}
    if not isinstance(values, dict):
        raise AIConnectorPolicyError("app_actions must be an object keyed by AI app")
    known = _app_ids()
    out: dict[str, dict[str, str]] = {}
    for app, actions in values.items():
        if app not in known:
            raise AIConnectorPolicyError(f"app_actions: unknown AI app '{str(app)[:40]}' (expected one of {', '.join(known)})")
        cleaned = _clean_sources(actions, field=f"app_actions.{app}")
        if cleaned:
            out[app] = cleaned
    return out


def update_policy(
    db: Session,
    *,
    tenant_id: str,
    payload: dict[str, Any],
    actor_user_id: str | None,
    actor_email: str,
) -> dict[str, Any]:
    before = get_policy(db, tenant_id=tenant_id)
    values = {
        "enabled": bool(payload.get("enabled", before["enabled"])),
        "default_action": _clean_action(payload.get("default_action", before["default_action"]), field="default_action"),
        "source_actions": _clean_sources(payload.get("source_actions", before["source_actions"]), field="source_actions"),
        "app_actions": _clean_apps(payload.get("app_actions", before["app_actions"])),
    }
    row = db.get(TenantAIConnectorPolicy, tenant_id)
    if row is None:
        row = TenantAIConnectorPolicy(tenant_id=tenant_id)
        db.add(row)
    for key, value in values.items():
        setattr(row, key, value)
    row.updated_by_email = str(actor_email or "")[:320]
    row.updated_at = _now()
    changed = [key for key, value in values.items() if before.get(key) != value]
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="policy.ai_connector_policy_updated",
        resource_type="tenant_ai_connector_policy",
        resource_id=tenant_id,
        payload={**values, "changed": changed},
    )
    db.flush()
    return get_policy(db, tenant_id=tenant_id)


def policy_for_extension(db: Session, *, tenant_id: str) -> dict[str, Any]:
    """What the extension needs (synced with the rest of its policy)."""

    policy = get_policy(db, tenant_id=tenant_id)
    return {
        "enabled": policy["enabled"],
        "default_action": policy["default_action"],
        "source_actions": dict(policy["source_actions"]),
        "app_actions": {app: dict(actions) for app, actions in policy["app_actions"].items()},
    }


def policy_view(db: Session, *, tenant_id: str) -> dict[str, Any]:
    """The console's answer: the policy, the data sources and AI apps it can name, and where grants are revoked."""

    return {
        "policy": get_policy(db, tenant_id=tenant_id),
        "data_sources": [{"id": key, "label": label, "revoke": REVOKE_LINKS.get(key, _DEFAULT_REVOKE_LINK)} for key, label in DATA_SOURCES.items()],
        "ai_apps": [{"id": key, "label": label} for key, label in ai_app_names().items()],
        "actions": list(ACTIONS),
    }


# ---- Telemetry ------------------------------------------------------------------------------------------------------


def strip_query_values(url: Any) -> str:
    """scheme://host/path?key1=&key2= : the consent URL without its query values or fragment (an authorization code,
    state, nonce or login hint never stays), and only well-formed keys."""

    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return ""
    keys: list[str] = []
    for pair in parts.query.split("&"):
        key = pair.split("=", 1)[0]
        if _QUERY_KEY.match(key) and key not in keys:
            keys.append(key)
    path = re.sub(r"[^A-Za-z0-9._~/%-]", "", parts.path or "/")[:200] or "/"
    base = f"{parts.scheme}://{parts.hostname.lower()}{path}"
    return f"{base}?{'&'.join(f'{key}=' for key in keys[:30])}" if keys else base


def _choice(value: Any, allowed: tuple[str, ...] | list[str] | dict[str, Any], default: str) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else default


def revoke_link(source: str) -> dict[str, str]:
    return dict(REVOKE_LINKS.get(source, _DEFAULT_REVOKE_LINK))


def record_connect_attempt(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str | None,
    payload: dict[str, Any],
    domain: str,
    policy_version: str = "",
    platform_mode: str = "",
) -> dict[str, Any]:
    """Store one ``ai_connector_connect_attempt``. Only the known fields are read; the URL is stripped of query values."""

    from app.services.evidence_service import create_evidence_node
    from app.services.findings_service import _upsert_finding

    source = _choice(payload.get("connector_source"), DATA_SOURCES, "other")
    app_id = str(payload.get("connector_ai_app") or "").strip().lower()
    app_id = app_id if _ID.match(app_id) else "unknown"
    app_name = ai_app_names().get(app_id, app_id)
    provider = str(payload.get("connector_provider") or "").strip().lower()
    provider = provider if _ID.match(provider) else "unknown"
    decision = _choice(payload.get("connector_decision"), DECISIONS, "warn")
    matched_by = _choice(payload.get("connector_matched_by"), MATCHED_BY, "redirect_uri")
    redirect_host = str(payload.get("connector_redirect_host") or "").strip().lower()
    redirect_host = redirect_host if _HOST.match(redirect_host) else ""
    consent_url = strip_query_values(payload.get("url"))
    correlation_id = str(payload.get("correlation_id") or "").strip()[:128] or None
    source_label = DATA_SOURCES[source]
    proceeded = decision in PROCEEDED
    severity = "high" if proceeded else "med"
    link = revoke_link(source)
    title = (
        f"{source_label} connected to {app_name}" if proceeded else
        f"Connecting {source_label} to {app_name} was {'blocked' if decision == 'block' else 'stopped at the warning' if decision in {'warn', 'warn_cancelled'} else 'attempted'}"
    )
    details = {
        "event_type": EVENT_TYPE,
        "domain": domain,
        "url": consent_url,
        "connector_source": source,
        "connector_source_label": source_label,
        "connector_ai_app": app_id,
        "connector_ai_app_name": app_name,
        "connector_provider": provider,
        "connector_decision": decision,
        "connector_matched_by": matched_by,
        "connector_redirect_host": redirect_host,
        "decision": "block" if decision == "block" else "warn" if decision.startswith("warn") else "allow",
        "action_taken": f"{decision}:ai_connector",
        "title": title,
        "revoke_href": link["href"],
        "revoke_label": link["label"],
        "user_id": actor_user_id or payload.get("user_id"),
        "endpoint_id": str(payload.get("endpoint_id") or "")[:200] or None,
        "browser": str(payload.get("browser") or "chrome")[:32],
        "extension_version": str(payload.get("extension_version") or "")[:32] or None,
        "correlation_id": correlation_id,
        "source_surface": "browser",
        "policy_version": str(payload.get("policy_version") or policy_version),
        "platform_mode": str(payload.get("platform_mode") or platform_mode),
    }
    signal = MonitoringSignal(tenant_id=tenant_id, ai_system_id=None, signal_type=SIGNAL_TYPE, severity=severity, payload=details)
    db.add(signal)
    db.flush()
    audit = write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="telemetry.browser.ingest",
        resource_type="monitoring_signal",
        resource_id=signal.id,
        payload={"event_type": EVENT_TYPE, "domain": domain, "connector_source": source, "connector_ai_app": app_id, "connector_decision": decision},
        correlation_id=correlation_id,
    )
    evidence = create_evidence_node(
        db,
        tenant_id=tenant_id,
        node_type="browser_telemetry",
        signal_type=SIGNAL_TYPE,
        label=title,
        payload={"monitoring_signal_id": signal.id, **details},
        correlation_id=correlation_id,
    )
    user_email = str(payload.get("user_email") or "").strip().lower()[:320] or None
    finding = _upsert_finding(
        db,
        tenant_id=tenant_id,
        source_surface="browser",
        ai_tool=domain,
        ai_system_id=None,
        user_id=actor_user_id,
        user_email=user_email,
        machine_id=details["endpoint_id"],
        browser_type=details["browser"],
        application=app_name,
        department=None,
        severity=severity,
        finding_type="AI_CONNECTOR_CONNECTED" if proceeded else "AI_CONNECTOR_CONNECT_ATTEMPT",
        risk_category="ai_connector",
        data_classification=None,
        decision=details["decision"],
        recommended_action=(
            f"{title}. Once connected, {app_name} reads {source_label} data on its own servers, where the browser "
            f"cannot see it. Review and revoke the grant: {link['label']} ({link['href']}); set the action for "
            f"{source_label} under Policies → AI connectors."
        ),
        policy_version_id=None,
        evidence_node_ids=[evidence.id],
        related_control_ids=[],
        dedupe_key=f"ai_connector:{'connected' if proceeded else 'attempt'}:{actor_user_id or user_email or details['endpoint_id'] or 'unknown'}:{app_id}:{source}",
    )
    try:
        from app.services.activity_audit_service import record_activity_event

        record_activity_event(
            db,
            tenant_id=tenant_id,
            user_id=actor_user_id,
            payload={
                "timestamp": payload.get("timestamp"),
                "event_type": EVENT_TYPE,
                "action_type": "connector_connect",
                "source_surface": "browser",
                "domain": domain,
                "url": consent_url,
                "ai_app": domain,
                "action_taken": "blocked" if decision == "block" else "warned" if decision in {"warn", "warn_cancelled"} else "allowed",
                "policy_triggered": f"ai_connector:{source}",
                "severity": severity,
                "risk_score": 0.8 if proceeded else 0.5,
                "correlation_id": correlation_id,
                "monitoring_signal_id": signal.id,
                "audit_log_id": audit.id,
                "evidence_node_id": evidence.id,
                "finding_id": finding.finding_id if finding else None,
                "browser": details["browser"],
                "extension_version": details["extension_version"],
                "endpoint_id": details["endpoint_id"],
                "hostname": payload.get("hostname"),
                "os_type": payload.get("os_type"),
                "device_type": payload.get("device_type"),
                "metadata": {k: details[k] for k in ("connector_source", "connector_ai_app", "connector_provider", "connector_decision", "connector_matched_by", "revoke_href")},
            },
        )
    except Exception as exc:  # noqa: BLE001 - the activity view is an enrichment; the signal and finding stay
        log_structured("ai_connector_activity_record_failed", level="warning", tenant_id=tenant_id, error=str(exc)[:200])
    return {
        "status": "ok",
        "monitoring_signal_id": signal.id,
        "audit_log_id": audit.id,
        "evidence_node_id": evidence.id,
        "finding_id": finding.finding_id if finding else None,
        "policy_version": details["policy_version"],
        "platform_mode": details["platform_mode"],
        "governance_recommendation": None,
        "runtime_event_id": None,
    }


def list_attempts(db: Session, *, tenant_id: str, limit: int = 200) -> list[dict[str, Any]]:
    """The latest connect attempts (newest first) for the console."""

    rows = db.scalars(
        select(MonitoringSignal)
        .where(MonitoringSignal.tenant_id == tenant_id, MonitoringSignal.signal_type == SIGNAL_TYPE)
        .order_by(MonitoringSignal.created_at.desc())
        .limit(max(1, min(int(limit), 1000)))
    ).all()
    out = []
    for row in rows:
        payload = row.payload if isinstance(row.payload, dict) else {}
        out.append({
            "id": row.id,
            "at": row.created_at.isoformat() if row.created_at else None,
            "title": payload.get("title"),
            "data_source": payload.get("connector_source"),
            "ai_app": payload.get("connector_ai_app"),
            "ai_app_name": payload.get("connector_ai_app_name"),
            "provider": payload.get("connector_provider"),
            "decision": payload.get("connector_decision"),
            "matched_by": payload.get("connector_matched_by"),
            "user_id": payload.get("user_id"),
            "endpoint_id": payload.get("endpoint_id"),
            "revoke_href": payload.get("revoke_href"),
            "revoke_label": payload.get("revoke_label"),
        })
    return out
