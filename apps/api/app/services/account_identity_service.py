"""Personal vs corporate AI accounts (Pillar 2 S2).

The browser extension (extension/src/account-identity.ts) reads which account is signed in to ChatGPT, Claude, Gemini
or Copilot from what the page itself exposes, and reports only the account's email domain, a salted hash of its local
part, the plan / workspace type and how it was detected. It classifies the account with the tenant policy synced
here (corporate domains, allowed workspace ids) and applies the per-app action (allow / warn / block personal).

This module:
- keeps the tenant policy (tenant_account_policies) and serves it to the extension's policy sync;
- records what the extension saw (ai_account_observations), re-classifying it here from the domain and type;
- generates tenant-restriction header configuration for the customer's own gateway. Hawk's proxy is the console's
  reverse proxy (infra/Dockerfile.proxy, app/services/https_proxy.py): it does not carry users' traffic to the AI
  vendors, so it cannot inject these headers. The configuration is advisory until the customer's gateway applies it,
  and the console says so.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.account_identity import AIAccountObservation, TenantAccountPolicy
from app.services.audit_service import write_audit_log


ACCOUNT_APPS: dict[str, str] = {
    "chatgpt": "ChatGPT",
    "claude": "Claude",
    "gemini": "Gemini",
    "copilot": "Microsoft Copilot (consumer)",
    "m365_copilot": "Microsoft 365 Copilot",
    "perplexity": "Perplexity",
    "mistral": "Mistral Le Chat",
    "deepseek": "DeepSeek",
    "grok": "Grok",
    "meta_ai": "Meta AI",
}
PERSONAL_ACCOUNT_ACTIONS = ("allow", "warn", "block")
_ACTION_RANK = {"allow": 0, "warn": 1, "block": 2}
WORKSPACE_TYPES = ("personal", "team", "enterprise", "unknown")
DETECTION_METHODS = ("session_endpoint", "account_endpoint", "dom_account_label", "host_surface", "none")
CLASSIFICATIONS = ("corporate", "personal", "unknown")
WORKSPACE_MATCHES = ("allowed", "not_allowed", "unknown")

#: Consumer mail domains: an account on one of these is personal whatever the app says (the extension's list).
CONSUMER_EMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
    "mac.com", "yahoo.com", "ymail.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.de", "web.de",
    "mail.com", "zoho.com", "yandex.com", "yandex.ru", "qq.com", "163.com", "126.com",
})

#: How each app's account is detected, and how far it can be trusted (shown in the console).
DETECTION_COVERAGE: list[dict[str, str]] = [
    {
        "app": "chatgpt",
        "method": "session_endpoint",
        "detects": "Account email domain, plan (Free / Plus / Pro / Team / Enterprise / Edu) and workspace id",
        "basis": "The session JSON chatgpt.com loads for itself (/api/auth/session); only these fields are kept.",
        "confidence": "high when signed in; field names need re-validation after OpenAI front-end changes",
    },
    {
        "app": "claude",
        "method": "account_endpoint",
        "detects": "Account email domain, the active organization's plan (Free / Pro / Max / Team / Enterprise) and id",
        "basis": "The account JSON claude.ai loads for itself (/api/account); the active organization comes from its own cookie, or is left unknown when there are several.",
        "confidence": "medium: plan names are mapped from organization capabilities and need validation with real accounts",
    },
    {
        "app": "gemini",
        "method": "dom_account_label",
        "detects": "Account email domain only (Workspace vs consumer is decided by the domain)",
        "basis": "The Google account button's label in the page header.",
        "confidence": "medium: the plan is not visible; a consumer Google account on a company domain looks corporate",
    },
    {
        "app": "copilot",
        "method": "host_surface",
        "detects": "Consumer Copilot is in use (copilot.microsoft.com); the account itself is not read",
        "basis": "The site: work accounts use Microsoft 365 Copilot instead.",
        "confidence": "medium: says which product, not which account",
    },
    {
        "app": "m365_copilot",
        "method": "host_surface",
        "detects": "Microsoft 365 Copilot (Entra ID work account) is in use; which tenant is not visible to the page",
        "basis": "The site (m365.cloud.microsoft, m365copilot.com).",
        "confidence": "low for corporate vs another company's tenant: use tenant restrictions (below) to enforce",
    },
    {
        "app": "perplexity",
        "method": "session_endpoint",
        "detects": "Account email domain only (Enterprise Pro vs a personal plan is not read: the domain decides)",
        "basis": "The session JSON perplexity.ai loads for itself (/api/auth/session, NextAuth); only the email is kept.",
        "confidence": "medium: needs validation with real personal and Enterprise Pro accounts",
    },
    {
        "app": "mistral",
        "method": "host_surface",
        "detects": "Le Chat is in use (chat.mistral.ai); the account is not read",
        "basis": "Its account is held by a separate sign-in service, not readable from the page without extra permissions.",
        "confidence": "classified by site only: personal vs Team / Enterprise is not visible",
    },
    {
        "app": "deepseek",
        "method": "host_surface",
        "detects": "DeepSeek chat is in use (chat.deepseek.com); a consumer service with no company accounts",
        "basis": "The site. Its account details are only available with the page's own bearer token, which Hawk does not read.",
        "confidence": "high that it is a personal account: DeepSeek offers no business workspace",
    },
    {
        "app": "grok",
        "method": "host_surface",
        "detects": "Grok is in use (grok.com); the account is not read",
        "basis": "The site. No same-origin account endpoint is documented.",
        "confidence": "classified by site only: personal vs business is not visible",
    },
    {
        "app": "meta_ai",
        "method": "host_surface",
        "detects": "Meta AI is in use (meta.ai); a consumer service signed in with a Facebook / Instagram / Meta account",
        "basis": "The site.",
        "confidence": "high that it is a personal account: Meta AI offers no company workspace",
    },
]

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_WORKSPACE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_DOMAINS = 50
MAX_WORKSPACE_IDS = 50


class AccountPolicyError(ValueError):
    """An invalid tenant account policy (shown to the administrator)."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_email_domain(value: Any) -> str:
    return str(value or "").strip().lower().lstrip("@").rstrip(".")


def _default_policy(tenant_id: str) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "detection_enabled": True,
        "corporate_domains": [],
        "allowed_workspace_ids": {},
        "personal_account_actions": {},
        "corporate_account_hints": {},
        "unknown_account_action": "allow",
        "network_enforcement": {},
        "updated_by_email": "",
        "updated_at": None,
    }


def _row_to_dict(row: TenantAccountPolicy) -> dict[str, Any]:
    return {
        "tenant_id": row.tenant_id,
        "detection_enabled": bool(row.detection_enabled),
        "corporate_domains": list(row.corporate_domains or []),
        "allowed_workspace_ids": dict(row.allowed_workspace_ids or {}),
        "personal_account_actions": dict(row.personal_account_actions or {}),
        "corporate_account_hints": dict(row.corporate_account_hints or {}),
        "unknown_account_action": row.unknown_account_action or "allow",
        "network_enforcement": dict(row.network_enforcement or {}),
        "updated_by_email": row.updated_by_email or "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def get_account_policy(db: Session, *, tenant_id: str) -> dict[str, Any]:
    row = db.get(TenantAccountPolicy, tenant_id)
    return _row_to_dict(row) if row is not None else _default_policy(tenant_id)


def _clean_domains(values: Any, *, field: str) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list):
        raise AccountPolicyError(f"{field} must be a list of domains")
    out: list[str] = []
    for raw in values:
        domain = normalize_email_domain(raw)
        if not domain:
            continue
        if not _DOMAIN_RE.match(domain):
            raise AccountPolicyError(f"{field}: '{str(raw)[:80]}' is not a domain name")
        if domain not in out:
            out.append(domain)
    if len(out) > MAX_DOMAINS:
        raise AccountPolicyError(f"{field}: at most {MAX_DOMAINS} domains")
    return out


def _clean_per_app(values: Any, *, field: str) -> dict[str, Any]:
    if values is None:
        return {}
    if not isinstance(values, dict):
        raise AccountPolicyError(f"{field} must be an object keyed by app")
    unknown = [key for key in values if key not in ACCOUNT_APPS]
    if unknown:
        raise AccountPolicyError(f"{field}: unknown app '{str(unknown[0])[:40]}' (expected one of {', '.join(ACCOUNT_APPS)})")
    return values


def _clean_workspace_ids(values: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for app, ids in _clean_per_app(values, field="allowed_workspace_ids").items():
        if not isinstance(ids, list):
            raise AccountPolicyError(f"allowed_workspace_ids.{app} must be a list")
        cleaned: list[str] = []
        for raw in ids:
            value = str(raw or "").strip()
            if not value:
                continue
            if not _WORKSPACE_ID_RE.match(value):
                raise AccountPolicyError(f"allowed_workspace_ids.{app}: '{value[:80]}' is not a workspace id")
            if value not in cleaned:
                cleaned.append(value)
        if len(cleaned) > MAX_WORKSPACE_IDS:
            raise AccountPolicyError(f"allowed_workspace_ids.{app}: at most {MAX_WORKSPACE_IDS} ids")
        if cleaned:
            out[app] = cleaned
    return out


def _clean_actions(values: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for app, action in _clean_per_app(values, field="personal_account_actions").items():
        normalized = str(action or "").strip().lower()
        if normalized not in PERSONAL_ACCOUNT_ACTIONS:
            raise AccountPolicyError(f"personal_account_actions.{app} must be allow, warn or block")
        out[app] = normalized
    return out


def _clean_hints(values: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for app, hint in _clean_per_app(values, field="corporate_account_hints").items():
        text = str(hint or "").strip()
        if not text:
            continue
        if len(text) > 300:
            raise AccountPolicyError(f"corporate_account_hints.{app}: at most 300 characters")
        if "://" in text and not re.match(r"^https://[^\s<>\"']+$", text):
            raise AccountPolicyError(f"corporate_account_hints.{app}: a link must be a plain https:// URL")
        out[app] = text
    return out


def _clean_network(values: Any) -> dict[str, Any]:
    if values is None:
        return {}
    if not isinstance(values, dict):
        raise AccountPolicyError("network_enforcement must be an object")
    out: dict[str, Any] = {}
    tenants = values.get("microsoft_allowed_tenants")
    if tenants is not None:
        if not isinstance(tenants, list):
            raise AccountPolicyError("network_enforcement.microsoft_allowed_tenants must be a list")
        cleaned: list[str] = []
        for raw in tenants:
            value = str(raw or "").strip().lower()
            if not value:
                continue
            if not (_UUID_RE.match(value) or _DOMAIN_RE.match(value)):
                raise AccountPolicyError(f"network_enforcement.microsoft_allowed_tenants: '{value[:80]}' is not a tenant id or domain")
            if value not in cleaned:
                cleaned.append(value)
        out["microsoft_allowed_tenants"] = cleaned
    for key in ("microsoft_tenant_id", "microsoft_trv2_policy_id"):
        value = str(values.get(key) or "").strip().lower()
        if value and not _UUID_RE.match(value):
            raise AccountPolicyError(f"network_enforcement.{key} must be a GUID")
        if value:
            out[key] = value
    out["microsoft_block_consumer_accounts"] = bool(values.get("microsoft_block_consumer_accounts", False))
    if values.get("google_allowed_domains") is not None:
        out["google_allowed_domains"] = _clean_domains(values.get("google_allowed_domains"), field="network_enforcement.google_allowed_domains")
    out["google_allow_consumer_accounts"] = bool(values.get("google_allow_consumer_accounts", False))
    return out


def update_account_policy(
    db: Session,
    *,
    tenant_id: str,
    payload: dict[str, Any],
    actor_user_id: str | None,
    actor_email: str,
) -> dict[str, Any]:
    unknown_action = str(payload.get("unknown_account_action") or "allow").strip().lower()
    if unknown_action not in {"allow", "warn"}:
        raise AccountPolicyError("unknown_account_action must be allow or warn")
    values = {
        "detection_enabled": bool(payload.get("detection_enabled", True)),
        "corporate_domains": _clean_domains(payload.get("corporate_domains"), field="corporate_domains"),
        "allowed_workspace_ids": _clean_workspace_ids(payload.get("allowed_workspace_ids")),
        "personal_account_actions": _clean_actions(payload.get("personal_account_actions")),
        "corporate_account_hints": _clean_hints(payload.get("corporate_account_hints")),
        "unknown_account_action": unknown_action,
        "network_enforcement": _clean_network(payload.get("network_enforcement")),
    }
    blocking = [app for app, action in values["personal_account_actions"].items() if action == "block"]
    if blocking and not values["corporate_domains"] and not values["allowed_workspace_ids"]:
        # Without a corporate domain or workspace, every account with a visible email would be "personal".
        raise AccountPolicyError("Add the corporate email domains (or allowed workspace ids) before blocking personal accounts")
    row = db.get(TenantAccountPolicy, tenant_id)
    if row is None:
        row = TenantAccountPolicy(tenant_id=tenant_id)
        db.add(row)
    for key, value in values.items():
        setattr(row, key, value)
    row.updated_by_email = str(actor_email or "")[:320]
    row.updated_at = _now()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="account_identity.policy_updated",
        resource_type="tenant_account_policy",
        resource_id=tenant_id,
        payload={
            "corporate_domains": len(values["corporate_domains"]),
            "allowed_workspace_ids": {app: len(ids) for app, ids in values["allowed_workspace_ids"].items()},
            "personal_account_actions": values["personal_account_actions"],
            "unknown_account_action": unknown_action,
            "detection_enabled": values["detection_enabled"],
        },
    )
    db.flush()
    return _row_to_dict(row)


def policy_for_extension(db: Session, *, tenant_id: str) -> dict[str, Any]:
    """The part of the tenant policy the extension needs (synced with the rest of its policy)."""
    policy = get_account_policy(db, tenant_id=tenant_id)
    return {
        "detection_enabled": bool(policy["detection_enabled"]),
        "corporate_domains": list(policy["corporate_domains"]),
        "allowed_workspace_ids": dict(policy["allowed_workspace_ids"]),
        "personal_account_actions": dict(policy["personal_account_actions"]),
        "unknown_account_action": policy["unknown_account_action"],
        "corporate_account_hints": dict(policy["corporate_account_hints"]),
    }


def _domain_is_corporate(domain: str, corporate: list[str]) -> bool:
    return bool(domain) and any(domain == item or domain.endswith(f".{item}") for item in corporate)


def classify_account(
    *,
    email_domain: str,
    workspace_type: str,
    workspace_match: str,
    corporate_domains: list[str],
) -> tuple[str, str]:
    """Same rules as the extension (account-identity.ts classifyAccount); the workspace id is compared there."""
    if workspace_match == "allowed":
        return "corporate", "allowed_workspace"
    if workspace_type == "personal":
        reason = "personal_plan_with_corporate_email" if _domain_is_corporate(email_domain, corporate_domains) else "personal_plan"
        return "personal", reason
    if email_domain and email_domain in CONSUMER_EMAIL_DOMAINS:
        return "personal", "consumer_email_domain"
    if workspace_match == "not_allowed":
        return "personal", "workspace_not_allowed"
    if email_domain and corporate_domains:
        if _domain_is_corporate(email_domain, corporate_domains):
            return "corporate", "corporate_email_domain"
        return "personal", "non_corporate_email_domain"
    if email_domain:
        return "unknown", "no_corporate_domains_configured"
    return "unknown", "account_not_visible"


def _choice(value: Any, allowed: tuple[str, ...], default: str) -> str:
    normalized = str(value or "").strip().lower()
    return normalized if normalized in allowed else default


def record_account_observation(
    db: Session,
    *,
    tenant_id: str,
    actor_user_id: str | None,
    user_email: str | None,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Store what the extension saw. Only the allowed fields are read: a raw email or token in the payload is ignored."""
    app = _choice(payload.get("account_app"), tuple(ACCOUNT_APPS), "")
    if not app:
        raise ValueError("account_app must be one of " + ", ".join(ACCOUNT_APPS))
    email_domain = normalize_email_domain(payload.get("account_email_domain"))
    if email_domain and not _DOMAIN_RE.match(email_domain):
        email_domain = ""
    local_hash = str(payload.get("account_email_local_hash") or "").strip().lower()
    if not _HEX64_RE.match(local_hash):
        local_hash = ""
    workspace_type = _choice(payload.get("account_workspace_type"), WORKSPACE_TYPES, "unknown")
    workspace_match = _choice(payload.get("account_workspace_match"), WORKSPACE_MATCHES, "unknown")
    method = _choice(payload.get("account_detection_method"), DETECTION_METHODS, "none")
    policy = get_account_policy(db, tenant_id=tenant_id)
    classification, reason = classify_account(
        email_domain=email_domain,
        workspace_type=workspace_type,
        workspace_match=workspace_match,
        corporate_domains=list(policy["corporate_domains"]),
    )
    if classification == "personal":
        action = policy["personal_account_actions"].get(app, "allow")
    elif classification == "unknown":
        action = "warn" if policy["unknown_account_action"] == "warn" else "allow"
    else:
        action = "allow"
    reported_action = _choice(payload.get("account_policy_action"), PERSONAL_ACCOUNT_ACTIONS, action)
    if _ACTION_RANK.get(reported_action, 0) < _ACTION_RANK.get(action, 0):
        # The app's protection mode softened it in the browser (Monitor records only, Mask warns): store what happened.
        action = reported_action
    email = str(user_email or "").strip().lower()[:320]
    endpoint = str(payload.get("endpoint_id") or payload.get("machine_id") or "").strip()[:200]
    subject_key = actor_user_id or (f"email:{email}" if email else f"endpoint:{endpoint or 'unknown'}")
    domain = str(payload.get("domain") or "").strip().lower()[:255]

    row = db.scalar(
        select(AIAccountObservation).where(
            AIAccountObservation.tenant_id == tenant_id,
            AIAccountObservation.subject_key == subject_key,
            AIAccountObservation.app == app,
            AIAccountObservation.email_domain == email_domain,
            AIAccountObservation.email_local_hash == local_hash,
            AIAccountObservation.workspace_type == workspace_type,
        )
    )
    now = _now()
    first_sighting = row is None
    if row is None:
        row = AIAccountObservation(
            tenant_id=tenant_id,
            subject_key=subject_key,
            user_id=actor_user_id,
            user_email=email,
            app=app,
            domain=domain,
            email_domain=email_domain,
            email_local_hash=local_hash,
            workspace_type=workspace_type,
            first_seen=now,
            seen_count=0,
        )
        db.add(row)
    row.workspace_match = workspace_match
    row.detection_method = method
    row.classification = classification
    row.classification_reason = reason
    row.policy_action = action
    row.seen_count = int(row.seen_count or 0) + 1
    row.last_seen = now
    if domain:
        row.domain = domain
    # The device it was seen on (Deployments → Browser devices: which account is used on which machine).
    if endpoint:
        row.device_id = endpoint[:128]
    hostname = str(payload.get("hostname") or "").strip()[:255]
    if hostname:
        row.hostname = hostname
    db.flush()
    if first_sighting and classification == "personal":
        # The first time this account is seen on this app: an alert (Settings → Alert destinations, "Personal AI
        # account used"). The account's email domain only, never its address.
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="system",
            action="account_identity.personal_account.first_seen",
            resource_type="ai_account_observation",
            resource_id=row.id,
            payload={"app": app, "app_label": ACCOUNT_APPS.get(app, app), "email_domain": email_domain, "policy_action": action},
        )
    return observation_to_dict(row)


def observation_to_dict(row: AIAccountObservation) -> dict[str, Any]:
    return {
        "id": row.id,
        "user_id": row.user_id,
        "user_email": row.user_email,
        "app": row.app,
        "app_label": ACCOUNT_APPS.get(row.app, row.app),
        "domain": row.domain,
        "account_email_domain": row.email_domain,
        "account_ref": (row.email_local_hash or "")[:12],
        "workspace_type": row.workspace_type,
        "workspace_match": row.workspace_match,
        "detection_method": row.detection_method,
        "classification": row.classification,
        "classification_reason": row.classification_reason,
        "policy_action": row.policy_action,
        "seen_count": int(row.seen_count or 0),
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
    }


def list_account_observations(
    db: Session,
    *,
    tenant_id: str,
    classification: str | None = None,
    app: str | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    query = select(AIAccountObservation).where(AIAccountObservation.tenant_id == tenant_id)
    if classification:
        query = query.where(AIAccountObservation.classification == classification)
    if app:
        query = query.where(AIAccountObservation.app == app)
    rows = db.scalars(query.order_by(AIAccountObservation.last_seen.desc()).limit(max(1, min(limit, 2000)))).all()
    items = [observation_to_dict(row) for row in rows]
    by_app: dict[str, dict[str, int]] = {}
    for item in items:
        bucket = by_app.setdefault(item["app"], {"corporate": 0, "personal": 0, "unknown": 0})
        bucket[item["classification"]] = bucket.get(item["classification"], 0) + 1
    summary = {
        "total": len(items),
        "corporate": sum(1 for item in items if item["classification"] == "corporate"),
        "personal": sum(1 for item in items if item["classification"] == "personal"),
        "unknown": sum(1 for item in items if item["classification"] == "unknown"),
        "people_with_personal_accounts": len({item["user_email"] or item["user_id"] for item in items if item["classification"] == "personal"}),
        "by_app": by_app,
    }
    return {"items": items, "summary": summary}


# ---- Tenant-restriction headers for the customer's gateway -----------------------------------------------------------

HAWK_PROXY_CAN_INJECT_HEADERS = False
HAWK_PROXY_LIMITATION = (
    "Hawk AI's proxy is the console's own HTTPS front end; it does not carry users' traffic to AI vendors, so it cannot "
    "add these headers. Apply them in your forward proxy / SWG (Zscaler, Netskope, Palo Alto, Cloudflare Gateway, "
    "Squid with TLS inspection...). Every one of them needs TLS inspection of the listed hosts, and the gateway must "
    "overwrite any copy of the header the client sent."
)


def _entry(
    *,
    vendor: str,
    app: str,
    control: str,
    hosts: list[str],
    headers: list[dict[str, str]],
    missing: list[str],
    doc_url: str,
    notes: str,
) -> dict[str, Any]:
    return {
        "vendor": vendor,
        "app": app,
        "control": control,
        "hosts": hosts,
        "headers": headers if not missing else [],
        "status": "ready" if not missing else "needs_input",
        "missing": missing,
        "enforced_by": "customer_gateway",
        "hawk_enforced": False,
        "doc_url": doc_url,
        "notes": notes,
    }


def network_enforcement_config(policy: dict[str, Any]) -> dict[str, Any]:
    """Header rules per vendor from the tenant policy. Header names verified against each vendor's documentation."""
    network = dict(policy.get("network_enforcement") or {})
    allowed = dict(policy.get("allowed_workspace_ids") or {})
    entries: list[dict[str, Any]] = []

    chatgpt_ids = [value for value in allowed.get("chatgpt", []) if _UUID_RE.match(str(value))]
    entries.append(_entry(
        vendor="OpenAI",
        app="chatgpt",
        control="ChatGPT Enterprise / Edu workspace restriction",
        hosts=["chatgpt.com"],
        headers=[{"name": "ChatGPT-Allowed-Workspace-Id", "value": ",".join(chatgpt_ids)}],
        missing=[] if chatgpt_ids else ["ChatGPT workspace id (a UUID, from ChatGPT admin settings) under allowed workspace ids"],
        doc_url="https://help.openai.com/en/articles/20001323-corporate-network-controls-in-chatgpt-enterprise",
        notes="Comma-separated workspace UUIDs, no spaces. OpenAI rejects every request carrying a malformed value (400), so test on a pilot group first.",
    ))

    claude_ids = [value for value in allowed.get("claude", []) if _UUID_RE.match(str(value))]
    entries.append(_entry(
        vendor="Anthropic",
        app="claude",
        control="Claude tenant restrictions (Enterprise / Console organizations)",
        hosts=["claude.ai", "claude.com", "api.anthropic.com", "anthropic.com"],
        headers=[{"name": "anthropic-allowed-org-ids", "value": ",".join(claude_ids)}],
        missing=[] if claude_ids else ["Claude organization id (a UUID) under allowed workspace ids"],
        doc_url="https://support.claude.com/en/articles/13198485-enforce-network-level-access-control-with-tenant-restrictions",
        notes="Comma-separated organization UUIDs, no spaces. Sending the header twice is an error: overwrite, never append.",
    ))

    tenants = list(network.get("microsoft_allowed_tenants") or [])
    context_id = str(network.get("microsoft_tenant_id") or "")
    missing_v1 = [] if tenants and context_id else [
        *(["allowed tenants (tenant ids or verified domains)"] if not tenants else []),
        *(["your directory (tenant) id for Restrict-Access-Context"] if not context_id else []),
    ]
    entries.append(_entry(
        vendor="Microsoft",
        app="m365_copilot",
        control="Entra ID tenant restrictions v1 (work accounts of other tenants)",
        hosts=["login.microsoftonline.com", "login.microsoft.com", "login.windows.net"],
        headers=[
            {"name": "Restrict-Access-To-Tenants", "value": ",".join(tenants)},
            {"name": "Restrict-Access-Context", "value": context_id},
        ],
        missing=missing_v1,
        doc_url="https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions",
        notes="Stops sign-in to Microsoft 365 Copilot (and all Entra apps) with another organization's work account.",
    ))
    trv2_policy = str(network.get("microsoft_trv2_policy_id") or "")
    entries.append(_entry(
        vendor="Microsoft",
        app="m365_copilot",
        control="Entra ID tenant restrictions v2",
        hosts=["login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com"],
        headers=[{"name": "sec-Restrict-Tenant-Access-Policy", "value": f"{context_id}:{trv2_policy}"}],
        missing=[] if context_id and trv2_policy else [
            *(["your directory (tenant) id"] if not context_id else []),
            *(["the tenant restrictions v2 policy id (Entra: External Identities > Cross-tenant access settings > Tenant restrictions)"] if not trv2_policy else []),
        ],
        doc_url="https://learn.microsoft.com/entra/external-id/tenant-restrictions-v2",
        notes="Copy the exact header value Entra shows for your tenant restrictions v2 policy; use v2 or v1, not both.",
    ))
    if network.get("microsoft_block_consumer_accounts"):
        entries.append(_entry(
            vendor="Microsoft",
            app="copilot",
            control="Block consumer Microsoft accounts (consumer Copilot sign-in)",
            hosts=["login.live.com"],
            headers=[{"name": "sec-Restrict-Tenant-Access-Policy", "value": "restrict-msa"}],
            missing=[],
            doc_url="https://learn.microsoft.com/entra/identity/enterprise-apps/tenant-restrictions",
            notes="Blocks sign-in with personal Microsoft accounts (Outlook.com, consumer Copilot, OneDrive personal). Signed-out use of copilot.microsoft.com is not affected: block that site in the gateway or with the Hawk extension.",
        ))

    google_domains = list(network.get("google_allowed_domains") or policy.get("corporate_domains") or [])
    google_value = ", ".join([*google_domains, *(["consumer_accounts"] if network.get("google_allow_consumer_accounts") else [])])
    entries.append(_entry(
        vendor="Google",
        app="gemini",
        control="Google Workspace: block consumer and other organizations' Google accounts",
        hosts=["accounts.google.com", "www.google.com", "gemini.google.com", "*.google.com"],
        headers=[{"name": "X-GoogApps-Allowed-Domains", "value": google_value}],
        missing=[] if google_domains else ["your Google Workspace domains (or the corporate domains above)"],
        doc_url="https://support.google.com/a/answer/1668854",
        notes="Google honours it on google.com services, Gemini included; add consumer_accounts only to keep personal Google accounts working.",
    ))
    return {
        "hawk_proxy_can_inject": HAWK_PROXY_CAN_INJECT_HEADERS,
        "hawk_proxy_limitation": HAWK_PROXY_LIMITATION,
        "entries": entries,
    }
