"""Per-AI-app protection: the app's own mode (Monitor / Mask / Block, or the company-wide one) and who may use it.

The company-wide mode is the tenant's (app/services/platform_mode_service.py). Each AI app can override it, and has
an access rule:

- ``any``: any account may be used;
- ``company_only``: only a company account (an email on a corporate domain, or an allowed workspace). Stored as the
  account policy's personal-account action "block" (app/services/account_identity_service.py), so the extension's
  account check applies it. How it is applied follows the app's mode: Monitor records, Mask warns, Block blocks;
- ``blocked``: the app is blocked entirely: its sites join the extension's blocked list in every mode (an
  administrator's explicit decision, like Block on the AI tools page).

An app is a known app id (``claude``, ``perplexity``...) or, for any other app, its domain.

"Create policy from traffic" (:func:`suggest_app_policy`) reads what was observed for an app (account detections:
corporate / personal / unknown accounts, people and machines; findings) and proposes the mode and access rule.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.account_identity import AIAccountObservation, TenantAccountPolicy
from app.db.models.app_protection import TenantAppProtectionPolicy
from app.services.audit_service import write_audit_log
from app.services.platform_mode_service import (
    PROTECTION_MODE_BLOCK,
    PROTECTION_MODE_MASK,
    PROTECTION_MODE_MONITOR,
    PROTECTION_MODES,
    get_tenant_protection_mode,
    is_protection_mode_value,
    normalize_protection_mode,
)


#: Known AI apps: label, the sites they are used on, and whether the signed-in account can be read in the page.
KNOWN_AI_APPS: dict[str, dict[str, Any]] = {
    "chatgpt": {"label": "ChatGPT", "domains": ["chatgpt.com", "chat.openai.com"], "account_detection": "account"},
    "claude": {"label": "Claude", "domains": ["claude.ai"], "account_detection": "account"},
    "gemini": {"label": "Gemini", "domains": ["gemini.google.com"], "account_detection": "account"},
    "copilot": {"label": "Microsoft Copilot (consumer)", "domains": ["copilot.microsoft.com"], "account_detection": "host"},
    "m365_copilot": {
        "label": "Microsoft 365 Copilot",
        "domains": ["m365.cloud.microsoft", "copilot.cloud.microsoft", "m365copilot.com"],
        "account_detection": "host",
    },
    "perplexity": {"label": "Perplexity", "domains": ["perplexity.ai"], "account_detection": "account"},
    "mistral": {"label": "Mistral Le Chat", "domains": ["chat.mistral.ai"], "account_detection": "host"},
    "deepseek": {"label": "DeepSeek", "domains": ["chat.deepseek.com"], "account_detection": "host"},
    "grok": {"label": "Grok", "domains": ["grok.com"], "account_detection": "host"},
    "meta_ai": {"label": "Meta AI", "domains": ["meta.ai"], "account_detection": "host"},
}

APP_ACCESS_VALUES = ("any", "company_only", "blocked")
APP_MODE_INHERIT = "inherit"

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class AppPolicyError(ValueError):
    """An invalid per-app policy (shown to the administrator)."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clean_host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split(":", 1)[0]
    if text.startswith("www."):
        text = text[4:]
    return text.rstrip(".")


def _host_matches(host: str, expected: str) -> bool:
    return bool(host) and bool(expected) and (host == expected or host.endswith(f".{expected}"))


def app_for_host(host: Any) -> str:
    """The known app a site belongs to, or ""."""

    clean = _clean_host(host)
    for app_id, spec in KNOWN_AI_APPS.items():
        if any(_host_matches(clean, domain) for domain in spec["domains"]):
            return app_id
    return ""


def normalize_app_key(value: Any) -> str:
    """A known app id, the known app a domain belongs to, or the domain itself. Raises AppPolicyError otherwise."""

    raw = str(value or "").strip().lower()
    if raw in KNOWN_AI_APPS:
        return raw
    host = _clean_host(raw)
    known = app_for_host(host)
    if known:
        return known
    if _DOMAIN_RE.match(host):
        return host
    raise AppPolicyError(f"'{str(value)[:80]}' is not a known AI app or a domain")


def app_domains(app_key: str) -> list[str]:
    spec = KNOWN_AI_APPS.get(app_key)
    if spec:
        return list(spec["domains"])
    host = _clean_host(app_key)
    return [host] if _DOMAIN_RE.match(host) else []


def app_label(app_key: str) -> str:
    spec = KNOWN_AI_APPS.get(app_key)
    return str(spec["label"]) if spec else app_key


def _account_row(db: Session, tenant_id: str) -> TenantAccountPolicy | None:
    return db.get(TenantAccountPolicy, tenant_id)


def _access_for(row: TenantAppProtectionPolicy | None, personal_action: str) -> str:
    if row is not None and row.access == "blocked":
        return "blocked"
    if personal_action == "block":
        return "company_only"
    return "any"


def list_app_policies(db: Session, *, tenant_id: str) -> dict[str, dict[str, Any]]:
    """Every app with a policy: mode ("inherit" when it follows the company-wide one) and access."""

    rows = {row.app_key: row for row in db.scalars(
        select(TenantAppProtectionPolicy).where(TenantAppProtectionPolicy.tenant_id == tenant_id)
    ).all()}
    account = _account_row(db, tenant_id)
    actions = dict(account.personal_account_actions or {}) if account is not None else {}
    out: dict[str, dict[str, Any]] = {}
    for key in sorted(set(rows) | {app for app, action in actions.items() if action in {"block", "warn"}}):
        row = rows.get(key)
        mode = str(row.protection_mode or "") if row is not None else ""
        out[key] = {
            "app": key,
            "label": app_label(key),
            "domains": app_domains(key),
            "mode": mode if mode in PROTECTION_MODES else APP_MODE_INHERIT,
            "access": _access_for(row, str(actions.get(key) or "")),
            "personal_account_action": str(actions.get(key) or "allow"),
            "source": row.source if row is not None else "account_policy",
            "updated_by_email": row.updated_by_email if row is not None else "",
            "updated_at": row.updated_at.isoformat() if row is not None and row.updated_at else None,
        }
    return out


def effective_mode_for_app(company_mode: str, app_policies: dict[str, dict[str, Any]], app_key: str) -> str:
    policy = app_policies.get(app_key) or {}
    mode = str(policy.get("mode") or APP_MODE_INHERIT)
    return mode if mode in PROTECTION_MODES else normalize_protection_mode(company_mode)


def resolve_app_key_for_domain(domain: Any, app_policies: dict[str, dict[str, Any]] | None = None) -> str:
    """The app a site belongs to: a known app, else the most specific domain with a policy, else the host."""

    host = _clean_host(domain)
    known = app_for_host(host)
    if known:
        return known
    for key in sorted((app_policies or {}), key=len, reverse=True):
        if key not in KNOWN_AI_APPS and _host_matches(host, key):
            return key
    return host


def effective_mode_for_domain(company_mode: str, app_policies: dict[str, dict[str, Any]], domain: Any) -> str:
    return effective_mode_for_app(company_mode, app_policies, resolve_app_key_for_domain(domain, app_policies))


def effective_protection_mode(db: Session, *, tenant_id: str, domain: Any = None) -> str:
    """The mode that applies on a site: the app's own mode, else the company-wide one."""

    company = get_tenant_protection_mode(db, tenant_id=tenant_id)
    if not domain:
        return company
    return effective_mode_for_domain(company, list_app_policies(db, tenant_id=tenant_id), domain)


def policy_sync_fields(db: Session, *, tenant_id: str) -> dict[str, Any]:
    """The per-app part of the extension's policy: overrides (with the sites they cover) and blocked apps' sites."""

    policies = list_app_policies(db, tenant_id=tenant_id)
    overrides = [
        {"app": key, "label": item["label"], "mode": item["mode"], "domains": item["domains"]}
        for key, item in policies.items()
        if item["mode"] in PROTECTION_MODES and item["domains"]
    ]
    blocked = sorted({domain for item in policies.values() if item["access"] == "blocked" for domain in item["domains"]})
    return {"app_protection_modes": overrides, "blocked_app_domains": blocked}


def _set_personal_action(db: Session, *, tenant_id: str, app_key: str, action: str) -> None:
    from app.services.account_identity_service import ACCOUNT_APPS

    if app_key not in ACCOUNT_APPS:
        if action == "block":
            raise AppPolicyError(f"{app_label(app_key)}: the signed-in account cannot be read for this app, so 'company accounts only' is not available (block it entirely instead)")
        return
    row = _account_row(db, tenant_id)
    if action == "block":
        if row is None or (not list(row.corporate_domains or []) and not dict(row.allowed_workspace_ids or {})):
            raise AppPolicyError("Add the corporate email domains (or allowed workspace ids) before allowing company accounts only")
    if row is None:
        if action == "allow":
            return
        row = TenantAccountPolicy(tenant_id=tenant_id, corporate_domains=[], allowed_workspace_ids={}, personal_account_actions={},
                                  corporate_account_hints={}, network_enforcement={})
        db.add(row)
    actions = dict(row.personal_account_actions or {})
    if action == "allow":
        if actions.get(app_key) == "block":
            actions.pop(app_key, None)
    else:
        actions[app_key] = action
    row.personal_account_actions = actions


def set_app_policy(
    db: Session,
    *,
    tenant_id: str,
    app: Any,
    mode: Any = None,
    access: Any = None,
    actor_user_id: str | None,
    actor_email: str,
    source: str = "manual",
) -> dict[str, Any]:
    """Set an app's mode ("inherit" / monitor / mask / block; old discovery / enforce accepted) and access."""

    app_key = normalize_app_key(app)
    row = db.get(TenantAppProtectionPolicy, {"tenant_id": tenant_id, "app_key": app_key})
    if mode is not None:
        raw_mode = str(mode or "").strip().lower()
        if raw_mode in {"", APP_MODE_INHERIT, "company", "default"}:
            new_mode = ""
        elif is_protection_mode_value(raw_mode):
            new_mode = normalize_protection_mode(raw_mode)
        else:
            raise AppPolicyError("mode must be inherit, monitor, mask or block")
    else:
        new_mode = row.protection_mode if row is not None else ""
    if access is not None:
        new_access = str(access or "").strip().lower()
        if new_access not in APP_ACCESS_VALUES:
            raise AppPolicyError("access must be any, company_only or blocked")
        if new_access == "company_only":
            _set_personal_action(db, tenant_id=tenant_id, app_key=app_key, action="block")
        elif new_access == "any":
            _set_personal_action(db, tenant_id=tenant_id, app_key=app_key, action="allow")
        stored_access = "blocked" if new_access == "blocked" else new_access
    else:
        stored_access = row.access if row is not None else "any"
    if row is None:
        row = TenantAppProtectionPolicy(tenant_id=tenant_id, app_key=app_key)
        db.add(row)
    row.protection_mode = new_mode
    row.access = stored_access
    row.source = str(source or "manual")[:32]
    row.updated_by_email = str(actor_email or "")[:320]
    row.updated_at = _now()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="protection.app_policy_updated",
        resource_type="ai_app",
        resource_id=app_key,
        payload={"app": app_key, "mode": new_mode or APP_MODE_INHERIT, "access": access if access is not None else stored_access, "source": row.source},
    )
    db.flush()
    return list_app_policies(db, tenant_id=tenant_id)[app_key]


def _observations_for(db: Session, tenant_id: str, app_key: str) -> list[AIAccountObservation]:
    rows = db.scalars(select(AIAccountObservation).where(AIAccountObservation.tenant_id == tenant_id)).all()
    domains = app_domains(app_key)
    return [
        row for row in rows
        if row.app == app_key or (row.domain and any(_host_matches(_clean_host(row.domain), domain) for domain in domains))
    ]


def _machine_of(row: AIAccountObservation) -> str:
    for attr in ("device_id", "hostname", "endpoint_id", "machine_id"):
        value = str(getattr(row, attr, "") or "").strip()
        if value:
            return value
    subject = str(row.subject_key or "")
    return subject[len("endpoint:"):] if subject.startswith("endpoint:") else ""


def observed_app_summary(db: Session, *, tenant_id: str, app_key: str) -> dict[str, Any]:
    """What the extension saw for an app: accounts by type, people and machines (with and without personal accounts)."""

    rows = _observations_for(db, tenant_id, app_key)
    accounts = {"corporate": 0, "personal": 0, "unknown": 0}
    workspace_types: dict[str, int] = {}
    people: set[str] = set()
    personal_people: set[str] = set()
    machines: set[str] = set()
    personal_machines: set[str] = set()
    for row in rows:
        classification = row.classification if row.classification in accounts else "unknown"
        accounts[classification] += 1
        workspace_types[row.workspace_type or "unknown"] = workspace_types.get(row.workspace_type or "unknown", 0) + 1
        person = row.user_id or (f"email:{row.user_email}" if row.user_email else row.subject_key)
        people.add(person)
        machine = _machine_of(row)
        if machine:
            machines.add(machine)
        if classification == "personal":
            personal_people.add(person)
            if machine:
                personal_machines.add(machine)
    return {
        "app": app_key,
        "label": app_label(app_key),
        "accounts": accounts,
        "workspace_types": workspace_types,
        "people": len(people),
        "machines": len(machines),
        "people_with_personal_accounts": len(personal_people),
        "machines_with_personal_accounts": len(personal_machines),
        "account_detection": (KNOWN_AI_APPS.get(app_key) or {}).get("account_detection", "none"),
    }


def _summary_sentence(summary: dict[str, Any]) -> str:
    label = summary["label"]
    accounts = summary["accounts"]
    total = sum(accounts.values())
    if not total:
        return f"No signed-in {label} accounts observed yet."
    parts = []
    if accounts["personal"]:
        where = f" on {summary['machines_with_personal_accounts']} machine{'s' if summary['machines_with_personal_accounts'] != 1 else ''}" if summary["machines_with_personal_accounts"] else ""
        parts.append(f"{accounts['personal']} personal {label} account{'s' if accounts['personal'] != 1 else ''}{where}")
    if accounts["corporate"]:
        parts.append(f"{accounts['corporate']} company account{'s' if accounts['corporate'] != 1 else ''}")
    if accounts["unknown"]:
        parts.append(f"{accounts['unknown']} not identified")
    people = summary["people"]
    return f"{', '.join(parts)} ({people} {'person' if people == 1 else 'people'})."


def suggest_app_policy(db: Session, *, tenant_id: str, app: Any) -> dict[str, Any]:
    """A per-app policy pre-filled from what was observed, with the reasons. Nothing is saved."""

    app_key = normalize_app_key(app)
    summary = observed_app_summary(db, tenant_id=tenant_id, app_key=app_key)
    company_mode = get_tenant_protection_mode(db, tenant_id=tenant_id)
    current = list_app_policies(db, tenant_id=tenant_id).get(app_key)
    account = _account_row(db, tenant_id)
    corporate_configured = bool(account is not None and (list(account.corporate_domains or []) or dict(account.allowed_workspace_ids or {})))
    accounts = summary["accounts"]
    reasons: list[str] = []
    from app.services.account_identity_service import ACCOUNT_APPS

    readable = app_key in ACCOUNT_APPS
    if not readable:
        access = "any"
        mode = PROTECTION_MODE_MASK
        reasons.append("The signed-in account is not visible for this app, so only the mode (or blocking it entirely) applies.")
    elif accounts["personal"] and corporate_configured:
        access = "company_only"
        mode = PROTECTION_MODE_BLOCK
        reasons.append(f"{accounts['personal']} personal account(s) seen: allow company accounts only, and block personal ones.")
    elif accounts["personal"] or (summary["account_detection"] == "host" and summary["workspace_types"].get("personal")):
        access = "any"
        mode = PROTECTION_MODE_MASK
        reasons.append("Personal accounts seen, but no corporate email domain is configured: add one to allow company accounts only. Meanwhile confidential data is masked.")
    elif accounts["corporate"]:
        access = "company_only" if corporate_configured else "any"
        mode = PROTECTION_MODE_MASK
        reasons.append("Only company accounts seen: keep it that way, and mask confidential data.")
    else:
        access = "any"
        mode = APP_MODE_INHERIT
        reasons.append("Nothing observed yet: follow the company-wide mode.")
    if app_key == "deepseek" or app_key == "meta_ai":
        reasons.append(f"{app_label(app_key)} has no company accounts: every account is personal.")
    return {
        "app": app_key,
        "label": app_label(app_key),
        "domains": app_domains(app_key),
        "observed": summary,
        "summary": _summary_sentence(summary),
        "company_mode": company_mode,
        "current": current,
        "corporate_domains_configured": corporate_configured,
        "suggested": {"mode": mode, "access": access},
        "reasons": reasons,
    }


def known_app_rows(db: Session, *, tenant_id: str) -> list[dict[str, Any]]:
    """One row per known app and per app with a policy, with what was observed (the console's per-app table)."""

    policies = list_app_policies(db, tenant_id=tenant_id)
    company = get_tenant_protection_mode(db, tenant_id=tenant_id)
    from app.services.account_identity_service import ACCOUNT_APPS

    keys = list(KNOWN_AI_APPS) + [key for key in policies if key not in KNOWN_AI_APPS]
    out = []
    for key in keys:
        policy = policies.get(key) or {"mode": APP_MODE_INHERIT, "access": "any", "personal_account_action": "allow"}
        summary = observed_app_summary(db, tenant_id=tenant_id, app_key=key)
        out.append({
            "app": key,
            "label": app_label(key),
            "domains": app_domains(key),
            "mode": policy["mode"],
            "effective_mode": effective_mode_for_app(company, policies, key),
            "access": policy["access"],
            "personal_account_action": policy.get("personal_account_action", "allow"),
            "account_readable": key in ACCOUNT_APPS and (KNOWN_AI_APPS.get(key) or {}).get("account_detection") == "account",
            "account_detection": (KNOWN_AI_APPS.get(key) or {}).get("account_detection", "none"),
            "observed": summary,
        })
    out.sort(key=lambda item: (-sum(item["observed"]["accounts"].values()), list(KNOWN_AI_APPS).index(item["app"]) if item["app"] in KNOWN_AI_APPS else 99))
    return out


__all__ = [
    "APP_ACCESS_VALUES",
    "APP_MODE_INHERIT",
    "AppPolicyError",
    "KNOWN_AI_APPS",
    "PROTECTION_MODE_MONITOR",
    "app_domains",
    "app_for_host",
    "app_label",
    "effective_mode_for_app",
    "effective_mode_for_domain",
    "effective_protection_mode",
    "known_app_rows",
    "list_app_policies",
    "normalize_app_key",
    "observed_app_summary",
    "policy_sync_fields",
    "resolve_app_key_for_domain",
    "set_app_policy",
    "suggest_app_policy",
]
