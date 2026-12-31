"""Which audit log entries are alerts, how serious each is, and what an alert may say.

Every event Hawk AI records goes through the audit log (app/services/audit_service.py), so alerts are read from it:
each tenant's chain and the server's own (``system``) are read in order of their sequence numbers, from a cursor
(app/services/notifications/alerts.py). :func:`classify` turns one entry into an :class:`Alert`, or None.

An alert never carries a prompt, a file, an answer or a detected value. It is built from an allowlist of fields:
the kind of event, the decision, the AI site's host, the kinds of sensitive data found (their names and counts,
never the values), reason codes and, for the server's own events, the sentence Hawk AI wrote. Every text is run
through the privacy redaction (emails, phone numbers, cards, secrets) and the PAN scrubber before it is kept, and
again before it is sent.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from app.services.pci_controls import scrub_pan
from app.services.privacy_sanitizer import redact_sensitive_text

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

#: The events an administrator can route, with their label and default severity. Ordered as the console lists them.
EVENT_TYPES: dict[str, dict[str, str]] = {
    "prompt.blocked": {"label": "Prompt or upload blocked", "severity": "high", "help": "The gateway, browser extension or desktop agent blocked a prompt, upload or AI action."},
    "detection.high_risk": {"label": "High-risk detection", "severity": "high", "help": "Sensitive data or a high-risk signal was found (masked, warned or recorded), or an AI system's risk was raised."},
    "shadow_ai.blocked": {"label": "Unsanctioned AI app blocked", "severity": "medium", "help": "An AI application was blocked by hand or automatically."},
    "connector.failed": {"label": "Connector failure", "severity": "medium", "help": "A connector pull or test failed, enforcement could not be routed, or the self-check put a connector's last working settings back."},
    "licence.expiring": {"label": "Licence expiring or expired", "severity": "high", "help": "Checked once a day: the licence ends within 30 days, or Hawk AI has stopped."},
    "update.failed": {"label": "Update failed or rolled back", "severity": "high", "help": "An update did not install, or the self-check rolled a new version back."},
    "backup.failed": {"label": "Backup failed", "severity": "high", "help": "A scheduled or manual backup failed."},
    "system.problem": {"label": "Self-check problem", "severity": "medium", "help": "The self-check raised a support case, a certificate renewal failed, or the software integrity check found a change."},
    "governance.fail_secure": {"label": "Fail-secure mode", "severity": "critical", "help": "Governance went to fail-secure: AI requests are refused until it recovers."},
    "protection.lost": {"label": "Browser protection lost", "severity": "critical", "help": "The browser extension was turned off or removed on a device without an administrator's authorisation."},
    "ai_app.first_seen": {"label": "New AI app seen", "severity": "medium", "help": "An AI application was seen in use in this organisation for the first time."},
    "finding.created": {"label": "New finding", "severity": "high", "help": "Hawk AI opened a finding (the bell in the console shows the same ones). Sent at the finding's own severity."},
    "account.personal_used": {"label": "Personal AI account used", "severity": "medium", "help": "Someone used a personal (not company) account on an AI app, the first time for that account and app."},
    "deception.triggered": {"label": "Decoy touched", "severity": "critical", "help": "Hawk AI Deceive: an agent or a person used a decoy MCP tool or a decoy credential that nobody has a reason to touch, or a canary planted in an AI's context showed up in a prompt or an answer."},
    "deception.containment.requested": {"label": "Containment waiting for approval", "severity": "high", "help": "Hawk AI Deceive: ending an MCP session, revoking an application key or isolating an agent after a decoy touch is waiting for an administrator's approval."},
    "deception.flood": {"label": "Decoy flooded", "severity": "high", "help": "Hawk AI Deceive: one source touched decoys faster than Hawk AI records them; further touches from it are only counted for a while."},
    "deception.allowlist.added": {"label": "Decoy allowlist changed", "severity": "medium", "help": "Hawk AI Deceive: someone was added to the allowlist, so their touches of decoys raise no alert."},
}

_BLOCKED = {"block", "blocked", "deny", "denied", "refuse", "refused", "reject", "rejected", "safe_fallback"}
_MASKED = {"redact", "redacted", "mask", "masked", "modify", "modified", "sanitize", "sanitized"}
_WARNED = {"warn", "warned", "flag", "flagged", "step_up", "coach", "notify"}
_DECISION_ACTIONS = {
    "gateway.llm.intercept": "AI gateway",
    "gateway.mcp.authorize": "MCP gateway",
    "telemetry.browser.interaction_eval": "Browser extension",
    "telemetry.desktop.interaction_eval": "Desktop agent",
}
_EXPLICIT_BLOCKS = {
    "block": "Policy enforcement",
    "fail_secure_block": "Fail-secure",
    "governance.context.blocked": "Governance",
    "governance.fail_secure.blocked": "Fail-secure",
    "simulation.deployment.blocked": "Simulation gate",
    "ai_system.lifecycle.transition_blocked": "AI system lifecycle",
}
_CODE = re.compile(r"^[A-Za-z0-9_.:\-/ ]{1,64}$")
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", re.IGNORECASE)
MAX_FACTS = 8


@dataclass
class Alert:
    type: str
    severity: str
    title: str
    summary: str = ""
    facts: list[tuple[str, str]] = field(default_factory=list)
    #: What makes two alerts "the same" for grouping (with the type and the destination): a host, a connector, ...
    group: str = ""
    occurred_at: datetime | None = None
    source_ref: str = ""
    tenant_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "typeLabel": EVENT_TYPES.get(self.type, {}).get("label", self.type),
            "severity": self.severity,
            "title": safe_text(self.title, 160),
            "summary": safe_text(self.summary, 400),
            "facts": [[safe_text(k, 40), safe_text(v, 160)] for k, v in self.facts[:MAX_FACTS]],
            "occurredAt": iso(self.occurred_at),
            "eventId": safe_code(self.source_ref) or "",
        }


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def iso(value: datetime | None) -> str:
    moment = aware(value)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if moment else ""


def safe_text(value: Any, limit: int = 200) -> str:
    """Redacted (emails, phones, cards, secrets) and PAN-scrubbed, one line, bounded."""

    text = " ".join(str(value or "").split())
    text = redact_sensitive_text(text, max_len=limit)
    return scrub_pan(text, boundary="alert")


def safe_code(value: Any) -> str:
    text = str(value or "").strip()
    return text if _CODE.match(text) else ""


def safe_host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split(":", 1)[0]
    return text if _HOST.match(text) else ""


def severity_at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(minimum, 0)


def normal_severity(value: Any, default: str = "medium") -> str:
    text = str(value or "").strip().lower()
    text = {"med": "medium", "info": "low", "informational": "low", "warning": "medium", "error": "high", "crit": "critical"}.get(text, text)
    return text if text in SEVERITY_RANK else default


def entity_summary(entities: Any) -> str:
    """The kinds of sensitive data found and how many of each: names and counts only, never a value."""

    counts: dict[str, int] = {}
    for item in list(entities or [])[:200]:
        if isinstance(item, Mapping):
            name = item.get("type") or item.get("entity_type") or item.get("category") or item.get("label") or ""
        else:
            name = item
        code = safe_code(str(name).strip().lower().replace(" ", "_"))
        if not code:
            continue
        counts[code] = counts.get(code, 0) + 1
    parts = [f"{name.replace('_', ' ')} ×{n}" for name, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
    return ", ".join(parts)


def _decision(payload: Mapping[str, Any]) -> str:
    for key in ("final_decision", "decision"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def _reasons(payload: Mapping[str, Any]) -> str:
    codes = [safe_code(c) for c in list(payload.get("reason_codes") or [])[:5] if isinstance(c, str)]
    return ", ".join(c for c in codes if c)


def _system_reason(payload: Mapping[str, Any]) -> str:
    return safe_text(payload.get("reason") or "", 300)


def classify(row: Any) -> Alert | None:
    """One audit log entry as an alert, or None when it is not one. ``row`` is an AuditLog (or anything with its
    attributes: action, payload, resource_type, resource_id, tenant_id, created_at, id)."""

    action = str(getattr(row, "action", "") or "")
    payload = getattr(row, "payload", None) or {}
    if not isinstance(payload, Mapping):
        payload = {}
    resource_type = str(getattr(row, "resource_type", "") or "")
    resource_id = str(getattr(row, "resource_id", "") or "")
    at = aware(getattr(row, "created_at", None))
    ref = str(getattr(row, "id", "") or "")
    tenant_id = getattr(row, "tenant_id", None)

    def make(kind: str, title: str, *, severity: str | None = None, summary: str = "", facts: list[tuple[str, str]] | None = None, group: str = "") -> Alert:
        return Alert(
            type=kind,
            severity=severity or EVENT_TYPES[kind]["severity"],
            title=title,
            summary=summary,
            facts=[(k, v) for k, v in (facts or []) if v],
            group=group,
            occurred_at=at,
            source_ref=ref,
            tenant_id=tenant_id,
        )

    decision = _decision(payload)
    surface = _DECISION_ACTIONS.get(action)
    if surface is None and decision and "final_decision" in payload and resource_type == "ai_system":
        surface = "AI gateway"  # the LLM gateway's signal types (app/services/llm_gateway_service.py)
    if surface:
        host = safe_host(payload.get("domain") or "")
        detected = entity_summary(payload.get("sensitive_entities"))
        facts = [("Decision", decision), ("Where", surface), ("AI site", host), ("Detected", detected), ("Reasons", _reasons(payload))]
        if decision in _BLOCKED:
            return make("prompt.blocked", f"{surface} blocked a request" + (f" to {host}" if host else ""), facts=facts, group=f"{surface}:{host}")
        contains = bool(payload.get("contains_sensitive")) or bool(detected)
        tier = str(payload.get("tier") or "").lower()
        if contains and (decision in _MASKED or decision in _WARNED or tier in {"high", "critical"}):
            severity = "high" if tier in {"high", "critical"} else "medium"
            return make("detection.high_risk", "Sensitive data detected" + (f" on {host}" if host else ""), severity=severity, facts=facts, group=f"{surface}:{host}")
        return None
    if action == "extension.status.report":
        control = payload.get("extension_removal_control")
        if isinstance(control, Mapping) and control.get("classification") == "unauthorized_disable_or_removal":
            what = "removed" if str(control.get("action") or "") == "remove" else "turned off"
            browser = safe_code(payload.get("browser"))
            target = control.get("target") if isinstance(control.get("target"), Mapping) else {}
            device = safe_host((target or {}).get("hostname") or "") or safe_code((target or {}).get("endpoint_id") or "")
            return make("protection.lost", f"The browser extension was {what} without authorisation", facts=[("Browser", browser), ("Device", device), ("Extension", safe_code(payload.get("extension_id")))], group=f"{device}:{browser}")
        return None
    if action == "discovery.application.first_seen":
        name = safe_text(payload.get("tool_name") or "", 80)
        return make("ai_app.first_seen", "A new AI app was seen" + (f": {name}" if name else ""), facts=[("App", name), ("Site", safe_host(payload.get("host") or "")), ("Seen by", safe_code(payload.get("source")))], group=resource_id)
    if action == "account_identity.personal_account.first_seen":
        app = safe_code(payload.get("app_label") or payload.get("app"))
        return make("account.personal_used", "A personal account was used" + (f" on {app}" if app else ""), facts=[("App", app), ("Account domain", safe_host(payload.get("email_domain") or "")), ("Action", safe_code(payload.get("policy_action")))], group=f"{payload.get('app')}:{resource_id}")
    if action == "deception.triggered":
        kind = safe_code(payload.get("decoy_kind"))
        name = safe_text(payload.get("decoy_name") or "", 80)
        what = {"mcp_tool": "decoy MCP tool", "gateway_app_key": "decoy application key", "capability_token": "decoy agent token", "context_canary": "context canary"}.get(kind, "decoy")
        source = safe_code(payload.get("agent_identity_id")) or safe_code(payload.get("app_key_prefix")) or safe_code(payload.get("user_id")) or safe_code(payload.get("source_ip"))
        title = (f"A {what} showed up" if kind == "context_canary" else f"A {what} was used") + (f": {name}" if name else "")
        return make(
            "deception.triggered",
            title,
            facts=[
                ("Decoy", name),
                ("Kind", kind),
                ("Where", safe_code(payload.get("channel"))),
                ("Agent", safe_code(payload.get("agent_identity_id"))),
                ("AI system", safe_code(payload.get("ai_system_id"))),
                ("Application key", safe_code(payload.get("app_key_prefix"))),
                ("Source address", safe_code(payload.get("source_ip"))),
                ("Confidence", safe_code(payload.get("confidence"))),
            ],
            group=f"{resource_id}:{source}",
        )
    if action == "deception.containment.requested":
        label = safe_text(payload.get("label") or "", 80)
        return make(
            "deception.containment.requested",
            "Waiting for approval: " + (label or "a containment action"),
            facts=[("Action", label), ("Target", safe_code(payload.get("target"))), ("Proposed by Hawk AI", "yes" if payload.get("proposed_by_hawk") else "no"), ("Decoy", safe_code(payload.get("decoy_id")))],
            group=f"containment:{resource_id}",
        )
    if action == "deception.flood":
        name = safe_text(payload.get("decoy_name") or "", 80)
        source = safe_code(payload.get("agent_identity_id")) or safe_code(payload.get("app_key_prefix")) or safe_code(payload.get("source_ip"))
        return make(
            "deception.flood",
            "A decoy is being touched repeatedly" + (f": {name}" if name else ""),
            facts=[("Decoy", name), ("Agent", safe_code(payload.get("agent_identity_id"))), ("Application key", safe_code(payload.get("app_key_prefix"))), ("Source address", safe_code(payload.get("source_ip")))],
            group=f"flood:{resource_id}:{source}",
        )
    if action == "deception.allowlist.added":
        return make(
            "deception.allowlist.added",
            "Added to the decoy allowlist: " + (safe_code(payload.get("value")) or "an entry"),
            facts=[("Kind", safe_code(payload.get("kind"))), ("Value", safe_code(payload.get("value"))), ("Until", safe_code(payload.get("expires_at"))), ("Decoy", safe_code(payload.get("decoy_id")))],
            group=f"allowlist:{resource_id}",
        )
    if action in _EXPLICIT_BLOCKS:
        return make("prompt.blocked", f"{_EXPLICIT_BLOCKS[action]} blocked a request", facts=[("Decision", decision or "blocked"), ("Where", _EXPLICIT_BLOCKS[action])], group=action)
    if action == "telemetry.browser.ingest":
        severity = normal_severity(payload.get("severity"), "low")
        if severity_at_least(severity, "high"):
            host = safe_host(payload.get("domain") or "")
            event = safe_code(payload.get("event_type"))
            return make("detection.high_risk", "High-risk browser event" + (f" on {host}" if host else ""), severity=severity, facts=[("Event", event), ("AI site", host)], group=f"browser:{event}:{host}")
        return None
    if action in {"ai_system.risk.escalated", "auditor.notify.risk_escalation"}:
        return make("detection.high_risk", "An AI system's risk was raised", facts=[("AI system", safe_code(resource_id))], group=resource_id)
    if action in {"discovery.application.block", "discovery.application.auto_blocked"}:
        how = "automatically" if action.endswith("auto_blocked") else "by an administrator"
        return make("shadow_ai.blocked", f"An AI application was blocked {how}", facts=[("Application", safe_code(resource_id))], group=resource_id)
    if action == "monitoring.connector.pull":
        status = str(payload.get("status") or "").lower()
        if status in {"error", "failed", "failure"}:
            provider = safe_code(payload.get("provider_key"))
            return make("connector.failed", f"A {provider or 'connector'} pull failed", summary=safe_text(payload.get("error") or "", 300), facts=[("Connector", provider), ("Status", status)], group=resource_id)
        return None
    if action == "monitoring.connector.test" and payload.get("ok") is False:
        provider = safe_code(payload.get("provider_key"))
        return make("connector.failed", f"A {provider or 'connector'} connection test failed", facts=[("Connector", provider)], group=resource_id)
    if action == "enforcement.routing.failure":
        return make("connector.failed", "Enforcement could not be routed", severity="high", facts=[("Reason", _reasons(payload))], group=action)
    if action == "selfcheck.connection_restored":
        return make("connector.failed", "A connector stopped working and its last working settings were put back", summary=_system_reason(payload), group=action)
    if action == "updates.failed":
        return make("update.failed", "An update failed", summary=_system_reason(payload), group=action)
    if action == "selfcheck.rollback":
        return make("update.failed", "A new version was rolled back", severity="critical", summary=_system_reason(payload), group=action)
    if action == "backup.failed":
        return make("backup.failed", "A backup failed", summary=_system_reason(payload), group=action)
    if action in {"selfcheck.case_raised", "https.letsencrypt.failed"}:
        title = "The self-check raised a support case" if action == "selfcheck.case_raised" else "The HTTPS certificate could not be renewed"
        return make("system.problem", title, summary=_system_reason(payload), group=action)
    if action == "integrity.checked" and str(payload.get("outcome") or "") in {"failure", "failed"}:
        return make("system.problem", "The software integrity check found a change", severity="high", summary=_system_reason(payload), group=action)
    if action == "findings.created":
        kind = safe_code(payload.get("finding_type"))
        label = kind.replace("_", " ") if kind else "finding"
        return make(
            "finding.created",
            f"New finding: {label}",
            severity=normal_severity(payload.get("severity"), "medium"),
            facts=[("Finding", label), ("Severity", normal_severity(payload.get("severity"), "medium")), ("Finding id", safe_code(resource_id))],
            group=f"finding:{kind}",
        )
    if action == "governance.fail_secure.activated":
        return make("governance.fail_secure", "Governance went to fail-secure", facts=[("Reasons", _reasons(payload))], group=action)
    return None


def licence_alert(product: Mapping[str, Any], *, at: datetime | None = None) -> Alert | None:
    """The licence's state as an alert (checked once a day): ending within 30 days, or Hawk AI has stopped."""

    moment = at or now()
    if not product.get("active"):
        if product.get("reason") == "no_licence":
            return Alert(type="licence.expiring", severity="critical", title="No licence: Hawk AI does nothing until one is uploaded", summary="Upload the .hawkai licence under Settings → Licence (there is no trial).", group="licence", occurred_at=moment, source_ref=f"licence-{moment:%Y%m%d}")
        return Alert(type="licence.expiring", severity="critical", title="The licence has ended: Hawk AI has stopped", summary="Import a new licence under Settings → Licence.", group="licence", occurred_at=moment, source_ref=f"licence-{moment:%Y%m%d}")
    if product.get("warn"):
        days = int(product.get("daysLeft") or 0)
        severity = "high" if days <= 7 else "medium"
        until = str(product.get("until") or "")[:10]
        return Alert(type="licence.expiring", severity=severity, title=f"The licence ends in {days} day{'s' if days != 1 else ''}", summary="Import the renewed licence under Settings → Licence before it ends.", facts=[("Ends", until)], group="licence", occurred_at=moment, source_ref=f"licence-{moment:%Y%m%d}")
    return None


def group_key(destination_id: str, alert: Alert) -> str:
    return hashlib.sha256(f"{destination_id}\x00{alert.type}\x00{alert.group}".encode("utf-8")).hexdigest()[:32]


def email_text(alert: Mapping[str, Any], *, occurrences: int = 1, link: str = "") -> tuple[str, str]:
    """The subject and plain text of an email alert: the same allowlisted, redacted fields as every other kind."""

    title = safe_text(alert.get("title") or "Hawk AI alert", 160)
    severity = str(alert.get("severity") or "")
    count = f" (× {occurrences})" if occurrences > 1 else ""
    subject = f"Hawk AI [{severity}] {title}{count}"
    lines = [title + count, ""]
    summary = safe_text(alert.get("summary") or "", 400)
    if summary:
        lines += [summary, ""]
    for pair in list(alert.get("facts") or [])[:MAX_FACTS]:
        if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[1]:
            lines.append(f"{safe_text(pair[0], 40)}: {safe_text(pair[1], 160)}")
    lines += ["", f"Severity: {severity}", f"Event: {safe_text(alert.get('typeLabel') or alert.get('type') or '', 80)}"]
    if alert.get("occurredAt"):
        lines.append(f"When: {alert.get('occurredAt')}")
    if link:
        lines += ["", f"Open Hawk AI: {link}"]
    return subject, "\n".join(lines)


def test_alert(destination_name: str) -> Alert:
    return Alert(
        type="test",
        severity="low",
        title="Test alert from Hawk AI",
        summary=f"This destination ({destination_name}) is set up: alerts will arrive here.",
        facts=[("Sent by", "Send test")],
        occurred_at=now(),
        source_ref="test",
    )
