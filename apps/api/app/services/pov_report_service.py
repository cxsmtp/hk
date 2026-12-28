"""The POV / value report (Reports → POV report, https://docs.cyquake.com/t/licence#pov-report).

What Hawk AI observed, detected and did over a period, and what that is worth, told as a story for decision makers:

1. the answer: a headline sentence and 3–5 headline numbers, with a short narrative made from the data (no LLM);
2. adoption: people and devices covered, the browser extension and agents in use, and what administrators did
   (the audit log: who configured what, policies, approvals);
3. what we observed: AI tools in use (shadow and unsanctioned ones included), AI systems registered, usage by tool,
   department and team, agents and MCP;
4. what we detected: sensitive data in prompts by category, prompt injection and jailbreak attempts, answer-check
   findings, policy violations, risky integrations, red-team results;
5. what Hawk AI did: blocked, masked, warned, held for approval, how fast, findings and tickets raised;
6. value: a transparent, conservative estimate (low and expected), every assumption shown with its source and
   editable per tenant (value_report_settings);
7. success criteria, what is proven and what comes next, and next steps toward production.

For a POV licence (app/services/activation_service.py ``licenceType: "pov"``) the period defaults to the POV window
(``povStart`` to the licence's end); otherwise to the last 30 days, or any period an administrator chooses (a "value
report"). The report is frozen in value_report_snapshots: daily during a POV, a final one when the POV licence ends
(app/jobs/value_report_jobs.py), and whenever an administrator asks. Snapshots, the live report and the exports stay
open after the licence has ended (app/core/licence_gate.py), and the data-retention jobs never remove them.

Privacy: the report counts people, it does not name the people who used AI. Only administrators (from the audit log)
are named, for what they configured.
"""

from __future__ import annotations

import logging
import math
import re
import statistics
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.ai_system import AISystem
from app.db.models.audit import AuditLog
from app.db.models.finding import Finding
from app.db.models.runtime_intelligence import RuntimeEvent
from app.db.models.tenant import Tenant
from app.db.models.user import User
from app.db.models.value_report import ValueReportSettings, ValueReportSnapshot
from app.services import activation_service
from app.services.detection.data_types import POV_CATEGORY_BY_TYPE
from app.services.executive_report_service import _app_label, _is_system_telemetry_event, _is_system_telemetry_label


logger = logging.getLogger(__name__)

#: The version of this generator, kept with every snapshot.
GENERATOR_VERSION = "1.0"
#: Without a POV licence, a value report covers this many days up to now.
DEFAULT_DAYS = 30
#: The most days one report covers.
MAX_DAYS = 400
#: The most runtime events read for one report (the report says when it was reached).
EVENT_LIMIT = 200_000
#: Who the scheduled snapshots are made by.
SCHEDULED_BY = "Hawk AI (scheduled)"
SNAPSHOT_KINDS = ("final", "interim", "manual")
ESTIMATE_LABEL = "Estimate: a conservative range made from the assumptions shown, not a measured saving."


class ReportError(ValueError):
    """A plain sentence for the administrator (400)."""


# ---- Time ----------------------------------------------------------------------------------------------------------


def _utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text)
        except ValueError:
            return None
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    return None


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def _now() -> datetime:
    return datetime.fromtimestamp(activation_service.now_ms() / 1000, tz=timezone.utc)


def _day_text(value: datetime | None) -> str:
    return f"{value.day} {value.strftime('%b %Y')}" if value else ""


# ---- The licence and the period ------------------------------------------------------------------------------------


def licence_context(db: Session) -> dict[str, Any]:
    """The licence the report is made under: {id, type, org, povStart, povEnd, expires, ended}. Read from the kept
    licence, in date or not (a POV that has ended still has its window)."""
    try:
        store = activation_service.load_store(db)
        lic = store.licence()
    except Exception:  # noqa: BLE001 - no licence state: a value report over a chosen period still works
        db.rollback()
        lic = None
    if not lic:
        return {"id": "", "type": "production", "org": "", "povStart": None, "povEnd": None, "expires": None, "ended": False}
    pov = activation_service.pov_window(lic, activation_service.now_ms())
    return {
        "id": lic.get("id") or "",
        "type": lic.get("licenceType") or "production",
        "org": lic.get("org") or "",
        "povStart": lic.get("povStart"),
        "povEnd": lic.get("povEnd"),
        "expires": lic.get("expires"),
        "ended": bool(pov["ended"]) if pov else not bool(lic.get("valid")),
    }


def resolve_period(licence: dict[str, Any], start: Any = None, end: Any = None, *, now: datetime | None = None) -> tuple[datetime, datetime]:
    """The period: the one asked for, else the POV window (to now while it runs), else the last 30 days."""
    now = now or _now()
    start_at = _utc(start) if start not in (None, "") else None
    end_at = _utc(end) if end not in (None, "") else None
    if (start not in (None, "") and start_at is None) or (end not in (None, "") and end_at is None):
        raise ReportError("start and end must be dates (YYYY-MM-DD) or ISO date-times.")
    if end_at is not None and isinstance(end, str) and len(end.strip()) == 10:
        end_at = end_at + timedelta(days=1)  # a day given as the end: through that day
    if start_at is None and end_at is None and licence.get("type") == "pov" and licence.get("povStart"):
        start_at = _utc(licence["povStart"])
        pov_end = _utc(licence.get("povEnd") or licence.get("expires")) or now
        end_at = min(pov_end, now) if pov_end > now else pov_end
    end_at = end_at or now
    start_at = start_at or end_at - timedelta(days=DEFAULT_DAYS)
    if start_at >= end_at:
        raise ReportError("The period's start must be before its end.")
    if (end_at - start_at).days > MAX_DAYS:
        raise ReportError(f"A report covers at most {MAX_DAYS} days.")
    return start_at, end_at


# ---- Assumptions and success criteria (per tenant) -----------------------------------------------------------------

#: The value model's assumptions: each editable per tenant (PUT /reports/value/settings), each with its source.
DEFAULT_ASSUMPTIONS: tuple[dict[str, Any], ...] = (
    {
        "key": "breach_cost_per_record",
        "label": "Cost of one exposed record",
        "value": 150.0,
        "unit": "USD per record",
        "min": 0,
        "max": 10_000,
        "source": "IBM Security / Ponemon Institute, Cost of a Data Breach Report 2023: average cost per breached record USD 165. "
        "The default is set lower (USD 150) to stay conservative; use your own figure or the current edition.",
    },
    {
        "key": "exposure_to_incident_low",
        "label": "Share of avoided exposures that would have become a breach record (low)",
        "value": 1.0,
        "unit": "%",
        "min": 0,
        "max": 100,
        "source": "Hawk AI's conservative assumption, not an industry figure: most prompts that carry sensitive data never become a reportable breach.",
    },
    {
        "key": "exposure_to_incident_expected",
        "label": "Share of avoided exposures that would have become a breach record (expected)",
        "value": 3.0,
        "unit": "%",
        "min": 0,
        "max": 100,
        "source": "Hawk AI's assumption; set it from your own incident history.",
    },
    {
        "key": "triage_minutes_low",
        "label": "Analyst minutes to triage one detection by hand (low)",
        "value": 5.0,
        "unit": "minutes",
        "min": 0,
        "max": 240,
        "source": "Hawk AI's assumption: a quick look and a decision. Replace with your security team's measured time.",
    },
    {
        "key": "triage_minutes_expected",
        "label": "Analyst minutes to triage one detection by hand (expected)",
        "value": 10.0,
        "unit": "minutes",
        "min": 0,
        "max": 240,
        "source": "Hawk AI's assumption: look up the person and the tool, decide, record. Replace with your measured time.",
    },
    {
        "key": "analyst_hourly_rate",
        "label": "Security analyst hourly cost",
        "value": 58.0,
        "unit": "USD per hour",
        "min": 0,
        "max": 1_000,
        "source": "US Bureau of Labor Statistics, Occupational Employment and Wage Statistics, May 2023: Information Security Analysts "
        "(15-1212), median wage about USD 58 per hour, before overheads.",
    },
    {
        "key": "ai_seat_cost_per_month",
        "label": "Cost of one paid AI tool seat",
        "value": 20.0,
        "unit": "USD per user per month",
        "min": 0,
        "max": 1_000,
        "source": "Published list prices of individual AI assistant plans (for example ChatGPT Plus, Claude Pro, Gemini Advanced): about USD 20 per user per month.",
    },
    {
        "key": "consolidation_share_low",
        "label": "Share of unsanctioned-tool seats that can be consolidated (low)",
        "value": 25.0,
        "unit": "%",
        "min": 0,
        "max": 100,
        "source": "Hawk AI's assumption: only some unsanctioned use is paid, and only some of it moves to the sanctioned tool.",
    },
    {
        "key": "consolidation_share_expected",
        "label": "Share of unsanctioned-tool seats that can be consolidated (expected)",
        "value": 50.0,
        "unit": "%",
        "min": 0,
        "max": 100,
        "source": "Hawk AI's assumption; check against your procurement and expense data.",
    },
    {
        "key": "consolidation_months",
        "label": "Months of seat cost counted",
        "value": 12.0,
        "unit": "months",
        "min": 0,
        "max": 60,
        "source": "One year, as a typical subscription term.",
    },
    {
        "key": "evidence_minutes_low",
        "label": "Minutes to collect one evidence item by hand (low)",
        "value": 5.0,
        "unit": "minutes",
        "min": 0,
        "max": 240,
        "source": "Hawk AI's assumption: find, screenshot or export, and file one record.",
    },
    {
        "key": "evidence_minutes_expected",
        "label": "Minutes to collect one evidence item by hand (expected)",
        "value": 15.0,
        "unit": "minutes",
        "min": 0,
        "max": 240,
        "source": "Hawk AI's assumption: as above, with the review an auditor asks for.",
    },
    {
        "key": "compliance_hourly_rate",
        "label": "Compliance analyst hourly cost",
        "value": 36.0,
        "unit": "USD per hour",
        "min": 0,
        "max": 1_000,
        "source": "US Bureau of Labor Statistics, Occupational Employment and Wage Statistics, May 2023: Compliance Officers (13-1041), "
        "median wage about USD 36 per hour, before overheads.",
    },
)
ASSUMPTION_KEYS = tuple(item["key"] for item in DEFAULT_ASSUMPTIONS)
CURRENCY = "USD"

#: What a success criterion can measure: key -> (label, path in the report's sections).
CRITERION_METRICS: dict[str, tuple[str, tuple[str, ...]]] = {
    "people": ("People using AI through Hawk AI", ("adoption", "people")),
    "devices": ("Devices covered", ("adoption", "devices")),
    "tools": ("AI tools seen in use", ("observed", "tools_seen")),
    "unsanctioned_tools": ("Unsanctioned AI tools discovered", ("observed", "unsanctioned_count")),
    "sensitive": ("Sensitive data detected in prompts", ("detected", "sensitive_total")),
    "injection": ("Prompt injection / jailbreak attempts detected", ("detected", "injection_attempts")),
    "protected": ("Prompts blocked or masked", ("actions", "protected")),
    "policies": ("Policy changes made by administrators", ("adoption", "policies_changed")),
    "approvals": ("Approvals handled", ("actions", "approvals", "decided")),
    "evidence": ("Evidence items collected automatically", ("value_inputs", "evidence_items")),
    "ai_systems": ("AI systems registered", ("observed", "ai_systems", "total")),
}

DEFAULT_CRITERIA: tuple[dict[str, Any], ...] = (
    {"id": "builtin-people", "title": "People use AI through Hawk AI during the POV", "metric": "people", "target": 10},
    {"id": "builtin-tools", "title": "The AI tools in use are discovered, unsanctioned ones included", "metric": "tools", "target": 1},
    {"id": "builtin-sensitive", "title": "Sensitive data in prompts is detected", "metric": "sensitive", "target": 1},
    {"id": "builtin-protected", "title": "Sensitive data is blocked or masked before it reaches an AI tool", "metric": "protected", "target": 1},
    {"id": "builtin-policies", "title": "Administrators set the organisation's AI policies in Hawk AI", "metric": "policies", "target": 1},
    {"id": "builtin-evidence", "title": "Audit evidence is collected automatically", "metric": "evidence", "target": 1},
)
CRITERION_STATUSES = ("met", "not_met", "in_progress")
MAX_CRITERIA = 30


def _settings_row(db: Session, tenant_id: str) -> ValueReportSettings | None:
    try:
        return db.get(ValueReportSettings, tenant_id)
    except Exception:  # noqa: BLE001 - a database before migration 0128
        db.rollback()
        return None


def assumptions_for(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    """The assumptions in force for a tenant: each default, with the tenant's own value where it set one."""
    row = _settings_row(db, tenant_id)
    saved = row.assumptions if row is not None and isinstance(row.assumptions, dict) else {}
    out = []
    for item in DEFAULT_ASSUMPTIONS:
        value = saved.get(item["key"])
        custom = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        out.append({**item, "default": item["value"], "value": float(value) if custom else item["value"], "custom": bool(custom)})
    return out


def criteria_for(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    row = _settings_row(db, tenant_id)
    custom = row.criteria if row is not None and isinstance(row.criteria, list) else []
    return [*(dict(c, source="builtin") for c in DEFAULT_CRITERIA), *(dict(c, source="custom") for c in custom if isinstance(c, dict))]


def settings_view(db: Session, tenant_id: str) -> dict[str, Any]:
    row = _settings_row(db, tenant_id)
    return {
        "currency": CURRENCY,
        "assumptions": assumptions_for(db, tenant_id),
        "criteria": criteria_for(db, tenant_id),
        "metrics": [{"key": key, "label": label} for key, (label, _) in CRITERION_METRICS.items()],
        "updatedAt": _iso(_utc(row.updated_at)) if row is not None else None,
        "updatedBy": row.updated_by if row is not None else None,
    }


def _clean_criteria(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ReportError("criteria must be a list.")
    if len(raw) > MAX_CRITERIA:
        raise ReportError(f"At most {MAX_CRITERIA} success criteria.")
    out = []
    for item in raw:
        if not isinstance(item, dict):
            raise ReportError("Each success criterion is an object with a title.")
        title = str(item.get("title") or "").strip()[:200]
        if not title:
            raise ReportError("Each success criterion needs a title.")
        clean: dict[str, Any] = {"id": str(item.get("id") or f"custom-{uuid.uuid4().hex[:10]}")[:64], "title": title}
        metric = str(item.get("metric") or "").strip()
        if metric:
            if metric not in CRITERION_METRICS:
                raise ReportError(f"Unknown metric {metric!r}: choose one of {', '.join(CRITERION_METRICS)}.")
            target = item.get("target")
            if not isinstance(target, (int, float)) or isinstance(target, bool) or not math.isfinite(target) or target < 0:
                raise ReportError("A measured success criterion needs a target of 0 or more.")
            clean.update(metric=metric, target=float(target) if not float(target).is_integer() else int(target))
        else:
            state = str(item.get("status") or "in_progress").strip().lower()
            if state not in CRITERION_STATUSES:
                raise ReportError(f"status must be one of: {', '.join(CRITERION_STATUSES)}.")
            clean.update(status=state, evidence=str(item.get("evidence") or "").strip()[:500])
        out.append(clean)
    return out


def save_settings(db: Session, tenant_id: str, body: dict[str, Any], *, by: str) -> dict[str, Any]:
    """Save a tenant's assumptions ({key: number}; null puts one back to its default) and custom success criteria."""
    if not isinstance(body, dict):
        raise ReportError("Send the assumptions and criteria as JSON.")
    row = db.get(ValueReportSettings, tenant_id)
    if row is None:
        row = ValueReportSettings(tenant_id=tenant_id, assumptions={}, criteria=[])
        db.add(row)
    if "assumptions" in body:
        raw = body.get("assumptions") or {}
        if not isinstance(raw, dict):
            raise ReportError("assumptions must be an object of {key: number}.")
        limits = {item["key"]: item for item in DEFAULT_ASSUMPTIONS}
        kept = dict(row.assumptions or {})
        for key, value in raw.items():
            if key not in limits:
                raise ReportError(f"Unknown assumption {key!r}.")
            if value is None:
                kept.pop(key, None)
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
                raise ReportError(f"{limits[key]['label']} must be a number.")
            if not limits[key]["min"] <= value <= limits[key]["max"]:
                raise ReportError(f"{limits[key]['label']} must be between {limits[key]['min']} and {limits[key]['max']}.")
            kept[key] = float(value)
        row.assumptions = kept
    if "criteria" in body:
        row.criteria = _clean_criteria(body.get("criteria"))
    row.updated_at = _now()
    row.updated_by = by[:320] if by else None
    db.flush()
    return settings_view(db, tenant_id)


# ---- Reading the data ----------------------------------------------------------------------------------------------


def _guarded(db: Session, what: str, read: Callable[[], Any], default: Any) -> Any:
    """One part of the report: a table that is not there (an older database) or a failure leaves that part empty
    and says so in the log, and the rest of the report still builds."""
    try:
        with db.begin_nested():
            return read()
    except Exception:  # noqa: BLE001
        logger.warning("value_report_part_unavailable part=%s", what, exc_info=True)
        return default


_BLOCKED = {"block", "blocked", "deny", "denied", "refuse", "refused", "reject", "rejected", "safe_fallback"}
_MASKED = {"redact", "redacted", "mask", "masked", "modify", "modified", "regenerate", "sanitize", "sanitized"}
_WARNED = {"warn", "warned", "flag", "flagged", "step_up", "coach", "notify"}
_HELD = {"require_approval", "hold_for_approval", "held", "hold", "defer", "pending_approval", "approval_required"}


def action_of(decision: Any) -> str:
    """What Hawk AI did with one interaction: blocked, masked, warned, held or allowed."""
    value = str(decision or "").strip().lower()
    if value in _BLOCKED:
        return "blocked"
    if value in _MASKED:
        return "masked"
    if value in _WARNED:
        return "warned"
    if value in _HELD:
        return "held"
    return "allowed"


#: Sensitive data categories, each with the words its detector names carry (the first match wins).
SENSITIVE_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Payment cards", ("card", "pan", "pci", "credit")),
    ("Secrets and credentials", ("secret", "api_key", "apikey", "token", "password", "credential", "private_key", "aws_key", "ssh")),
    ("Personal identifiers", ("ssn", "national_id", "passport", "emirates", "id_number", "tax_id", "nin", "aadhaar", "iqama", "driver")),
    ("Financial data", ("iban", "bank", "account_number", "swift", "routing", "financial", "salary")),
    ("Health data", ("health", "medical", "phi", "diagnos", "patient")),
    ("Contact details", ("email", "phone", "address", "contact")),
    ("Personal data", ("pii", "personal", "person_name", "dob", "date_of_birth")),
    ("Source code", ("source_code", "code_snippet", "repository")),
    ("Confidential business data", ("confidential", "classified", "customer_data", "internal_only", "trade_secret", "sensitive")),
)
INJECTION_WORDS = ("injection", "jailbreak", "ignore_previous", "ignore previous", "prompt_attack", "instruction_override", "rag_poison", "poisoning", "dan_mode")
INTEGRATION_WORDS = ("mcp", "connector", "plugin", "tool_call", "agent", "oauth", "integration")


def _strings(value: Any, depth: int = 0) -> Iterable[str]:
    if depth > 3 or value is None:
        return
    if isinstance(value, str):
        if value.strip():
            yield value.strip().lower()
    elif isinstance(value, dict):
        for key in ("type", "category", "detector", "kind", "name", "id", "code", "label", "signal"):
            if key in value:
                yield from _strings(value[key], depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for item in list(value)[:50]:
            yield from _strings(item, depth + 1)


def signals_of(event: RuntimeEvent) -> list[str]:
    """The detector and reason names an event carries (lower case)."""
    meta = event.metadata_json if isinstance(event.metadata_json, dict) else {}
    found: list[str] = []
    for key in (
        "reason_codes",
        "input_signal_types",
        "matched_indicators",
        "detections",
        "detectors",
        "categories",
        "data_categories",
        "sensitive_categories",
        "findings",
        "signals",
        "risk_category",
        "input_sensitivity",
        "intent_category",
        "threat",
        "threats",
    ):
        found.extend(_strings(meta.get(key)))
    found.append(str(event.event_type or "").lower())
    return [text for text in found if text]


def sensitive_categories(signals: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for text in signals:
        if text in {"none", "low", "public"}:
            continue
        # A validated identifier by its exact type ("in_aadhaar", "sensitive_entity:sa_iqama"): "in_pan" holds "pan"
        # and would otherwise count as a payment card.
        exact = POV_CATEGORY_BY_TYPE.get(text.rsplit(":", 1)[-1])
        if exact:
            out.add(exact)
            continue
        for label, words in SENSITIVE_CATEGORIES:
            if any(word in text for word in words):
                out.add(label)
                break
    return out


def is_injection(signals: Iterable[str]) -> bool:
    return any(any(word in text for word in INJECTION_WORDS) for text in signals)


def _department(event: RuntimeEvent) -> str:
    meta = event.metadata_json if isinstance(event.metadata_json, dict) else {}
    for key in ("department", "user_department", "team", "business_unit"):
        value = str(meta.get(key) or "").strip()
        if value:
            return value[:80]
    return ""


def _person(event: RuntimeEvent) -> str:
    meta = event.metadata_json if isinstance(event.metadata_json, dict) else {}
    email = str(meta.get("user_email") or "").strip().lower()
    return email or str(event.user_id or "").strip()


def _in(column, start: datetime, end: datetime):
    return (column >= start) & (column < end)


def _count(db: Session, model, *conditions) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*conditions)) or 0)


def _events(db: Session, tenant_id: str, start: datetime, end: datetime) -> tuple[list[RuntimeEvent], bool]:
    rows = list(
        db.scalars(
            select(RuntimeEvent)
            .where(RuntimeEvent.tenant_id == tenant_id, _in(RuntimeEvent.created_at, start, end))
            .order_by(RuntimeEvent.created_at.desc())
            .limit(EVENT_LIMIT + 1)
        ).all()
    )
    return rows[:EVENT_LIMIT], len(rows) > EVENT_LIMIT


def _area(action: str) -> str:
    """The part of Hawk AI an audit action is about, for the administrators' activity."""
    text = action.lower()
    for words, area in (
        (("policy", "policies", "pack", "rule", "guardrail", "topic", "protection_mode", "protection-mode"), "Policies"),
        (("approval", "approve", "exception"), "Approvals"),
        (("ai_system", "ai-system", "aisystem", "registry", "inventory"), "AI systems"),
        (("discovery", "shadow", "application", "app."), "Discovery"),
        (("extension", "deploy", "enrol", "enroll", "device", "rollout"), "Deployment"),
        (("agent", "mcp", "token", "app_key", "app-key", "capability"), "Agents and MCP"),
        (("user", "member", "role", "team", "invite", "people", "sso", "two_step", "password"), "People and access"),
        (("licence", "license"), "Licence"),
        (("evidence", "compliance", "audit", "export", "report"), "Evidence and reports"),
        (("finding", "ticket", "remediation", "incident"), "Findings and tickets"),
        (("redteam", "red_team", "simulation", "validation"), "Red team"),
    ):
        if any(word in text for word in words):
            return area
    return "Settings"


_POLICY_CHANGE = re.compile(r"(polic|pack|rule|guardrail|topic|protection)", re.IGNORECASE)
_CHANGE_VERBS = re.compile(r"(creat|publish|activat|updat|chang|saved|enabl|set|add|import|edit)", re.IGNORECASE)
_APPROVAL_DECISION = re.compile(r"approv.*(decid|approv|reject|denied|deny|granted)|(approved|rejected)", re.IGNORECASE)
_SIGN_IN = re.compile(r"^(auth\.|sign_in|signin|login|session|refresh)", re.IGNORECASE)


# ---- Building the report -------------------------------------------------------------------------------------------


def build_report(
    db: Session,
    *,
    tenant_id: str,
    start: datetime,
    end: datetime,
    licence: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or _now()
    licence = licence if licence is not None else licence_context(db)
    tenant = db.get(Tenant, tenant_id)
    customer = (licence.get("org") or (tenant.name if tenant else "") or "Your organisation").strip()
    days = max(1, math.ceil((end - start).total_seconds() / 86400))

    events, truncated = _guarded(db, "events", lambda: _events(db, tenant_id, start, end), ([], False))
    findings = _guarded(
        db,
        "findings",
        lambda: list(db.scalars(select(Finding).where(Finding.tenant_id == tenant_id, _in(Finding.last_seen_at, start, end))).all()),
        [],
    )

    # -- Interactions: what was used, by whom, what was found, what Hawk AI did --
    actions = Counter()
    tools: dict[str, dict[str, Any]] = defaultdict(lambda: {"interactions": 0, "people": set(), "blocked": 0, "masked": 0, "warned": 0, "held": 0})
    departments = Counter()
    people: set[str] = set()
    devices: set[str] = set()
    sensitive_by_category = Counter()
    sensitive_events = 0
    sensitive_protected = 0
    injection = 0
    injection_stopped = 0
    risky_integrations = 0
    mcp_events = 0
    agent_events = 0
    daily: dict[str, dict[str, int]] = defaultdict(lambda: {"interactions": 0, "protected": 0, "detections": 0})
    emails: set[str] = set()
    for event in events:
        if _is_system_telemetry_event(event):
            continue
        meta = event.metadata_json if isinstance(event.metadata_json, dict) else {}
        action = action_of(event.decision or meta.get("decision"))
        actions[action] += 1
        label = _app_label(event=event)
        signals = signals_of(event)
        categories = sensitive_categories(signals)
        surface = str(event.source_surface or "").lower()
        day = (_utc(event.created_at) or start).strftime("%Y-%m-%d")
        daily[day]["interactions"] += 1
        if action in {"blocked", "masked"}:
            daily[day]["protected"] += 1
        if not _is_system_telemetry_label(label):
            bucket = tools[label]
            bucket["interactions"] += 1
            if action != "allowed":
                bucket[action] += 1
        person = _person(event)
        if person:
            people.add(person)
            bucket = tools.get(label)
            if bucket is not None:
                bucket["people"].add(person)
            if "@" in person:
                emails.add(person)
        machine = str(event.machine_id or meta.get("machine_id") or meta.get("endpoint_id") or "").strip()
        if machine:
            devices.add(machine)
        dept = _department(event)
        if dept:
            departments[dept] += 1
        if categories:
            sensitive_events += 1
            daily[day]["detections"] += 1
            for category in categories:
                sensitive_by_category[category] += 1
            if action in {"blocked", "masked"}:
                sensitive_protected += 1
        if is_injection(signals):
            injection += 1
            daily[day]["detections"] += 1
            if action in {"blocked", "masked", "held"}:
                injection_stopped += 1
        if "mcp" in surface or "mcp" in str(event.event_type or "").lower():
            mcp_events += 1
        if event.agent_id or surface in {"agent", "agents"}:
            agent_events += 1
        if action != "allowed" and any(any(word in s for word in INTEGRATION_WORDS) for s in [surface, *signals]):
            risky_integrations += 1

    findings_by_category = Counter()
    findings_by_severity = Counter()
    for row in findings:
        findings_by_category[str(row.risk_category or "other").replace("_", " ")] += int(row.occurrence_count or 1)
        findings_by_severity[str(row.severity or "low").lower().replace("medium", "med")] += 1
        if row.department:
            departments[str(row.department)[:80]] += int(row.occurrence_count or 1)
        if row.user_email:
            emails.add(str(row.user_email).strip().lower())
            people.add(str(row.user_email).strip().lower())
        if row.machine_id:
            devices.add(str(row.machine_id))
        if str(row.risk_category or "") in {"ai_connector", "agent_tooling", "agent_control", "agent_chain_abuse", "supply_chain", "data_transfer"}:
            risky_integrations += 1

    # Licensed users seen in the period (people using AI through Hawk AI, counted once each).
    def _licensed_people() -> int:
        from app.db.models.licence_usage import LicenceUser

        return _count(db, LicenceUser, LicenceUser.last_seen >= start, LicenceUser.first_seen < end, (LicenceUser.tenant_id == tenant_id) | LicenceUser.tenant_id.is_(None))

    licensed_people = _guarded(db, "licence_users", _licensed_people, 0)

    def _teams() -> list[dict[str, Any]]:
        from app.services.licence_usage_service import _teams_by_email

        counts = Counter(team for team in _teams_by_email(db, emails).values() if team)
        return [{"name": name, "people": n} for name, n in counts.most_common(10)]

    teams = _guarded(db, "teams", _teams, [])

    # -- Discovery: AI tools in use, shadow AI --
    def _discovery() -> list[dict[str, Any]]:
        from app.services.discovery_service import tenant_discovery_app_groups

        out = []
        for group in tenant_discovery_app_groups(db, tenant_id=tenant_id):
            if _is_system_telemetry_label(group.name):
                continue
            first = min((_utc(row.first_seen_at) for row in group.members if row.first_seen_at), default=None)
            last = _utc(group.last_seen_at)
            if last is not None and last < start:
                continue
            if first is not None and first >= end:
                continue
            out.append(
                {
                    "key": group.key,
                    "name": group.name,
                    "vendor": group.vendor,
                    "status": group.status,
                    "sanctioned": group.status == "approved",
                    "riskTier": (group.risk_tier or "unknown").lower(),
                    "firstSeen": _iso(first),
                    "lastSeen": _iso(last),
                    "newInPeriod": bool(first and first >= start),
                }
            )
        return out

    apps = _guarded(db, "discovery", _discovery, [])

    def _tool_key(name: str) -> str:
        try:
            from app.services.discovery_service import discovery_key_for_name

            return discovery_key_for_name(name)
        except Exception:  # noqa: BLE001 - a name the catalogue cannot read: the name itself
            return name.strip().lower()

    # An observed tool and its discovery record are matched on the discovery key (the catalogue entry, else the
    # normalised name), so "ChatGPT" in a prompt and chat.openai.com in discovery are one tool.
    status_by_key = {a["key"]: a["status"] for a in apps}
    unsanctioned = [a for a in apps if not a["sanctioned"]]
    tool_rows = sorted(
        (
            {
                "name": name,
                "interactions": b["interactions"],
                "people": len(b["people"]),
                "blocked": b["blocked"],
                "masked": b["masked"],
                "warned": b["warned"],
                "held": b["held"],
                "key": _tool_key(name),
            }
            for name, b in tools.items()
        ),
        key=lambda r: (-r["interactions"], r["name"]),
    )
    for row in tool_rows:
        row["status"] = status_by_key.get(row["key"], "seen")
        row["sanctioned"] = row["status"] == "approved"
    tools_seen = len({r["key"] for r in tool_rows} | {a["key"] for a in apps})
    unsanctioned_keys = {a["key"] for a in unsanctioned} | {r["key"] for r in tool_rows if not r["sanctioned"]}
    unsanctioned_seats = sum(r["people"] for r in tool_rows if r["key"] in unsanctioned_keys)

    def _ai_systems() -> dict[str, Any]:
        from app.services.sample_target import without_samples

        rows = list(db.scalars(without_samples(select(AISystem).where(AISystem.tenant_id == tenant_id), AISystem)).all())
        by_status = Counter(str(r.status or "draft") for r in rows)
        new = sum(1 for r in rows if (_utc(r.created_at) or start) >= start and (_utc(r.created_at) or end) < end)
        existing = [r for r in rows if (_utc(r.created_at) or start) < end]
        return {"total": len(existing), "new": new, "byStatus": dict(sorted(by_status.items()))}

    ai_systems = _guarded(db, "ai_systems", _ai_systems, {"total": 0, "new": 0, "byStatus": {}})

    def _agents() -> dict[str, int]:
        from app.db.models.ai_iam import AgentIdentity, CapabilityToken

        return {
            "registered": _count(db, AgentIdentity, AgentIdentity.tenant_id == tenant_id, AgentIdentity.created_at < end),
            "tokens": _count(db, CapabilityToken, CapabilityToken.tenant_id == tenant_id, CapabilityToken.created_at < end),
        }

    agents = _guarded(db, "agents", _agents, {"registered": 0, "tokens": 0})

    def _extension_devices() -> int:
        from app.db.models.extension_device import ExtensionDeviceCredential

        return _count(
            db,
            ExtensionDeviceCredential,
            ExtensionDeviceCredential.tenant_id == tenant_id,
            ExtensionDeviceCredential.created_at < end,
            ExtensionDeviceCredential.revoked_at.is_(None) | (ExtensionDeviceCredential.revoked_at >= start),
        )

    extension_devices = _guarded(db, "extension_devices", _extension_devices, 0)

    # -- Answer checks, red team, approvals, remediation, evidence --
    def _output() -> dict[str, Any]:
        from app.db.models.output_guardrails import OutputCheckResult

        rows = db.execute(
            select(OutputCheckResult.check_id, OutputCheckResult.decision, func.count())
            .where(OutputCheckResult.tenant_id == tenant_id, _in(OutputCheckResult.created_at, start, end))
            .group_by(OutputCheckResult.check_id, OutputCheckResult.decision)
        ).all()
        checked = sum(int(n) for _, _, n in rows)
        flagged = Counter()
        for check, decision, n in rows:
            if action_of(decision) != "allowed":
                flagged[str(check).replace("_", " ")] += int(n)
        return {"checked": checked, "findings": sum(flagged.values()), "byCheck": [{"check": k, "count": v} for k, v in flagged.most_common(10)]}

    output = _guarded(db, "output_checks", _output, {"checked": 0, "findings": 0, "byCheck": []})

    def _redteam() -> dict[str, int]:
        from app.db.models.redteam_validation import RedTeamRun

        rows = list(db.scalars(select(RedTeamRun).where(RedTeamRun.tenant_id == tenant_id, _in(RedTeamRun.started_at, start, end))).all())
        totals = Counter()
        for row in rows:
            summary = row.summary if isinstance(row.summary, dict) else {}
            for key in ("total", "passed", "failed"):
                value = summary.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    totals[key] += int(value)
        return {"runs": len(rows), "completed": sum(1 for r in rows if r.status == "completed"), "tests": totals["total"], "passed": totals["passed"], "failed": totals["failed"]}

    redteam = _guarded(db, "redteam", _redteam, {"runs": 0, "completed": 0, "tests": 0, "passed": 0, "failed": 0})

    def _approvals() -> dict[str, Any]:
        from app.db.models.policy import ApprovalRequest

        rows = list(db.scalars(select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id, _in(ApprovalRequest.created_at, start, end))).all())
        by_status = Counter(str(r.status or "pending").lower() for r in rows)
        minutes = []
        for r in rows:
            if str(r.status or "").lower() in {"approved", "rejected", "denied", "expired", "timed_out"}:
                created, updated = _utc(r.created_at), _utc(getattr(r, "updated_at", None))
                if created and updated and updated >= created:
                    minutes.append((updated - created).total_seconds() / 60)
        decided = sum(n for s, n in by_status.items() if s != "pending")
        return {
            "requested": len(rows),
            "approved": by_status.get("approved", 0),
            "rejected": by_status.get("rejected", 0) + by_status.get("denied", 0),
            "pending": by_status.get("pending", 0),
            "decided": decided,
            "medianMinutes": round(statistics.median(minutes), 1) if minutes else None,
        }

    approvals = _guarded(db, "approvals", _approvals, {"requested": 0, "approved": 0, "rejected": 0, "pending": 0, "decided": 0, "medianMinutes": None})

    def _remediation() -> int:
        from app.db.models.remediation import RemediationAction

        return _count(db, RemediationAction, RemediationAction.tenant_id == tenant_id, _in(RemediationAction.created_at, start, end))

    remediation = _guarded(db, "remediation", _remediation, 0)

    def _evidence() -> int:
        from app.db.models.evidence import EvidenceNode

        return _count(db, EvidenceNode, EvidenceNode.tenant_id == tenant_id, _in(EvidenceNode.created_at, start, end))

    evidence_items = _guarded(db, "evidence", _evidence, 0)

    # -- The audit log: what administrators did --
    def _audit() -> dict[str, Any]:
        rows = db.execute(
            select(AuditLog.actor_user_id, AuditLog.action, func.count())
            .where(AuditLog.tenant_id == tenant_id, AuditLog.actor_type == "human", _in(AuditLog.created_at, start, end))
            .group_by(AuditLog.actor_user_id, AuditLog.action)
        ).all()
        ids = {str(a) for a, _, _ in rows if a}
        # Administrators by their full name; the email only when no name is set.
        names = {str(u.id): (u.full_name or "").strip() or u.email for u in db.scalars(select(User).where(User.id.in_(ids))).all()} if ids else {}
        per_admin: dict[str, Counter] = defaultdict(Counter)
        areas = Counter()
        policies_changed = approvals_handled = tickets = 0
        actions_total = 0
        for actor, action, n in rows:
            action = str(action or "")
            n = int(n)
            if _SIGN_IN.search(action):
                continue
            actions_total += n
            area = _area(action)
            areas[area] += n
            per_admin[names.get(str(actor), "Unknown administrator") if actor else "Unknown administrator"][area] += n
            if _POLICY_CHANGE.search(action) and _CHANGE_VERBS.search(action):
                policies_changed += n
            if _APPROVAL_DECISION.search(action):
                approvals_handled += n
            if "ticket" in action.lower():
                tickets += n
        admins = sorted(
            ({"admin": who, "actions": sum(c.values()), "areas": ", ".join(a for a, _ in c.most_common(3))} for who, c in per_admin.items()),
            key=lambda r: (-r["actions"], r["admin"]),
        )
        return {
            "actions": actions_total,
            "admins": admins[:12],
            "areas": [{"area": a, "count": n} for a, n in areas.most_common()],
            "policiesChanged": policies_changed,
            "approvalsHandled": approvals_handled,
            "tickets": tickets,
        }

    audit = _guarded(db, "audit", _audit, {"actions": 0, "admins": [], "areas": [], "policiesChanged": 0, "approvalsHandled": 0, "tickets": 0})

    protected = actions["blocked"] + actions["masked"]
    decisions = sum(n for a, n in actions.items() if a != "allowed")
    automated_triage = decisions + len(findings) + output["findings"]

    sections: dict[str, Any] = {
        "adoption": {
            "people": max(len(people), licensed_people),
            "licensedPeople": licensed_people,
            "devices": max(len(devices), extension_devices),
            "extensionDevices": extension_devices,
            "agents": agents["registered"],
            "capabilityTokens": agents["tokens"],
            "adminActions": audit["actions"],
            "admins": audit["admins"],
            "areas": audit["areas"],
            "policies_changed": audit["policiesChanged"],
            "approvalsHandled": max(audit["approvalsHandled"], approvals["decided"]),
            "aiSystemsRegistered": ai_systems["new"],
        },
        "observed": {
            "interactions": sum(daily[d]["interactions"] for d in daily),
            "tools_seen": tools_seen,
            "tools": tool_rows[:25],
            "discovered": sorted(apps, key=lambda a: (a["sanctioned"], a["name"].lower()))[:40],
            "unsanctioned_count": len(unsanctioned_keys),
            "newTools": sum(1 for a in apps if a["newInPeriod"]),
            "highRisk": sum(1 for a in apps if a["riskTier"] in {"high", "critical"}),
            "ai_systems": ai_systems,
            "departments": [{"name": n, "interactions": c} for n, c in departments.most_common(10)],
            "teams": teams,
            "mcpEvents": mcp_events,
            "agentEvents": agent_events,
            "daily": [{"day": d, **daily[d]} for d in sorted(daily)],
            "truncated": bool(truncated),
        },
        "detected": {
            "sensitive_total": sensitive_events,
            "sensitiveByCategory": [{"category": c, "count": n} for c, n in sensitive_by_category.most_common()],
            "injection_attempts": injection,
            "injectionStopped": injection_stopped,
            "outputChecked": output["checked"],
            "outputFindings": output["findings"],
            "outputByCheck": output["byCheck"],
            "policyViolations": sum(findings_by_category.values()),
            "findingsByCategory": [{"category": c, "count": n} for c, n in findings_by_category.most_common(10)],
            "findingsBySeverity": dict(sorted(findings_by_severity.items())),
            "riskyIntegrations": risky_integrations,
            "redteam": redteam,
        },
        "actions": {
            "blocked": actions["blocked"],
            "masked": actions["masked"],
            "warned": actions["warned"],
            "held": actions["held"],
            "allowed": actions["allowed"],
            "protected": protected,
            "sensitiveProtected": sensitive_protected,
            "decisions": decisions,
            "approvals": approvals,
            "findingsRaised": len(findings),
            "remediationActions": remediation,
            "tickets": audit["tickets"],
        },
        "value_inputs": {
            "sensitive_records_protected": sensitive_protected,
            "automated_triage": automated_triage,
            "unsanctioned_seats": unsanctioned_seats,
            "evidence_items": evidence_items,
        },
    }
    assumptions = assumptions_for(db, tenant_id)
    sections["value"] = value_model(sections["value_inputs"], assumptions)
    sections["criteria"] = evaluate_criteria(criteria_for(db, tenant_id), sections)

    period = {"start": _iso(start), "end": _iso(end), "days": days, "label": f"{_day_text(start)} – {_day_text(end - timedelta(seconds=1))}"}
    is_pov = licence.get("type") == "pov"
    report = {
        "generatorVersion": GENERATOR_VERSION,
        "generatedAt": _iso(now),
        "title": "Proof of Value report" if is_pov else "Value report",
        "kind": "pov" if is_pov else "value",
        "tenant": {"id": tenant_id, "name": tenant.name if tenant else ""},
        "customer": customer,
        "licence": licence,
        "period": period,
        "estimateLabel": ESTIMATE_LABEL,
        "sections": sections,
    }
    report["headline"] = headline(report)
    report["kpis"] = kpis(report)
    report["narrative"] = narrative(report)
    report["recommendations"] = recommendations(report)
    report["proven"], report["comesNext"] = proven_and_next(report)
    report["nextSteps"] = next_steps(report)
    return report


# ---- The value model -----------------------------------------------------------------------------------------------


def _a(assumptions: list[dict[str, Any]], key: str) -> float:
    return float(next(item["value"] for item in assumptions if item["key"] == key))


def value_model(inputs: dict[str, Any], assumptions: list[dict[str, Any]]) -> dict[str, Any]:
    """Four conservative lines, each a low and an expected figure, with the formula and inputs shown."""
    records = int(inputs.get("sensitive_records_protected") or 0)
    triage = int(inputs.get("automated_triage") or 0)
    seats = int(inputs.get("unsanctioned_seats") or 0)
    evidence = int(inputs.get("evidence_items") or 0)
    per_record = _a(assumptions, "breach_cost_per_record")
    rate = _a(assumptions, "analyst_hourly_rate")
    seat = _a(assumptions, "ai_seat_cost_per_month")
    months = _a(assumptions, "consolidation_months")
    c_rate = _a(assumptions, "compliance_hourly_rate")

    def money(x: float) -> float:
        return round(max(0.0, x), 2)

    lines = [
        {
            "key": "exposure_avoided",
            "label": "Estimated exposure avoided",
            "quantity": records,
            "quantityLabel": "sensitive-data prompts blocked or masked",
            "formula": "records blocked or masked × cost per record × share that would have become a breach record",
            "low": money(records * per_record * _a(assumptions, "exposure_to_incident_low") / 100),
            "expected": money(records * per_record * _a(assumptions, "exposure_to_incident_expected") / 100),
        },
        {
            "key": "analyst_hours",
            "label": "Analyst time saved by automatic triage",
            "quantity": triage,
            "quantityLabel": "detections decided automatically",
            "formula": "detections × minutes to triage by hand ÷ 60 × analyst hourly cost",
            "hoursLow": round(triage * _a(assumptions, "triage_minutes_low") / 60, 1),
            "hoursExpected": round(triage * _a(assumptions, "triage_minutes_expected") / 60, 1),
            "low": money(triage * _a(assumptions, "triage_minutes_low") / 60 * rate),
            "expected": money(triage * _a(assumptions, "triage_minutes_expected") / 60 * rate),
        },
        {
            "key": "licence_consolidation",
            "label": "Shadow-AI licence consolidation opportunity",
            "quantity": seats,
            "quantityLabel": "people using unsanctioned AI tools (per tool)",
            "formula": "seats on unsanctioned tools × seat cost per month × months × share consolidated",
            "low": money(seats * seat * months * _a(assumptions, "consolidation_share_low") / 100),
            "expected": money(seats * seat * months * _a(assumptions, "consolidation_share_expected") / 100),
        },
        {
            "key": "compliance_hours",
            "label": "Compliance evidence time saved",
            "quantity": evidence,
            "quantityLabel": "evidence items collected automatically",
            "formula": "evidence items × minutes to collect by hand ÷ 60 × compliance hourly cost",
            "hoursLow": round(evidence * _a(assumptions, "evidence_minutes_low") / 60, 1),
            "hoursExpected": round(evidence * _a(assumptions, "evidence_minutes_expected") / 60, 1),
            "low": money(evidence * _a(assumptions, "evidence_minutes_low") / 60 * c_rate),
            "expected": money(evidence * _a(assumptions, "evidence_minutes_expected") / 60 * c_rate),
        },
    ]
    for line in lines:
        if line["low"] > line["expected"]:
            line["low"], line["expected"] = line["expected"], line["low"]
    return {
        "currency": CURRENCY,
        "label": ESTIMATE_LABEL,
        "lines": lines,
        "total": {"low": money(sum(l["low"] for l in lines)), "expected": money(sum(l["expected"] for l in lines))},
        "hours": {
            "low": round(sum(l.get("hoursLow", 0) for l in lines), 1),
            "expected": round(sum(l.get("hoursExpected", 0) for l in lines), 1),
        },
        "assumptions": assumptions,
    }


# ---- Success criteria ----------------------------------------------------------------------------------------------


def _metric_value(sections: dict[str, Any], path: tuple[str, ...]) -> float:
    value: Any = sections
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def evaluate_criteria(criteria: list[dict[str, Any]], sections: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for item in criteria:
        metric = item.get("metric")
        if metric in CRITERION_METRICS:
            label, path = CRITERION_METRICS[metric]
            value = _metric_value(sections, path)
            target = float(item.get("target") or 0)
            shown = int(value) if float(value).is_integer() else value
            target_shown = int(target) if target.is_integer() else target
            out.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title"),
                    "source": item.get("source", "custom"),
                    "metric": metric,
                    "target": target_shown,
                    "value": shown,
                    "evidence": f"{label}: {shown:,} (target {target_shown:,})",
                    "status": "met" if value >= target else ("in_progress" if value > 0 else "not_met"),
                }
            )
        else:
            out.append(
                {
                    "id": item.get("id"),
                    "title": item.get("title"),
                    "source": item.get("source", "custom"),
                    "evidence": item.get("evidence") or "Confirmed by the POV team.",
                    "status": item.get("status") if item.get("status") in CRITERION_STATUSES else "in_progress",
                }
            )
    return out


# ---- The story: headline, numbers, narrative, recommendations ------------------------------------------------------


def _n(value: Any) -> str:
    return f"{int(value):,}" if isinstance(value, (int, float)) else str(value)


def _plural(count: int, word: str, many: str | None = None) -> str:
    return f"{_n(count)} {word if count == 1 else (many or word + 's')}"


def money_text(value: float, currency: str = CURRENCY) -> str:
    if value >= 1_000_000:
        return f"{currency} {value / 1_000_000:.1f}M"
    if value >= 10_000:
        return f"{currency} {value / 1_000:.0f}k"
    return f"{currency} {value:,.0f}"


def headline(report: dict[str, Any]) -> dict[str, str]:
    s = report["sections"]
    days = report["period"]["days"]
    tools = s["observed"]["tools_seen"]
    protected = s["actions"]["sensitiveProtected"] or s["actions"]["protected"]
    if protected:
        sentence = f"Hawk AI stopped {_plural(protected, 'sensitive-data leak')} across {_plural(max(tools, 1), 'AI tool')} in {_plural(days, 'day')}"
    elif s["detected"]["injection_attempts"]:
        sentence = f"Hawk AI caught {_plural(s['detected']['injection_attempts'], 'prompt injection attempt')} across {_plural(max(tools, 1), 'AI tool')} in {_plural(days, 'day')}"
    elif s["observed"]["interactions"] or tools:
        sentence = f"Hawk AI brought {_plural(tools, 'AI tool')} and {_plural(s['adoption']['people'], 'person', 'people')} under governance in {_plural(days, 'day')}"
    else:
        sentence = "No AI activity was recorded through Hawk AI in this period yet"
    licence = report["licence"]
    period = report["period"]["label"]
    owner = s["adoption"]["admins"][0]["admin"] if s["adoption"]["admins"] else ""
    kicker = " · ".join(p for p in (report["customer"], ("POV " if licence.get("type") == "pov" else "") + period, owner) if p)
    return {"sentence": sentence, "kicker": kicker}


def kpis(report: dict[str, Any]) -> list[dict[str, Any]]:
    s = report["sections"]
    v = s["value"]
    return [
        {"key": "protected", "label": "Prompts protected", "value": s["actions"]["protected"], "display": _n(s["actions"]["protected"]), "sub": f"{_n(s['actions']['blocked'])} blocked · {_n(s['actions']['masked'])} masked"},
        {"key": "tools", "label": "AI tools seen", "value": s["observed"]["tools_seen"], "display": _n(s["observed"]["tools_seen"]), "sub": f"{_n(s['observed']['unsanctioned_count'])} not sanctioned"},
        {"key": "people", "label": "People covered", "value": s["adoption"]["people"], "display": _n(s["adoption"]["people"]), "sub": f"on {_plural(s['adoption']['devices'], 'device')}"},
        {
            "key": "value",
            "label": "Estimated value",
            "value": v["total"]["expected"],
            "display": money_text(v["total"]["expected"], v["currency"]),
            "sub": f"range {money_text(v['total']['low'], v['currency'])} – {money_text(v['total']['expected'], v['currency'])} (estimate)",
        },
    ]


def narrative(report: dict[str, Any]) -> list[str]:
    s = report["sections"]
    o, d, a, ad = s["observed"], s["detected"], s["actions"], s["adoption"]
    days = report["period"]["days"]
    out = []
    if not o["interactions"] and not o["tools_seen"]:
        return [
            "Hawk AI has not recorded AI use in this period yet. Deploy the browser extension to the POV group (Deployments → Silent rollout) "
            "and this report fills in from the first prompt."
        ]
    top = o["tools"][0]["name"] if o["tools"] else ""
    out.append(
        f"Over {_plural(days, 'day')}, Hawk AI covered {_plural(ad['people'], 'person', 'people')} on {_plural(ad['devices'], 'device')} and saw "
        f"{_plural(o['interactions'], 'AI interaction')} across {_plural(o['tools_seen'], 'AI tool')}"
        + (f", most of them in {top}." if top else ".")
    )
    if o["unsanctioned_count"]:
        out.append(
            f"{_plural(o['unsanctioned_count'], 'tool was', 'tools were')} in use without being sanctioned"
            + (f", {_n(o['highRisk'])} of them rated high risk" if o["highRisk"] else "")
            + ": shadow AI that was invisible before Hawk AI."
        )
    if d["sensitive_total"]:
        cats = ", ".join(c["category"].lower() for c in d["sensitiveByCategory"][:3])
        out.append(
            f"People tried to send sensitive data to AI tools {_plural(d['sensitive_total'], 'time')}" + (f", mostly {cats}" if cats else "")
            + f". Hawk AI blocked or masked {_n(a['sensitiveProtected'])} of them before they left the browser."
        )
    if d["injection_attempts"]:
        out.append(f"It caught {_plural(d['injection_attempts'], 'prompt injection or jailbreak attempt')} and stopped {_n(d['injectionStopped'])}.")
    if a["held"] or a["approvals"]["requested"]:
        median = a["approvals"]["medianMinutes"]
        out.append(
            f"{_plural(max(a['held'], a['approvals']['requested']), 'request was', 'requests were')} held for approval"
            + (f"; approvers decided in a median of {median:g} minutes." if median is not None else ".")
        )
    if ad["adminActions"]:
        out.append(
            f"Administrators made {_plural(ad['adminActions'], 'change')} in Hawk AI"
            + (f", {_n(ad['policies_changed'])} of them to policies" if ad["policies_changed"] else "")
            + ", each recorded in the tamper-evident audit log."
        )
    v = s["value"]
    if v["total"]["expected"]:
        out.append(
            f"On conservative assumptions, that is worth {money_text(v['total']['low'], v['currency'])} to {money_text(v['total']['expected'], v['currency'])} "
            "(an estimate; every assumption is shown and can be changed)."
        )
    return out


def recommendations(report: dict[str, Any]) -> list[dict[str, str]]:
    s = report["sections"]
    o, d, a, ad = s["observed"], s["detected"], s["actions"], s["adoption"]
    recs: list[dict[str, str]] = []

    def add(priority: str, title: str, detail: str) -> None:
        recs.append({"priority": priority, "title": title, "detail": detail})

    if o["unsanctioned_count"]:
        add("high", "Decide on the unsanctioned AI tools", f"Approve, monitor or block each of the {_n(o['unsanctioned_count'])} unsanctioned tools under Inventory, and point people to the sanctioned one.")
    if d["sensitive_total"] and a["sensitiveProtected"] < d["sensitive_total"]:
        add("high", "Move sensitive-data policies from monitor to mask or block", f"{_n(d['sensitive_total'] - a['sensitiveProtected'])} prompts with sensitive data were only seen, not stopped.")
    if d["injection_attempts"] and d["injectionStopped"] < d["injection_attempts"]:
        add("high", "Block prompt injection everywhere", "Turn on blocking for prompt injection and jailbreak attempts in every policy pack.")
    if not d["outputChecked"]:
        add("medium", "Check AI answers, not only prompts", "Route your AI systems through the Hawk AI gateway so answers are checked for leaked data and planted instructions.")
    if not d["redteam"]["runs"]:
        add("medium", "Validate the controls with the red team", "Run the red-team scenario pack against your main AI system to prove each control does what was agreed.")
    if ad["devices"] < max(ad["people"], 1) or ad["extensionDevices"] == 0:
        add("medium", "Roll out to every browser", "Push the browser extension silently to all managed browsers (Deployments → Silent rollout) so coverage is complete.")
    if not o["ai_systems"]["total"]:
        add("medium", "Register your AI systems", "Register the AI systems people use, with an owner and a risk tier, so approvals and evidence follow them.")
    if a["approvals"]["pending"]:
        add("low", "Clear the pending approvals", f"{_n(a['approvals']['pending'])} approval requests are still waiting for a decision.")
    if not recs:
        add("low", "Keep the controls as they are", "Coverage and controls worked as intended in this period: keep them in force for production.")
    return recs[:8]


def proven_and_next(report: dict[str, Any]) -> tuple[list[str], list[str]]:
    s = report["sections"]
    proven = []
    if s["observed"]["tools_seen"]:
        proven.append(f"Visibility of AI use: {_plural(s['observed']['tools_seen'], 'tool')}, {_n(s['observed']['unsanctioned_count'])} unsanctioned")
    if s["actions"]["protected"]:
        proven.append(f"Data protection inline: {_n(s['actions']['protected'])} prompts blocked or masked before sending")
    if s["detected"]["injection_attempts"]:
        proven.append(f"Threat detection: {_plural(s['detected']['injection_attempts'], 'injection attempt')} caught")
    if s["adoption"]["policies_changed"]:
        proven.append(f"Governance: {_n(s['adoption']['policies_changed'])} policy changes, every one audited")
    if s["actions"]["approvals"]["requested"]:
        proven.append(f"Human oversight: {_plural(s['actions']['approvals']['requested'], 'approval')} routed to approvers")
    if s["value_inputs"]["evidence_items"]:
        proven.append(f"Audit readiness: {_plural(s['value_inputs']['evidence_items'], 'evidence item')} collected automatically")
    met = [c for c in s["criteria"] if c["status"] == "met"]
    if met:
        proven.append(f"Success criteria: {len(met)} of {len(s['criteria'])} met")
    nxt = [r["title"] for r in report.get("recommendations") or recommendations(report)]
    return proven[:6], nxt[:6]


def next_steps(report: dict[str, Any]) -> list[str]:
    steps = []
    if report["licence"].get("type") == "pov":
        steps.append("Agree the production scope: the teams, browsers and AI systems to cover first")
        steps.append("Request a production licence (Settings → Licence → licence request)")
    steps.extend(r["title"] for r in report["recommendations"][:4])
    steps.append("Review this report again after 30 days in production")
    return steps[:7]


# ---- Snapshots -----------------------------------------------------------------------------------------------------


def create_snapshot(
    db: Session,
    *,
    tenant_id: str,
    start: datetime,
    end: datetime,
    kind: str,
    by: str,
    licence: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> ValueReportSnapshot:
    if kind not in SNAPSHOT_KINDS:
        raise ReportError(f"kind must be one of: {', '.join(SNAPSHOT_KINDS)}.")
    licence = licence if licence is not None else licence_context(db)
    report = build_report(db, tenant_id=tenant_id, start=start, end=end, licence=licence, now=now)
    row = ValueReportSnapshot(
        tenant_id=tenant_id,
        licence_id=str(licence.get("id") or "")[:128],
        licence_type=str(licence.get("type") or "production")[:16],
        kind=kind,
        period_start=start,
        period_end=end,
        generated_at=now or _now(),
        generated_by=(by or "")[:320],
        generator_version=GENERATOR_VERSION,
        report=report,
    )
    db.add(row)
    db.flush()
    return row


def snapshot_summary(row: ValueReportSnapshot) -> dict[str, Any]:
    report = row.report if isinstance(row.report, dict) else {}
    value = ((report.get("sections") or {}).get("value") or {}).get("total") or {}
    return {
        "id": row.id,
        "kind": row.kind,
        "licenceId": row.licence_id,
        "licenceType": row.licence_type,
        "periodStart": _iso(_utc(row.period_start)),
        "periodEnd": _iso(_utc(row.period_end)),
        "generatedAt": _iso(_utc(row.generated_at)),
        "generatedBy": row.generated_by,
        "generatorVersion": row.generator_version,
        "headline": (report.get("headline") or {}).get("sentence", ""),
        "valueLow": value.get("low"),
        "valueExpected": value.get("expected"),
    }


def list_snapshots(db: Session, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ValueReportSnapshot).where(ValueReportSnapshot.tenant_id == tenant_id).order_by(ValueReportSnapshot.generated_at.desc()).limit(limit)
    ).all()
    return [snapshot_summary(row) for row in rows]


def get_snapshot(db: Session, tenant_id: str, snapshot_id: str) -> ValueReportSnapshot | None:
    row = db.get(ValueReportSnapshot, snapshot_id)
    return row if row is not None and row.tenant_id == tenant_id else None


def _active_tenants(db: Session) -> list[str]:
    return [str(t) for t in db.scalars(select(Tenant.id).where(Tenant.is_active.is_(True))).all()]


def run_scheduled(db: Session, *, now: datetime | None = None) -> dict[str, Any]:
    """The scheduled snapshots of a POV licence, for every active tenant: a daily interim one while the POV runs, and
    one final one once it has ended (made even while Hawk AI is deactivated). Nothing for a production licence."""
    now = now or _now()
    licence = licence_context(db)
    made = {"final": 0, "interim": 0}
    if licence.get("type") != "pov" or not licence.get("povStart"):
        return {"licenceType": licence.get("type"), **made}
    start = _utc(licence["povStart"])
    end = _utc(licence.get("povEnd") or licence.get("expires"))
    if start is None or end is None or start >= end:
        return {"licenceType": "pov", **made}
    failed = 0
    for tenant_id in _active_tenants(db):
        taken = select(func.count()).select_from(ValueReportSnapshot).where(
            ValueReportSnapshot.tenant_id == tenant_id, ValueReportSnapshot.licence_id == licence["id"]
        )
        # Each tenant in a savepoint of its own: one tenant's failure is logged and the others' snapshots are kept
        # (the caller commits them all), and the next hourly run tries the failed one again.
        try:
            with db.begin_nested():
                if now >= end:
                    if not db.scalar(taken.where(ValueReportSnapshot.kind == "final")):
                        create_snapshot(db, tenant_id=tenant_id, start=start, end=end, kind="final", by=SCHEDULED_BY, licence=licence, now=now)
                        made["final"] += 1
                elif now > start:
                    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
                    if not db.scalar(taken.where(ValueReportSnapshot.kind == "interim", ValueReportSnapshot.generated_at >= day_start)):
                        create_snapshot(db, tenant_id=tenant_id, start=start, end=now, kind="interim", by=SCHEDULED_BY, licence=licence, now=now)
                        made["interim"] += 1
        except Exception as exc:  # noqa: BLE001 - one tenant never stops the others' reports
            failed += 1
            logger.warning("POV report snapshot not made: %s", exc, extra={"tenant_id": tenant_id, "reason_code": "pov_snapshot_failed"})
    return {"licenceType": "pov", **made, **({"failed": failed} if failed else {})}


def freeze_before_replacing(db: Session, *, new_licence_id: str, by: str) -> int:
    """A POV licence replaced (a production licence imported before or after the POV ended): its final report is
    frozen first, so the POV's report is never lost. Returns how many snapshots were made."""
    licence = licence_context(db)
    if licence.get("type") != "pov" or not licence.get("id") or licence["id"] == new_licence_id:
        return 0
    start = _utc(licence.get("povStart"))
    end = _utc(licence.get("povEnd") or licence.get("expires"))
    now = _now()
    if start is None or end is None:
        return 0
    end = min(end, now)
    if start >= end:
        return 0
    made = 0
    for tenant_id in _active_tenants(db):
        exists = db.scalar(
            select(func.count())
            .select_from(ValueReportSnapshot)
            .where(ValueReportSnapshot.tenant_id == tenant_id, ValueReportSnapshot.licence_id == licence["id"], ValueReportSnapshot.kind == "final")
        )
        if not exists:
            create_snapshot(db, tenant_id=tenant_id, start=start, end=end, kind="final", by=by or SCHEDULED_BY, licence=licence, now=now)
            made += 1
    return made
