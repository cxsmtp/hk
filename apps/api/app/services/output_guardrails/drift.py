"""Answer-check drift: is an AI system's output getting worse than it was?

Every checked answer leaves one row per check in ``output_check_results`` (decision, score, versions; never text).
This module compares the **current window** (the last ``window_days``, 7 by default) with a **baseline**:

- the default baseline: the ``DEFAULT_BASELINE_DAYS`` (14) days just before the current window;
- a pinned time window (``kind="window"``: start and end), or
- a pinned version (``kind="version"``: e.g. ``model_version`` = X): the answers made under that version in the
  ``VERSION_BASELINE_LOOKBACK_DAYS`` (90) days before the current window.

Red-team traffic (``source`` "redteam") is left out by default: attacks are meant to fail checks.

For each check two tests are run, each only with at least ``MIN_SAMPLES`` (30) checked answers on *both* sides
(otherwise the verdict is "insufficient data", never drift):

- **Not-allowed rate** (share of answers the check did not allow): two-sided two-proportion z-test with the pooled
  rate. Effect size: the difference in percentage points and Cohen's h. Worse = the rate went up.
  drift: worse, p < 0.01 and at least 5 points up; watch: worse, p < 0.05 and at least 2 points up.
- **Mean score** (0 = nothing wrong found, 1 = certain problem; for groundedness 1 - support, for scope the
  out-of-scope score): Welch's t statistic, two-sided p-value from the normal approximation (sound at 30+ per
  side). Effect size: the standardised mean difference (Cohen's d with the average of the two variances).
  Worse = the mean went up. drift: worse, p < 0.01 and d >= 0.5; watch: worse, p < 0.05 and d >= 0.2. When both
  sides have constant scores the shift itself decides (drift at +0.10, watch at +0.05).

A check's severity is the stronger of the two (none / watch / drift). Changes of model, model version, prompt version
or policy version between the baseline and the current window are reported next to the verdicts.

``evaluate_and_alert`` (the daily beat task and the on-demand endpoint) raises a monitoring signal and a drift alert,
the alerts red-team regressions raise, when a check *newly* drifts (deduplicated by the stored alert state), and asks
for a red-team re-run of the AI system's on-change schedules unless that is turned off for the AI system.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.observability import log_structured
from app.db.models.ai_system import AISystem
from app.db.models.monitoring import DriftAlert
from app.db.models.output_guardrails import OutputCheckResult, OutputDriftSettings
from app.services.audit_service import write_audit_log
from app.services.output_guardrails.types import CHECK_IDS, DECISIONS

VERSION_FIELDS: tuple[str, ...] = ("model", "model_version", "prompt_version", "policy_version")
DEFAULT_EXCLUDED_SOURCES: tuple[str, ...] = ("redteam",)
DEFAULT_WINDOW_DAYS = 7
DEFAULT_BASELINE_DAYS = 14
VERSION_BASELINE_LOOKBACK_DAYS = 90
MAX_WINDOW_DAYS = 90
MAX_PINNED_WINDOW_DAYS = 366
MAX_SERIES_DAYS = 120
MAX_ROWS = 200_000

MIN_SAMPLES = 30
RATE_DRIFT_P = 0.01
RATE_WATCH_P = 0.05
RATE_DRIFT_MIN_POINTS = 0.05
RATE_WATCH_MIN_POINTS = 0.02
SCORE_DRIFT_P = 0.01
SCORE_WATCH_P = 0.05
SCORE_DRIFT_MIN_D = 0.5
SCORE_WATCH_MIN_D = 0.2
SCORE_CONSTANT_DRIFT_SHIFT = 0.10
SCORE_CONSTANT_WATCH_SHIFT = 0.05

SEVERITIES: tuple[str, ...] = ("none", "watch", "drift")
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

ALERT_SIGNAL_TYPE = "output.drift"
RERUN_REASON = "output_drift"

METHOD = {
    "min_samples_per_side": MIN_SAMPLES,
    "rate_test": "two-sided two-proportion z-test (pooled); effect size = percentage-point difference and Cohen's h",
    "score_test": "Welch's t statistic, two-sided p-value from the normal approximation; effect size = Cohen's d",
    "rate_thresholds": {
        "drift": {"p_below": RATE_DRIFT_P, "min_increase_points": RATE_DRIFT_MIN_POINTS},
        "watch": {"p_below": RATE_WATCH_P, "min_increase_points": RATE_WATCH_MIN_POINTS},
    },
    "score_thresholds": {
        "drift": {"p_below": SCORE_DRIFT_P, "min_effect_d": SCORE_DRIFT_MIN_D, "constant_scores_min_shift": SCORE_CONSTANT_DRIFT_SHIFT},
        "watch": {"p_below": SCORE_WATCH_P, "min_effect_d": SCORE_WATCH_MIN_D, "constant_scores_min_shift": SCORE_CONSTANT_WATCH_SHIFT},
    },
    "worse_means": "the not-allowed rate or the mean score went up (scores: 0 = nothing wrong, 1 = certain problem)",
}


class DriftError(ValueError):
    pass


class DriftNotFound(LookupError):
    pass


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    value = _utc(value)
    return value.isoformat() if value else None


def _now(now: datetime | None) -> datetime:
    return _utc(now) or datetime.now(timezone.utc)


def stronger(a: str, b: str) -> str:
    return a if _SEVERITY_RANK.get(a, 0) >= _SEVERITY_RANK.get(b, 0) else b


# ---------------------------------------------------------------------------------------------------------------------
# The tests (pure)
# ---------------------------------------------------------------------------------------------------------------------


def _two_sided_p(z: float) -> float:
    return float(math.erfc(abs(z) / math.sqrt(2.0)))


def _r(value: float | None, digits: int = 4) -> float | None:
    if value is None or math.isnan(value) or math.isinf(value):
        return None
    return round(float(value), digits)


def two_proportion_test(baseline_hits: int, baseline_n: int, current_hits: int, current_n: int, *, min_samples: int = MIN_SAMPLES) -> dict[str, Any]:
    """Not-allowed rate, current vs baseline. ``hits`` = answers the check did not allow."""

    out: dict[str, Any] = {
        "test": "two_proportion_z",
        "baseline_n": int(baseline_n),
        "current_n": int(current_n),
        "baseline_rate": _r(baseline_hits / baseline_n) if baseline_n else None,
        "current_rate": _r(current_hits / current_n) if current_n else None,
        "difference": None,
        "effect_size": None,
        "effect_size_kind": "cohens_h",
        "statistic": None,
        "p_value": None,
        "direction": "unchanged",
        "severity": "none",
        "status": "ok",
        "min_samples": min_samples,
    }
    if baseline_n < min_samples or current_n < min_samples:
        out["status"] = "insufficient_data"
        return out
    p1 = baseline_hits / baseline_n
    p2 = current_hits / current_n
    diff = p2 - p1
    pooled = (baseline_hits + current_hits) / (baseline_n + current_n)
    se = math.sqrt(pooled * (1.0 - pooled) * (1.0 / baseline_n + 1.0 / current_n))
    if se == 0.0:
        z, p_value = 0.0, 1.0
    else:
        z = diff / se
        p_value = _two_sided_p(z)
    h = 2.0 * math.asin(math.sqrt(p2)) - 2.0 * math.asin(math.sqrt(p1))
    direction = "worse" if diff > 0 else "better" if diff < 0 else "unchanged"
    severity = "none"
    if direction == "worse":
        if p_value < RATE_DRIFT_P and diff >= RATE_DRIFT_MIN_POINTS:
            severity = "drift"
        elif p_value < RATE_WATCH_P and diff >= RATE_WATCH_MIN_POINTS:
            severity = "watch"
    out.update(difference=_r(diff), effect_size=_r(h), statistic=_r(z, 3), p_value=_r(p_value, 6), direction=direction, severity=severity)
    return out


def mean_shift_test(
    baseline_n: int,
    baseline_mean: float,
    baseline_var: float,
    current_n: int,
    current_mean: float,
    current_var: float,
    *,
    min_samples: int = MIN_SAMPLES,
) -> dict[str, Any]:
    """Mean score, current vs baseline (Welch). Variances are sample variances (n - 1)."""

    out: dict[str, Any] = {
        "test": "welch_t",
        "baseline_n": int(baseline_n),
        "current_n": int(current_n),
        "baseline_mean": _r(baseline_mean) if baseline_n else None,
        "current_mean": _r(current_mean) if current_n else None,
        "difference": None,
        "effect_size": None,
        "effect_size_kind": "cohens_d",
        "statistic": None,
        "degrees_of_freedom": None,
        "p_value": None,
        "direction": "unchanged",
        "severity": "none",
        "status": "ok",
        "min_samples": min_samples,
    }
    if baseline_n < min_samples or current_n < min_samples:
        out["status"] = "insufficient_data"
        return out
    v1 = max(0.0, float(baseline_var))
    v2 = max(0.0, float(current_var))
    diff = float(current_mean) - float(baseline_mean)
    direction = "worse" if diff > 1e-9 else "better" if diff < -1e-9 else "unchanged"
    se2 = v1 / baseline_n + v2 / current_n
    severity = "none"
    if se2 <= 0.0:
        # Both sides constant: no spread to test against; the shift itself decides.
        p_value = 1.0 if direction == "unchanged" else 0.0
        out.update(difference=_r(diff), p_value=p_value, direction=direction, constant_scores=True)
        if direction == "worse":
            severity = "drift" if diff >= SCORE_CONSTANT_DRIFT_SHIFT else "watch" if diff >= SCORE_CONSTANT_WATCH_SHIFT else "none"
        out["severity"] = severity
        return out
    t = diff / math.sqrt(se2)
    df_den = 0.0
    if baseline_n > 1:
        df_den += (v1 / baseline_n) ** 2 / (baseline_n - 1)
    if current_n > 1:
        df_den += (v2 / current_n) ** 2 / (current_n - 1)
    dof = (se2**2 / df_den) if df_den > 0 else None
    p_value = _two_sided_p(t)
    pooled_sd = math.sqrt((v1 + v2) / 2.0)
    d = diff / pooled_sd if pooled_sd > 0 else None
    if direction == "worse" and d is not None:
        if p_value < SCORE_DRIFT_P and d >= SCORE_DRIFT_MIN_D:
            severity = "drift"
        elif p_value < SCORE_WATCH_P and d >= SCORE_WATCH_MIN_D:
            severity = "watch"
    out.update(
        difference=_r(diff),
        effect_size=_r(d),
        statistic=_r(t, 3),
        degrees_of_freedom=_r(dof, 1),
        p_value=_r(p_value, 6),
        direction=direction,
        severity=severity,
    )
    return out


# ---------------------------------------------------------------------------------------------------------------------
# Accumulating rows
# ---------------------------------------------------------------------------------------------------------------------


@dataclass
class _Stats:
    total: int = 0
    not_allowed: int = 0
    score_sum: float = 0.0
    score_sq: float = 0.0
    decisions: Counter = field(default_factory=Counter)
    reasons: Counter = field(default_factory=Counter)
    requests: set = field(default_factory=set)

    def add(self, decision: str, score: float, request_key: str, reasons: Iterable[str] = ()) -> None:
        self.total += 1
        if decision != "allow":
            self.reasons.update(str(code) for code in reasons)
        self.not_allowed += 0 if decision == "allow" else 1
        self.score_sum += score
        self.score_sq += score * score
        self.decisions[decision] += 1
        self.requests.add(request_key)

    @property
    def mean(self) -> float:
        return self.score_sum / self.total if self.total else 0.0

    @property
    def variance(self) -> float:
        if self.total < 2:
            return 0.0
        return max(0.0, (self.score_sq - self.total * self.mean * self.mean) / (self.total - 1))

    def summary(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "not_allowed": self.not_allowed,
            "rate": round(self.not_allowed / self.total, 4) if self.total else None,
            "mean_score": round(self.mean, 4) if self.total else None,
            "decisions": {name: int(self.decisions.get(name, 0)) for name in DECISIONS},
            # Reason codes of the answers the check did not allow (codes only; no answer text is stored).
            "top_reasons": [{"code": code, "count": count} for code, count in self.reasons.most_common(8)],
        }


@dataclass
class _Row:
    created_at: datetime
    check_id: str
    decision: str
    score: float
    model: str
    model_version: str
    prompt_version: str
    policy_version: str
    request_key: str
    reason_codes: tuple[str, ...] = ()

    def version(self, name: str) -> str:
        return str(getattr(self, name) or "")


def _load_rows(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    start: datetime,
    end: datetime,
    excluded_sources: Iterable[str],
) -> tuple[list[_Row], bool]:
    excluded = [s for s in excluded_sources if s]
    query = select(
        OutputCheckResult.id,
        OutputCheckResult.created_at,
        OutputCheckResult.check_id,
        OutputCheckResult.decision,
        OutputCheckResult.score,
        OutputCheckResult.model,
        OutputCheckResult.model_version,
        OutputCheckResult.prompt_version,
        OutputCheckResult.policy_version,
        OutputCheckResult.request_id,
        OutputCheckResult.reason_codes,
    ).where(
        OutputCheckResult.tenant_id == tenant_id,
        OutputCheckResult.ai_system_id == ai_system_id,
        OutputCheckResult.created_at >= start,
        OutputCheckResult.created_at <= end,
    )
    if excluded:
        query = query.where(OutputCheckResult.source.not_in(excluded))
    # Newest first so a capped read keeps the current window whole.
    raw = db.execute(query.order_by(OutputCheckResult.created_at.desc()).limit(MAX_ROWS + 1)).all()
    truncated = len(raw) > MAX_ROWS
    rows = [
        _Row(
            created_at=_utc(item.created_at) or end,
            check_id=str(item.check_id),
            decision=str(item.decision or "allow"),
            score=float(item.score or 0.0),
            model=str(item.model or ""),
            model_version=str(item.model_version or ""),
            prompt_version=str(item.prompt_version or ""),
            policy_version=str(item.policy_version or ""),
            request_key=str(item.request_id or "") or f"row:{item.id}",
            reason_codes=tuple(str(code) for code in (item.reason_codes or [])[:12]),
        )
        for item in raw[:MAX_ROWS]
    ]
    return rows, truncated


# ---------------------------------------------------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------------------------------------------------


def settings_row(db: Session, *, tenant_id: str, ai_system_id: str, create: bool = False) -> OutputDriftSettings | None:
    row = db.scalar(
        select(OutputDriftSettings).where(OutputDriftSettings.tenant_id == tenant_id, OutputDriftSettings.ai_system_id == ai_system_id)
    )
    if row is None and create:
        row = OutputDriftSettings(tenant_id=tenant_id, ai_system_id=ai_system_id, alert_state={}, last_summary={})
        db.add(row)
        db.flush()
    return row


def _require_ai_system(db: Session, *, tenant_id: str, ai_system_id: str) -> AISystem:
    system = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == tenant_id))
    if system is None:
        raise DriftNotFound("AI system not found")
    return system


def _pinned(row: OutputDriftSettings | None) -> bool:
    return row is not None and row.baseline_kind in {"window", "version"}


def resolve_baseline(row: OutputDriftSettings | None, *, now: datetime, window_days: int) -> dict[str, Any]:
    """Where the baseline comes from for this evaluation: its kind, time range and (for a version) the field and value."""

    current_start = now - timedelta(days=window_days)
    base: dict[str, Any] = {
        "pinned": False,
        "kind": "default",
        "start": current_start - timedelta(days=DEFAULT_BASELINE_DAYS),
        "end": current_start,
        "field": "",
        "value": "",
        "note": "",
        "pinned_by_email": "",
        "pinned_at": None,
    }
    if not _pinned(row):
        base["description"] = f"The {DEFAULT_BASELINE_DAYS} days before the current {window_days}-day window (no baseline pinned)."
        return base
    assert row is not None
    base.update(pinned=True, kind=row.baseline_kind, note=row.baseline_note or "", pinned_by_email=row.baseline_pinned_by_email or "", pinned_at=_utc(row.baseline_pinned_at))
    if row.baseline_kind == "window":
        start = _utc(row.baseline_start) or base["start"]
        end = _utc(row.baseline_end) or base["end"]
        base.update(start=start, end=end, description=f"Pinned window {start.date().isoformat()} to {end.date().isoformat()}.")
        base["overlaps_current"] = end > current_start
    else:
        base.update(
            start=current_start - timedelta(days=VERSION_BASELINE_LOOKBACK_DAYS),
            end=current_start,
            field=row.baseline_field,
            value=row.baseline_value,
            description=f"Answers made under {row.baseline_field} = {row.baseline_value or '(none)'} in the {VERSION_BASELINE_LOOKBACK_DAYS} days before the current window.",
        )
    return base


def baseline_view(row: OutputDriftSettings | None) -> dict[str, Any]:
    if not _pinned(row):
        return {
            "pinned": False,
            "kind": "default",
            "default_days": DEFAULT_BASELINE_DAYS,
            "rerun_redteam_on_drift": True if row is None else bool(row.rerun_redteam_on_drift),
        }
    assert row is not None
    return {
        "pinned": True,
        "kind": row.baseline_kind,
        "start": _iso(row.baseline_start),
        "end": _iso(row.baseline_end),
        "field": row.baseline_field,
        "value": row.baseline_value,
        "note": row.baseline_note,
        "pinned_by": row.baseline_pinned_by,
        "pinned_by_email": row.baseline_pinned_by_email,
        "pinned_at": _iso(row.baseline_pinned_at),
        "rerun_redteam_on_drift": bool(row.rerun_redteam_on_drift),
    }


def get_baseline(db: Session, *, tenant_id: str, ai_system_id: str) -> dict[str, Any]:
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    return {"ai_system_id": ai_system_id, **baseline_view(settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id))}


def pin_baseline(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    kind: str,
    start: datetime | None = None,
    end: datetime | None = None,
    field: str = "",
    value: str = "",
    note: str = "",
    actor_user_id: str | None,
    actor_email: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Pin the baseline: a time window (``start`` .. ``end``) or a version (``field`` = ``value``). Audit-logged."""

    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    moment = _now(now)
    kind = str(kind or "").strip()
    if kind == "window":
        start_utc, end_utc = _utc(start), _utc(end)
        if start_utc is None or end_utc is None:
            raise DriftError("A window baseline needs start and end.")
        if end_utc <= start_utc:
            raise DriftError("The baseline window must end after it starts.")
        if end_utc > moment + timedelta(minutes=5):
            raise DriftError("The baseline window cannot end in the future.")
        if end_utc - start_utc < timedelta(days=1):
            raise DriftError("The baseline window must be at least one day long.")
        if end_utc - start_utc > timedelta(days=MAX_PINNED_WINDOW_DAYS):
            raise DriftError(f"The baseline window can be at most {MAX_PINNED_WINDOW_DAYS} days long.")
        field, value = "", ""
    elif kind == "version":
        field = str(field or "").strip()
        if field not in VERSION_FIELDS:
            raise DriftError(f"field must be one of: {', '.join(VERSION_FIELDS)}")
        value = str(value or "").strip()[:255]
        if not value:
            raise DriftError("A version baseline needs the version value (e.g. the model version to compare with).")
        start_utc = end_utc = None
    else:
        raise DriftError("kind must be window or version")
    row = settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id, create=True)
    assert row is not None
    previous = baseline_view(row)
    row.baseline_kind = kind
    row.baseline_start = start_utc
    row.baseline_end = end_utc
    row.baseline_field = field
    row.baseline_value = value
    row.baseline_note = str(note or "")[:2000]
    row.baseline_pinned_by = actor_user_id
    row.baseline_pinned_by_email = str(actor_email or "")[:320]
    row.baseline_pinned_at = moment
    # A new baseline means new comparisons: drift already alerted against the old one may alert again.
    row.alert_state = {}
    row.updated_at = moment
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="output_guardrails.drift_baseline_pinned",
        resource_type="ai_system",
        resource_id=ai_system_id,
        payload={
            "kind": kind,
            "start": _iso(start_utc),
            "end": _iso(end_utc),
            "field": field,
            "value": value,
            "previous": {k: previous.get(k) for k in ("pinned", "kind", "start", "end", "field", "value")},
        },
    )
    db.flush()
    return {"ai_system_id": ai_system_id, **baseline_view(row)}


def unpin_baseline(db: Session, *, tenant_id: str, ai_system_id: str, actor_user_id: str | None, now: datetime | None = None) -> dict[str, Any]:
    """Back to the default baseline. Audit-logged when a baseline was pinned; returns ``unpinned`` False otherwise."""

    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    row = settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    if not _pinned(row):
        return {"ai_system_id": ai_system_id, "unpinned": False, **baseline_view(row)}
    assert row is not None
    previous = baseline_view(row)
    row.baseline_kind = ""
    row.baseline_start = None
    row.baseline_end = None
    row.baseline_field = ""
    row.baseline_value = ""
    row.baseline_note = ""
    row.baseline_pinned_by = None
    row.baseline_pinned_by_email = ""
    row.baseline_pinned_at = None
    row.alert_state = {}
    row.updated_at = _now(now)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="output_guardrails.drift_baseline_unpinned",
        resource_type="ai_system",
        resource_id=ai_system_id,
        payload={"previous": {k: previous.get(k) for k in ("kind", "start", "end", "field", "value", "pinned_by_email", "pinned_at")}},
    )
    db.flush()
    return {"ai_system_id": ai_system_id, "unpinned": True, **baseline_view(row)}


def update_settings(db: Session, *, tenant_id: str, ai_system_id: str, rerun_redteam_on_drift: bool, actor_user_id: str | None) -> dict[str, Any]:
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    row = settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id, create=True)
    assert row is not None
    before = bool(row.rerun_redteam_on_drift)
    row.rerun_redteam_on_drift = bool(rerun_redteam_on_drift)
    db.flush()
    if before != row.rerun_redteam_on_drift:
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human",
            action="output_guardrails.drift_settings_updated",
            resource_type="ai_system",
            resource_id=ai_system_id,
            payload={"rerun_redteam_on_drift": row.rerun_redteam_on_drift},
        )
        db.flush()
    return {"ai_system_id": ai_system_id, **baseline_view(row)}


# ---------------------------------------------------------------------------------------------------------------------
# Version changes
# ---------------------------------------------------------------------------------------------------------------------


def _label(value: str) -> str:
    return value if value else "(none)"


def version_changes(baseline: dict[str, Counter], current: dict[str, Counter]) -> list[dict[str, Any]]:
    """Per version field: the most used value in the baseline vs the current window, and values new in the current
    window. Counters count checked answers."""

    changes: list[dict[str, Any]] = []
    for name in VERSION_FIELDS:
        before = baseline.get(name) or Counter()
        after = current.get(name) or Counter()
        if not before or not after:
            continue
        top_before = before.most_common(1)[0][0]
        top_after = after.most_common(1)[0][0]
        new_values = sorted(value for value in after if value not in before)
        if top_before == top_after and not new_values:
            continue
        if top_before != top_after:
            message = f"{name} changed from {_label(top_before)} to {_label(top_after)}"
        else:
            message = f"{name}: new value(s) in the current window: {', '.join(_label(v) for v in new_values)}"
        changes.append(
            {
                "field": name,
                "from": top_before,
                "to": top_after,
                "new_values": new_values,
                "baseline_values": dict(before.most_common(10)),
                "current_values": dict(after.most_common(10)),
                "message": message,
            }
        )
    return changes


# ---------------------------------------------------------------------------------------------------------------------
# The evaluation
# ---------------------------------------------------------------------------------------------------------------------


def _check_summary(check_id: str, rate: dict[str, Any], score: dict[str, Any], severity: str) -> str:
    if rate["status"] == "insufficient_data":
        return f"Not enough checked answers yet (need {MIN_SAMPLES} on each side; baseline {rate['baseline_n']}, current {rate['current_n']})."
    parts = []
    if rate.get("baseline_rate") is not None and rate.get("current_rate") is not None:
        points = (rate["difference"] or 0.0) * 100
        parts.append(
            f"not allowed {rate['baseline_rate'] * 100:.1f}% -> {rate['current_rate'] * 100:.1f}% ({points:+.1f} pts, p={rate['p_value']:.3g})"
        )
    if score.get("baseline_mean") is not None and score.get("current_mean") is not None and score["status"] == "ok":
        parts.append(f"mean score {score['baseline_mean']:.3f} -> {score['current_mean']:.3f} (p={score['p_value']:.3g})")
    verdict = {"drift": "drift", "watch": "watch", "none": "no significant worsening"}[severity]
    return f"{'; '.join(parts)}: {verdict}." if parts else verdict


def evaluate_drift(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    window_days: int = DEFAULT_WINDOW_DAYS,
    now: datetime | None = None,
    excluded_sources: Iterable[str] = DEFAULT_EXCLUDED_SOURCES,
    include_series: bool = True,
) -> dict[str, Any]:
    """Metrics, baseline, per-check verdicts, version changes and daily series for one AI system."""

    if window_days < 1 or window_days > MAX_WINDOW_DAYS:
        raise DriftError(f"window_days must be between 1 and {MAX_WINDOW_DAYS}")
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    moment = _now(now)
    excluded = tuple(sorted({str(s) for s in excluded_sources if s}))
    row = settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    baseline = resolve_baseline(row, now=moment, window_days=window_days)
    current_start = moment - timedelta(days=window_days)
    series_start = max(min(baseline["start"], current_start - timedelta(days=DEFAULT_BASELINE_DAYS)), moment - timedelta(days=MAX_SERIES_DAYS))
    if baseline["kind"] == "version":
        series_start = max(current_start - timedelta(days=DEFAULT_BASELINE_DAYS), series_start)
    load_start = min(baseline["start"], series_start)
    rows, truncated = _load_rows(db, tenant_id=tenant_id, ai_system_id=ai_system_id, start=load_start, end=moment, excluded_sources=excluded)

    base_stats: dict[str, _Stats] = defaultdict(_Stats)
    cur_stats: dict[str, _Stats] = defaultdict(_Stats)
    base_versions: dict[str, Counter] = {name: Counter() for name in VERSION_FIELDS}
    cur_versions: dict[str, Counter] = {name: Counter() for name in VERSION_FIELDS}
    base_requests: set[str] = set()
    cur_requests: set[str] = set()
    by_version: dict[tuple[str, str, str, str, str], dict[str, _Stats]] = defaultdict(lambda: defaultdict(_Stats))
    daily: dict[date, dict[str, _Stats]] = defaultdict(lambda: defaultdict(_Stats))
    daily_requests: dict[date, set[str]] = defaultdict(set)

    for item in rows:
        if item.check_id not in CHECK_IDS:
            continue
        in_current = item.created_at >= current_start
        in_baseline = baseline["start"] <= item.created_at < baseline["end"]
        if in_baseline and baseline["kind"] == "version":
            in_baseline = item.version(baseline["field"]) == baseline["value"]
        version_key = tuple(item.version(name) for name in VERSION_FIELDS)
        if in_current:
            # Versions count each answer once, not once per check.
            if item.request_key not in cur_requests:
                for name in VERSION_FIELDS:
                    cur_versions[name][item.version(name)] += 1
            cur_stats[item.check_id].add(item.decision, item.score, item.request_key, item.reason_codes)
            cur_requests.add(item.request_key)
            by_version[("current", *version_key)][item.check_id].add(item.decision, item.score, item.request_key)
        if in_baseline:
            if item.request_key not in base_requests:
                for name in VERSION_FIELDS:
                    base_versions[name][item.version(name)] += 1
            base_stats[item.check_id].add(item.decision, item.score, item.request_key, item.reason_codes)
            base_requests.add(item.request_key)
            by_version[("baseline", *version_key)][item.check_id].add(item.decision, item.score, item.request_key)
        if include_series and item.created_at >= series_start:
            day = item.created_at.date()
            daily[day][item.check_id].add(item.decision, item.score, item.request_key)
            daily_requests[day].add(item.request_key)

    checks: list[dict[str, Any]] = []
    overall = "none"
    any_sufficient = False
    for check_id in CHECK_IDS:
        b = base_stats.get(check_id) or _Stats()
        c = cur_stats.get(check_id) or _Stats()
        rate = two_proportion_test(b.not_allowed, b.total, c.not_allowed, c.total)
        score = mean_shift_test(b.total, b.mean, b.variance, c.total, c.mean, c.variance)
        severity = stronger(rate["severity"], score["severity"])
        status = "no_traffic" if not b.total and not c.total else rate["status"]
        any_sufficient = any_sufficient or status == "ok"
        direction = "worse" if "worse" in {rate["direction"], score["direction"]} and severity != "none" else rate["direction"]
        overall = stronger(overall, severity)
        checks.append(
            {
                "check_id": check_id,
                "status": status,
                "severity": severity,
                "direction": direction,
                "baseline": b.summary(),
                "current": c.summary(),
                "rate_test": rate,
                "score_test": score,
                "summary": "No checked answers in either period." if status == "no_traffic" else _check_summary(check_id, rate, score, severity),
            }
        )

    if not base_requests and not cur_requests:
        status = "no_traffic"
    elif not any_sufficient:
        status = "insufficient_data"
    else:
        status = "ok"

    versions_out: list[dict[str, Any]] = []
    for (period, *values), per_check in sorted(by_version.items(), key=lambda kv: (kv[0][0] != "current", kv[0][1:])):
        volume = len(set().union(*(stats.requests for stats in per_check.values()))) if per_check else 0
        versions_out.append(
            {
                "period": period,
                **{name: value for name, value in zip(VERSION_FIELDS, values)},
                "volume": volume,
                "checks": {check: stats.summary() for check, stats in sorted(per_check.items())},
            }
        )

    series: list[dict[str, Any]] = []
    if include_series:
        day = series_start.date()
        last = moment.date()
        while day <= last:
            per_check = daily.get(day) or {}
            day_start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
            if day_start + timedelta(days=1) > current_start:
                period = "current"  # includes the day the current window starts in
            elif baseline["kind"] != "version" and day_start + timedelta(days=1) > baseline["start"] and day_start < baseline["end"]:
                period = "baseline"
            else:
                period = "before"
            series.append(
                {
                    "date": day.isoformat(),
                    "period": period,
                    "volume": len(daily_requests.get(day) or ()),
                    "checks": {
                        check: {"total": stats.total, "rate": stats.summary()["rate"], "mean_score": stats.summary()["mean_score"]}
                        for check, stats in sorted(per_check.items())
                    },
                }
            )
            day += timedelta(days=1)

    flagged = [item["check_id"] for item in checks if item["severity"] != "none"]
    changes = version_changes(base_versions, cur_versions)
    return {
        "ai_system_id": ai_system_id,
        "evaluated_at": moment.isoformat(),
        "window_days": window_days,
        "status": status,
        "severity": overall,
        "flagged_checks": flagged,
        "current": {"start": current_start.isoformat(), "end": moment.isoformat(), "volume": len(cur_requests)},
        "baseline": {
            **{k: v for k, v in baseline.items() if k not in {"start", "end", "pinned_at"}},
            "start": baseline["start"].isoformat(),
            "end": baseline["end"].isoformat(),
            "pinned_at": _iso(baseline.get("pinned_at")),
            "volume": len(base_requests),
        },
        "excluded_sources": list(excluded),
        "checks": checks,
        "version_changes": changes,
        "versions": versions_out,
        "series": series,
        "method": METHOD,
        "truncated": truncated,
        "rerun_redteam_on_drift": True if row is None else bool(row.rerun_redteam_on_drift),
        "last_alert": (dict(row.alert_state or {}).get("last_alert") if row is not None else None),
    }


# ---------------------------------------------------------------------------------------------------------------------
# Alerts (the daily beat task and the on-demand endpoint)
# ---------------------------------------------------------------------------------------------------------------------


def _drift_keys(report: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    for item in report["checks"]:
        if item["rate_test"]["severity"] == "drift":
            keys.append(f"{item['check_id']}:rate")
        if item["score_test"]["severity"] == "drift":
            keys.append(f"{item['check_id']}:score")
    return sorted(keys)


def _compact(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": report["status"],
        "severity": report["severity"],
        "window_days": report["window_days"],
        "evaluated_at": report["evaluated_at"],
        "flagged_checks": report["flagged_checks"],
        "checks": {item["check_id"]: item["severity"] for item in report["checks"]},
        "version_changes": [change["message"] for change in report["version_changes"]],
        "baseline_kind": report["baseline"]["kind"],
    }


def evaluate_and_alert(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    window_days: int = DEFAULT_WINDOW_DAYS,
    now: datetime | None = None,
    actor_user_id: str | None = None,
) -> dict[str, Any]:
    """Evaluate drift and, for checks that newly drift (not already alerted against this baseline), raise a monitoring
    signal and a drift alert and ask for a red-team re-run (on-change schedules; per-AI-system setting, default on).
    A check that stops drifting is cleared from the alert state, so drifting again alerts again."""

    report = evaluate_drift(db, tenant_id=tenant_id, ai_system_id=ai_system_id, window_days=window_days, now=now, include_series=False)
    row = settings_row(db, tenant_id=tenant_id, ai_system_id=ai_system_id, create=True)
    assert row is not None
    state = dict(row.alert_state or {})
    drifting = _drift_keys(report)
    previously = set(state.get("drifting") or [])
    new_keys = [key for key in drifting if key not in previously]
    alert: dict[str, Any] | None = None
    rerun_marked: int | None = None
    if new_keys:
        alert = _raise_alert(db, tenant_id=tenant_id, report=report, new_keys=new_keys, actor_user_id=actor_user_id)
        if row.rerun_redteam_on_drift:
            from app.services.redteam_validation.fingerprint import notify_ai_system_changed

            rerun_marked = notify_ai_system_changed(tenant_id, ai_system_id, reason=RERUN_REASON, db=db)
            alert["redteam_schedules_marked"] = rerun_marked
    moment = _now(now)
    state["drifting"] = drifting
    if alert is not None:
        state["last_alert"] = {**alert, "at": moment.isoformat(), "keys": new_keys}
    row.alert_state = state
    row.last_summary = _compact(report)
    row.last_evaluated_at = moment
    db.flush()
    return {
        "ai_system_id": ai_system_id,
        "severity": report["severity"],
        "status": report["status"],
        "drifting": drifting,
        "new_drift": new_keys,
        "alert": alert,
        "redteam_schedules_marked": rerun_marked,
        "version_changes": [change["message"] for change in report["version_changes"]],
    }


def _raise_alert(db: Session, *, tenant_id: str, report: dict[str, Any], new_keys: list[str], actor_user_id: str | None) -> dict[str, Any]:
    from app.services.monitoring_service import ingest_monitoring_signal

    name = db.scalar(select(AISystem.name).where(AISystem.id == report["ai_system_id"], AISystem.tenant_id == tenant_id)) or report["ai_system_id"]
    drifting_checks = sorted({key.split(":", 1)[0] for key in new_keys})
    lines = {item["check_id"]: item["summary"] for item in report["checks"] if item["check_id"] in drifting_checks}
    changes = [change["message"] for change in report["version_changes"]]
    payload = {
        "source": "output_guardrails",
        "source_surface": "monitoring",
        "reason_code": "output_drift",
        "drifting": new_keys,
        "checks": {item["check_id"]: {"severity": item["severity"], "rate_test": item["rate_test"], "score_test": item["score_test"]} for item in report["checks"] if item["check_id"] in drifting_checks},
        "baseline": {k: report["baseline"].get(k) for k in ("kind", "start", "end", "field", "value")},
        "window_days": report["window_days"],
        "versions_changed": changes,
        "related_control_ids": drifting_checks,
    }
    signal = ingest_monitoring_signal(
        db,
        tenant_id=tenant_id,
        ai_system_id=report["ai_system_id"],
        signal_type=ALERT_SIGNAL_TYPE,
        severity="high",
        payload=payload,
        actor_user_id=actor_user_id,
        create_default_drift_alert=False,
        related_control_ids=drifting_checks,
        forward_to_runtime_intelligence=False,
    )
    title = f"Output drift: {name}"[:255]
    details = f"Answer checks worse than the baseline ({report['baseline']['kind']}): " + " ".join(f"{check}: {line}" for check, line in lines.items())
    if changes:
        details += " Versions changed: " + "; ".join(changes) + "."
    existing = db.scalar(
        select(DriftAlert).where(DriftAlert.tenant_id == tenant_id, DriftAlert.ai_system_id == report["ai_system_id"], DriftAlert.title == title, DriftAlert.status == "open")
    )
    if existing is not None:
        existing.details = details
        alert_row = existing
    else:
        alert_row = DriftAlert(tenant_id=tenant_id, ai_system_id=report["ai_system_id"], title=title, status="open", details=details)
        db.add(alert_row)
    db.flush()
    return {"drift_alert_id": alert_row.id, "monitoring_signal_id": signal.id, "reused_open_alert": existing is not None}


def systems_with_traffic(db: Session, *, tenant_id: str | None = None, since: datetime, excluded_sources: Iterable[str] = DEFAULT_EXCLUDED_SOURCES) -> list[tuple[str, str]]:
    """(tenant_id, ai_system_id) pairs with checked answers since ``since`` (red-team traffic left out)."""

    query = select(OutputCheckResult.tenant_id, OutputCheckResult.ai_system_id).where(OutputCheckResult.created_at >= since).distinct()
    excluded = [s for s in excluded_sources if s]
    if excluded:
        query = query.where(OutputCheckResult.source.not_in(excluded))
    if tenant_id is not None:
        query = query.where(OutputCheckResult.tenant_id == tenant_id)
    pairs = {(str(t), str(a)) for t, a in db.execute(query).all()}
    if not pairs:
        return []
    existing = {
        (str(t), str(a))
        for t, a in db.execute(select(AISystem.tenant_id, AISystem.id).where(AISystem.id.in_({a for _, a in pairs}))).all()
    }
    return sorted(pairs & existing)


def evaluate_all(db: Session, *, now: datetime | None = None, window_days: int = DEFAULT_WINDOW_DAYS, tenant_id: str | None = None) -> dict[str, Any]:
    """Every AI system with answer-check traffic in the current window or the default baseline: evaluate and alert.
    One AI system's failure never stops the others; each is committed on its own."""

    moment = _now(now)
    since = moment - timedelta(days=window_days + DEFAULT_BASELINE_DAYS)
    evaluated: list[dict[str, Any]] = []
    failed: list[dict[str, str]] = []
    for tenant, ai_system_id in systems_with_traffic(db, tenant_id=tenant_id, since=since):
        try:
            outcome = evaluate_and_alert(db, tenant_id=tenant, ai_system_id=ai_system_id, window_days=window_days, now=moment)
            db.commit()
            evaluated.append({"tenant_id": tenant, **outcome})
        except Exception as exc:  # noqa: BLE001 - one AI system never stops the run
            db.rollback()
            failed.append({"tenant_id": tenant, "ai_system_id": ai_system_id, "error": exc.__class__.__name__})
            log_structured("output_drift_evaluation_failed", module="output_guardrails", tenant_id=tenant, ai_system_id=ai_system_id, error=exc.__class__.__name__)
    return {
        "evaluated": len(evaluated),
        "drift": [item["ai_system_id"] for item in evaluated if item["severity"] == "drift"],
        "alerts": [item for item in evaluated if item["alert"]],
        "failed": failed,
        "results": evaluated,
    }


def tenant_overview(db: Session, *, tenant_id: str, window_days: int = DEFAULT_WINDOW_DAYS, now: datetime | None = None) -> dict[str, Any]:
    """AI systems of the tenant with answer-check traffic, flagged first (drift, then watch)."""

    moment = _now(now)
    since = moment - timedelta(days=window_days + DEFAULT_BASELINE_DAYS)
    pinned_rows = {
        row.ai_system_id: row
        for row in db.scalars(select(OutputDriftSettings).where(OutputDriftSettings.tenant_id == tenant_id))
    }
    ids = {a for _, a in systems_with_traffic(db, tenant_id=tenant_id, since=since)}
    # A pinned version baseline may only have older traffic; still list the AI system.
    ids |= {a for a, row in pinned_rows.items() if _pinned(row)}
    names = dict(db.execute(select(AISystem.id, AISystem.name).where(AISystem.tenant_id == tenant_id, AISystem.id.in_(ids))).all()) if ids else {}
    items: list[dict[str, Any]] = []
    for ai_system_id in sorted(names):
        report = evaluate_drift(db, tenant_id=tenant_id, ai_system_id=ai_system_id, window_days=window_days, now=moment, include_series=False)
        row = pinned_rows.get(ai_system_id)
        items.append(
            {
                "ai_system_id": ai_system_id,
                "name": names[ai_system_id],
                "status": report["status"],
                "severity": report["severity"],
                "flagged_checks": [{"check_id": item["check_id"], "severity": item["severity"], "summary": item["summary"]} for item in report["checks"] if item["severity"] != "none"],
                "version_changes": [change["message"] for change in report["version_changes"]],
                "current_volume": report["current"]["volume"],
                "baseline_volume": report["baseline"]["volume"],
                "baseline_kind": report["baseline"]["kind"],
                "last_evaluated_at": _iso(row.last_evaluated_at) if row is not None else None,
                "last_alert": (dict(row.alert_state or {}).get("last_alert") if row is not None else None),
            }
        )
    items.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["name"].lower()))
    counts = Counter(item["severity"] for item in items)
    return {
        "window_days": window_days,
        "evaluated_at": moment.isoformat(),
        "counts": {name: int(counts.get(name, 0)) for name in SEVERITIES},
        "items": items,
        "method": METHOD,
    }
