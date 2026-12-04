"""Answer-check results over time: one row per check per answer (no text), and rates per version for drift."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.output_guardrails import OutputCheckResult
from app.services.output_guardrails.types import CHECK_IDS, DECISIONS, CheckResult

GROUP_BY_FIELDS = ("model_version", "prompt_version", "policy_version", "model", "profile_revision", "source", "day")
MAX_RATE_ROWS = 200_000


def _short(value: Any, limit: int = 255) -> str:
    return str(value or "")[:limit]


def record_results(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    results: list[CheckResult],
    model: str | None = None,
    model_version: str | None = None,
    prompt_version: str | None = None,
    policy_version: str | None = None,
    request_id: str | None = None,
    event_id: str | None = None,
    source: str = "api",
    profile_revision: int = 0,
    now: datetime | None = None,
) -> int:
    """One row per check that ran (checks turned off or not applicable are not rates and are not stored)."""

    created_at = now or datetime.now(timezone.utc)
    count = 0
    for result in results:
        if not result.applicable:
            continue
        db.add(
            OutputCheckResult(
                tenant_id=tenant_id,
                ai_system_id=ai_system_id,
                check_id=result.check_id,
                decision=result.decision,
                score=round(float(max(0.0, min(1.0, result.score))), 4),
                method=result.method,
                source=_short(source, 32),
                model=_short(model),
                model_version=_short(model_version or model),
                prompt_version=_short(prompt_version),
                policy_version=_short(policy_version),
                profile_revision=int(profile_revision or 0),
                request_id=_short(request_id),
                event_id=_short(event_id, 64),
                reason_codes=[_short(reason, 80) for reason in result.reasons[:12]],
                created_at=created_at,
            )
        )
        count += 1
    if count:
        db.flush()
    return count


def output_check_rates(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    group_by: str = "model_version",
    window: timedelta = timedelta(days=30),
    check_id: str | None = None,
    until: datetime | None = None,
) -> list[dict[str, Any]]:
    """Per (group, check): how many answers were checked, how many each decision got, the share not allowed and the
    mean score, over ``window`` up to ``until`` (now). ``group_by`` is a version field, ``model``, ``source``,
    ``profile_revision`` or ``day``. The basis for the later drift step: compare a group's rates with another's."""

    if group_by not in GROUP_BY_FIELDS:
        raise ValueError(f"group_by must be one of: {', '.join(GROUP_BY_FIELDS)}")
    if check_id is not None and check_id not in CHECK_IDS:
        raise ValueError(f"check_id must be one of: {', '.join(CHECK_IDS)}")
    end = until or datetime.now(timezone.utc)
    start = end - window
    query = select(OutputCheckResult).where(
        OutputCheckResult.tenant_id == tenant_id,
        OutputCheckResult.ai_system_id == ai_system_id,
        OutputCheckResult.created_at >= start,
        OutputCheckResult.created_at <= end,
    )
    if check_id is not None:
        query = query.where(OutputCheckResult.check_id == check_id)
    buckets: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "decisions": {d: 0 for d in DECISIONS}, "score_sum": 0.0, "judge": 0, "first": None, "last": None}
    )
    for row in db.scalars(query.order_by(OutputCheckResult.created_at).limit(MAX_RATE_ROWS)):
        if group_by == "day":
            group = row.created_at.date().isoformat() if row.created_at else ""
        else:
            group = str(getattr(row, group_by) or "")
        bucket = buckets[(group, row.check_id)]
        bucket["total"] += 1
        bucket["decisions"][row.decision] = bucket["decisions"].get(row.decision, 0) + 1
        bucket["score_sum"] += float(row.score or 0.0)
        bucket["judge"] += 1 if row.method == "judge" else 0
        stamp = row.created_at.isoformat() if row.created_at else None
        bucket["first"] = bucket["first"] or stamp
        bucket["last"] = stamp
    out: list[dict[str, Any]] = []
    for (group, check), bucket in sorted(buckets.items()):
        total = bucket["total"]
        not_allowed = total - bucket["decisions"].get("allow", 0)
        out.append(
            {
                "group_by": group_by,
                "group": group,
                "check_id": check,
                "total": total,
                "decisions": bucket["decisions"],
                "not_allowed": not_allowed,
                "rate": round(not_allowed / total, 4) if total else 0.0,
                "mean_score": round(bucket["score_sum"] / total, 4) if total else 0.0,
                "judge_share": round(bucket["judge"] / total, 4) if total else 0.0,
                "first_seen": bucket["first"],
                "last_seen": bucket["last"],
            }
        )
    return out
