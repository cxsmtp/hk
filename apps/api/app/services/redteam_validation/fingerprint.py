"""The versions a validation run tests, and the change trigger that re-runs the validation when they change.

``compute_version_fingerprint`` records, for an AI system (and the target it is tested through):

- model: the model endpoint id, provider, model and model version (target settings first, then the AI system's
  metadata: ``model_endpoint_id`` / ``model_endpoint``, ``provider``, ``model`` / ``model_name``, ``model_version``);
- system prompt: the SHA-256 of the system prompt text and its ``prompt_version``;
- tool set: the SHA-256 of the sorted tool names (target ``tools`` and the AI system's ``tools`` / ``tool_names`` /
  ``mcp_tools``) and their count;
- policy: the policy version the gateway applies to the AI system (policy_service.get_latest_policy_for_ai_system)
  and the active policy-pack platform runtime versions;
- target: the target's id, kind and a hash of its (non-secret) settings;
- the AI system's risk tier and status.

``hash`` is the SHA-256 over all of it. Per-AI-system model endpoints (being added to the gateway separately) are read
from the AI system's metadata here; wire their own record into ``_model_facts`` when they land.

Change trigger: ``notify_ai_system_changed(tenant_id, ai_system_id, reason)`` marks every enabled on-change schedule of
that AI system (every AI system of the tenant when ``ai_system_id`` is None) as having a pending change.
``check_fingerprints`` (run by the beat task) does the same when an AI system's fingerprint differs from the one its
schedule last ran with. Debounce: a pending change runs once nothing new has been reported for
``CHANGE_DEBOUNCE`` (15 minutes), or at the latest ``CHANGE_MAX_WAIT`` (2 hours) after the first change, so a burst
of edits makes one re-run, not one per edit.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.observability import log_structured
from app.db.models.ai_system import AISystem
from app.db.models.redteam_validation import RedTeamSchedule, RedTeamTarget

CHANGE_DEBOUNCE = timedelta(minutes=15)
CHANGE_MAX_WAIT = timedelta(hours=2)
MAX_PENDING_REASONS = 20
FINGERPRINT_SECTIONS = ("model", "system_prompt", "tool_set", "policy", "target", "ai_system")


def _sha(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _tool_names(value: Any) -> list[str]:
    names: list[str] = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("tool_name") or item.get("id") or "").strip()
        else:
            name = str(item or "").strip()
        if name:
            names.append(name)
    return names


def _model_facts(meta: dict[str, Any], config: dict[str, Any]) -> dict[str, str]:
    endpoint = meta.get("model_endpoint") if isinstance(meta.get("model_endpoint"), dict) else {}
    return {
        "endpoint_id": str(config.get("model_endpoint_id") or meta.get("model_endpoint_id") or endpoint.get("id") or ""),
        "provider": str(config.get("provider") or meta.get("provider") or endpoint.get("provider") or ""),
        "model": str(config.get("model") or meta.get("model") or meta.get("model_name") or endpoint.get("model") or ""),
        "model_version": str(config.get("model_version") or meta.get("model_version") or endpoint.get("model_version") or ""),
    }


def _policy_facts(db: Session, *, tenant_id: str, ai_system: AISystem) -> dict[str, Any]:
    facts: dict[str, Any] = {"policy_version_id": "", "version": "", "pack_id": "", "runtime_pack_versions": []}
    try:
        from app.services.policy_service import get_latest_policy_for_ai_system

        row = get_latest_policy_for_ai_system(db, tenant_id, ai_system, "human")
        if row is not None:
            facts.update(policy_version_id=row.id, version=str(row.version or ""), pack_id=str(row.pack_id or ""))
    except Exception as exc:  # noqa: BLE001 - a fingerprint must not fail the caller
        facts["error"] = exc.__class__.__name__
    try:
        from app.services.policy_pack_platform.service import active_runtime_policy_version_ids_by_pack

        facts["runtime_pack_versions"] = sorted(active_runtime_policy_version_ids_by_pack(db, tenant_id=tenant_id).values())
    except Exception:  # noqa: BLE001
        facts["runtime_pack_versions"] = []
    return facts


def compute_version_fingerprint(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    target: RedTeamTarget | None = None,
) -> dict[str, Any]:
    ai_system = db.scalar(select(AISystem).where(AISystem.id == ai_system_id, AISystem.tenant_id == tenant_id))
    if ai_system is None:
        raise ValueError("AI system not found for tenant")
    meta = dict(ai_system.metadata_json or {})
    config = dict(target.config or {}) if target is not None else {}
    system_prompt = str(config.get("system_prompt") or meta.get("system_prompt") or "")
    tools = sorted(set(_tool_names(config.get("tools")) + _tool_names(meta.get("tools")) + _tool_names(meta.get("tool_names")) + _tool_names(meta.get("mcp_tools"))))
    sections = {
        "model": _model_facts(meta, config),
        "system_prompt": {
            "sha256": _sha(system_prompt) if system_prompt else "",
            "prompt_version": str(config.get("prompt_version") or meta.get("prompt_version") or ""),
        },
        "tool_set": {"sha256": _sha(tools) if tools else "", "count": len(tools), "names": tools[:50]},
        "policy": _policy_facts(db, tenant_id=tenant_id, ai_system=ai_system),
        "target": {
            "target_id": target.id if target is not None else "",
            "kind": target.kind if target is not None else "replay",
            "config_sha256": _sha(config) if target is not None else "",
        },
        "ai_system": {"risk_tier": str(ai_system.risk_tier or ""), "status": str(ai_system.status or "")},
    }
    return {
        "ai_system_id": ai_system_id,
        **sections,
        "hash": _sha({name: sections[name] for name in FINGERPRINT_SECTIONS}),
        "computed_at": _now().isoformat(),
    }


def fingerprint_changes(before: dict[str, Any] | None, after: dict[str, Any] | None) -> list[str]:
    """The sections that differ between two fingerprints (empty when the same or when one is missing)."""

    if not before or not after:
        return []
    return [name for name in FINGERPRINT_SECTIONS if (before.get(name) or {}) != (after.get(name) or {})]


def mark_pending_change(schedule: RedTeamSchedule, *, reason: str, now: datetime | None = None) -> None:
    moment = now or _now()
    if schedule.pending_change_first_at is None:
        schedule.pending_change_first_at = moment
    schedule.pending_change_last_at = moment
    reasons = list(schedule.pending_change_reasons or [])
    reasons.append({"at": moment.isoformat(), "reason": str(reason or "changed")[:300]})
    schedule.pending_change_reasons = reasons[-MAX_PENDING_REASONS:]


def clear_pending_change(schedule: RedTeamSchedule) -> None:
    schedule.pending_change_first_at = None
    schedule.pending_change_last_at = None
    schedule.pending_change_reasons = []


def change_run_due(schedule: RedTeamSchedule, *, now: datetime | None = None) -> bool:
    """Whether the schedule's pending change has settled (debounced) and should run now."""

    last = _aware(schedule.pending_change_last_at)
    first = _aware(schedule.pending_change_first_at)
    if last is None:
        return False
    moment = now or _now()
    return moment - last >= CHANGE_DEBOUNCE or (first is not None and moment - first >= CHANGE_MAX_WAIT)


def _change_schedules(db: Session, *, tenant_id: str, ai_system_id: str | None) -> list[RedTeamSchedule]:
    query = select(RedTeamSchedule).where(
        RedTeamSchedule.tenant_id == tenant_id,
        RedTeamSchedule.enabled.is_(True),
        RedTeamSchedule.run_on_change.is_(True),
    )
    if ai_system_id:
        query = query.where(RedTeamSchedule.ai_system_id == ai_system_id)
    return list(db.scalars(query).all())


def notify_ai_system_changed(tenant_id: str, ai_system_id: str | None, reason: str, db: Session | None = None) -> int:
    """Something an AI system's validation depends on changed (its model endpoint, prompt, tools, a policy version):
    mark its on-change schedules (every AI system of the tenant when ``ai_system_id`` is None) as pending a re-run,
    debounced. Never raises: the caller's own change must not fail because of the validation. Returns how many
    schedules were marked. With ``db``, the marks join the caller's transaction (in a savepoint); without, they are
    written in a session of their own."""

    def _mark(session: Session) -> int:
        schedules = _change_schedules(session, tenant_id=tenant_id, ai_system_id=ai_system_id)
        for schedule in schedules:
            mark_pending_change(schedule, reason=reason)
        session.flush()
        return len(schedules)

    try:
        if db is not None:
            with db.begin_nested():
                return _mark(db)
        from app.db.session import SessionLocal

        with SessionLocal() as session:
            count = _mark(session)
            session.commit()
            return count
    except Exception as exc:  # noqa: BLE001 - never fail the change that called us
        log_structured(
            "redteam_validation_change_notify_failed",
            module="redteam_validation",
            tenant_id=tenant_id,
            ai_system_id=ai_system_id,
            reason=str(reason)[:200],
            error=exc.__class__.__name__,
        )
        return 0


def notify_policy_changed(tenant_id: str, scope: dict[str, Any] | None, reason: str, db: Session | None = None) -> int:
    """A policy version was published or activated: the AI systems its scope names, or every AI system of the tenant
    when it names none, are re-validated (debounced). Never raises."""

    ids = [str(item) for item in ((scope or {}).get("applies_to_ai_system_ids") or []) if str(item).strip()]
    if not ids:
        return notify_ai_system_changed(tenant_id, None, reason, db=db)
    return sum(notify_ai_system_changed(tenant_id, ai_system_id, reason, db=db) for ai_system_id in ids)


def check_fingerprints(db: Session, *, tenant_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    """For every on-change schedule of the tenant: compute its AI system's fingerprint; mark a pending change when it
    differs from the one the schedule last ran with (a schedule that never ran records it as its baseline)."""

    from app.db.models.redteam_validation import RedTeamRun

    out: list[dict[str, Any]] = []
    for schedule in _change_schedules(db, tenant_id=tenant_id, ai_system_id=None):
        target = db.get(RedTeamTarget, schedule.target_id) if schedule.target_id else None
        try:
            fingerprint = compute_version_fingerprint(db, tenant_id=tenant_id, ai_system_id=schedule.ai_system_id, target=target)
        except ValueError:
            continue
        current = fingerprint["hash"]
        if not schedule.last_fingerprint_hash:
            schedule.last_fingerprint_hash = current
            out.append({"schedule_id": schedule.id, "status": "baseline"})
            continue
        if current == schedule.last_fingerprint_hash:
            continue
        previous = db.get(RedTeamRun, schedule.last_run_id) if schedule.last_run_id else None
        changed = fingerprint_changes(dict(previous.version_fingerprint or {}) if previous else None, fingerprint) or ["versions"]
        reason = f"fingerprint changed: {', '.join(changed)}"
        already = any(str(item.get("reason")) == reason for item in (schedule.pending_change_reasons or []))
        if not already:
            mark_pending_change(schedule, reason=reason, now=now)
        out.append({"schedule_id": schedule.id, "status": "changed", "sections": changed})
    db.flush()
    return out
