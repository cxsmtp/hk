"""Application profiles per AI system: load, save, delete (audit-logged)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.ai_system import AISystem
from app.db.models.output_guardrails import OutputGuardrailProfile
from app.services.audit_service import write_audit_log
from app.services.output_guardrails.profile import (
    DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE,
    DEFAULT_SCOPE_MESSAGE,
    JudgeSettings,
    Profile,
    ProfileError,
    profile_from_payload,
    validate_actions,
)
from app.services.output_guardrails.types import CHECK_IDS


class ProfileNotFound(LookupError):
    pass


def _row(db: Session, tenant_id: str, ai_system_id: str) -> OutputGuardrailProfile | None:
    return db.scalar(
        select(OutputGuardrailProfile).where(
            OutputGuardrailProfile.tenant_id == tenant_id,
            OutputGuardrailProfile.ai_system_id == ai_system_id,
        )
    )


def _from_row(row: OutputGuardrailProfile) -> Profile:
    judge = dict(row.judge or {})
    try:
        actions = validate_actions(dict(row.actions or {}))
    except ProfileError:
        actions = validate_actions({})
    return Profile(
        ai_system_id=row.ai_system_id,
        enabled=bool(row.enabled),
        intended_purpose=row.intended_purpose or "",
        allowed_topics=[str(t) for t in (row.allowed_topics or [])],
        excluded_topics=[str(t) for t in (row.excluded_topics or [])],
        approved_sources=[str(s) for s in (row.approved_sources or [])],
        scope_message=row.scope_message or DEFAULT_SCOPE_MESSAGE,
        insufficient_information_message=row.insufficient_information_message or DEFAULT_INSUFFICIENT_INFORMATION_MESSAGE,
        actions=actions,
        groundedness_threshold=float(row.groundedness_threshold if row.groundedness_threshold is not None else 0.6),
        require_sources=bool(row.require_sources),
        sensitive_allowlist=[str(s) for s in (row.sensitive_allowlist or [])],
        judge=JudgeSettings(
            enabled=bool(judge.get("enabled")),
            provider=str(judge.get("provider") or ""),
            model=str(judge.get("model") or ""),
            checks=tuple(str(c) for c in (judge.get("checks") or [])),
        ),
        revision=int(row.revision or 1),
        stored=True,
    )


def load_profile(db: Session, *, tenant_id: str, ai_system_id: str) -> Profile:
    """The AI system's profile, or the defaults (``stored`` False) when none was saved."""
    row = _row(db, tenant_id, ai_system_id)
    if row is None:
        return Profile(ai_system_id=ai_system_id)
    return _from_row(row)


def _require_ai_system(db: Session, *, tenant_id: str, ai_system_id: str) -> None:
    exists = db.scalar(select(AISystem.id).where(AISystem.id == ai_system_id, AISystem.tenant_id == tenant_id))
    if exists is None:
        raise ProfileNotFound("AI system not found")


def get_profile(db: Session, *, tenant_id: str, ai_system_id: str) -> dict[str, Any]:
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    return load_profile(db, tenant_id=tenant_id, ai_system_id=ai_system_id).to_dict()


def save_profile(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str,
    payload: dict[str, Any],
    actor_user_id: str | None,
    actor_email: str,
    replace: bool = False,
) -> dict[str, Any]:
    """Create or change the profile. ``replace`` (PUT) starts from the defaults; otherwise (PATCH) from what is stored."""

    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    current = load_profile(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    base = Profile(ai_system_id=ai_system_id, revision=current.revision, stored=current.stored) if replace else current
    updated = profile_from_payload(payload, base=base)
    before = current.to_dict()
    after = updated.to_dict()
    changed = sorted(key for key in after if key not in {"revision", "stored"} and before.get(key) != after.get(key))
    row = _row(db, tenant_id, ai_system_id)
    created = row is None
    if row is None:
        row = OutputGuardrailProfile(tenant_id=tenant_id, ai_system_id=ai_system_id, revision=0)
        db.add(row)
    if created or changed:
        row.revision = int(row.revision or 0) + 1
    row.enabled = updated.enabled
    row.intended_purpose = updated.intended_purpose
    row.allowed_topics = list(updated.allowed_topics)
    row.excluded_topics = list(updated.excluded_topics)
    row.approved_sources = list(updated.approved_sources)
    row.scope_message = updated.scope_message
    row.insufficient_information_message = updated.insufficient_information_message
    row.actions = {check_id: updated.action(check_id) for check_id in CHECK_IDS}
    row.groundedness_threshold = updated.groundedness_threshold
    row.require_sources = updated.require_sources
    row.sensitive_allowlist = list(updated.sensitive_allowlist)
    row.judge = updated.judge.to_dict()
    row.updated_by_email = str(actor_email or "")[:320]
    row.updated_at = datetime.now(timezone.utc)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="output_guardrails.profile_created" if created else "output_guardrails.profile_updated",
        resource_type="ai_system",
        resource_id=ai_system_id,
        payload={
            # What changed and the settings that decide enforcement; never the purpose or message texts.
            "changed": changed,
            "revision": int(row.revision),
            "enabled": updated.enabled,
            "actions": dict(row.actions),
            "groundedness_threshold": updated.groundedness_threshold,
            "judge_enabled": updated.judge.enabled,
            "judge_provider": updated.judge.provider,
            "allowed_topic_count": len(updated.allowed_topics),
            "excluded_topic_count": len(updated.excluded_topics),
            "approved_source_count": len(updated.approved_sources),
        },
    )
    db.flush()
    return _from_row(row).to_dict()


def delete_profile(db: Session, *, tenant_id: str, ai_system_id: str, actor_user_id: str | None) -> bool:
    _require_ai_system(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    row = _row(db, tenant_id, ai_system_id)
    if row is None:
        return False
    revision = int(row.revision or 0)
    db.delete(row)
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="output_guardrails.profile_deleted",
        resource_type="ai_system",
        resource_id=ai_system_id,
        payload={"revision": revision},
    )
    db.flush()
    return True
