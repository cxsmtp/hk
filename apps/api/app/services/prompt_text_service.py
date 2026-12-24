"""Prompt text: what Hawk AI keeps of the prompts it sees (Settings → Prompt text, HK-00.03.73).

By default an organisation keeps no prompt text: a prompt keeps its redacted form (secrets, keys, emails, phone and
card numbers masked, at most 400 characters) with its SHA-256 and length, a very sensitive one its hash and length only (app/services/activity_audit_service.py ``_resolve_prompt_storage_mode``). An Owner or
admin can choose to keep the full text for a number of days, for investigations (the audited reveal of
app/services/user_visibility_service.py); it is encrypted at rest (prompt_payloads.raw_prompt, EncryptedPromptText) and
removed when its days are up (``purge_expired_prompt_text``, every hour). Text kept before 0.3.73, when every prompt
with no finding was kept in full, stays until an administrator purges it here: nothing is deleted without being asked.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select, update
from sqlalchemy.orm import Session

from app.db.models.activity_audit import AIAction, PromptPayload
from app.db.models.tenant import Tenant

MAX_RETENTION_DAYS = 3_650
DEFAULT_RETENTION_DAYS = 30


class PromptTextError(ValueError):
    pass


def _tenant(db: Session, tenant_id: str) -> Tenant:
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise PromptTextError("Organisation not found.")
    return tenant


def _tenant_payloads(tenant_id: str):
    return select(AIAction.action_id).where(AIAction.tenant_id == tenant_id)


def view(db: Session, tenant_id: str) -> dict[str, Any]:
    tenant = _tenant(db, tenant_id)
    keep = bool(tenant.user_visibility_full_content_reveal_enabled) and int(tenant.user_visibility_prompt_retention_days or 0) >= 1
    days = int(tenant.user_visibility_prompt_retention_days or 0) if keep else 0
    row = db.execute(
        select(
            func.count(PromptPayload.action_id),
            func.sum(case((PromptPayload.raw_prompt.is_not(None), 1), else_=0)),
            func.sum(case((PromptPayload.storage_mode == "hashed_only", 1), else_=0)),
            func.sum(case((PromptPayload.storage_mode == "redacted", 1), else_=0)),
            func.min(case((PromptPayload.raw_prompt.is_not(None), PromptPayload.created_at), else_=None)),
        ).where(PromptPayload.action_id.in_(_tenant_payloads(tenant_id)))
    ).one()
    total, with_text, hashed, redacted, oldest = row
    return {
        "keepPromptText": keep,
        "retentionDays": days,
        "defaultRetentionDays": DEFAULT_RETENTION_DAYS,
        "counts": {
            "total": int(total or 0),
            "withText": int(with_text or 0),
            "hashOnly": int(hashed or 0),
            "redacted": int(redacted or 0),
        },
        "oldestTextAt": oldest.isoformat() if isinstance(oldest, datetime) else None,
    }


def update_setting(db: Session, tenant_id: str, *, keep_prompt_text: bool, retention_days: int | None) -> dict[str, Any]:
    tenant = _tenant(db, tenant_id)
    days = int(retention_days if retention_days is not None else DEFAULT_RETENTION_DAYS)
    if keep_prompt_text and not 1 <= days <= MAX_RETENTION_DAYS:
        raise PromptTextError(f"Keep prompt text for 1 to {MAX_RETENTION_DAYS} days.")
    tenant.user_visibility_full_content_reveal_enabled = bool(keep_prompt_text)
    tenant.user_visibility_prompt_retention_days = days if keep_prompt_text else 0
    db.flush()
    return view(db, tenant_id)


def purge_prompt_text(db: Session, tenant_id: str, *, older_than: datetime | None = None) -> int:
    """Remove the kept text of this organisation's prompts (all, or those kept before ``older_than``): the hash,
    length and redacted form stay. Returns how many prompts lost their text."""

    conditions = [PromptPayload.action_id.in_(_tenant_payloads(tenant_id)), PromptPayload.raw_prompt.is_not(None)]
    if older_than is not None:
        conditions.append(PromptPayload.created_at < older_than)
    result = db.execute(
        update(PromptPayload)
        .where(*conditions)
        .values(raw_prompt=None, storage_mode=case((PromptPayload.storage_mode == "full", "redacted"), else_=PromptPayload.storage_mode))
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)


def purge_expired_prompt_text(db: Session, *, now: datetime | None = None) -> dict[str, int]:
    """Every organisation that keeps prompt text: the text older than its retention period goes. The text kept before
    0.3.73 by an organisation that keeps none is left for an administrator to purge (Settings → Prompt text)."""

    moment = now or datetime.now(timezone.utc)
    purged: dict[str, int] = {}
    tenants = db.scalars(
        select(Tenant).where(Tenant.user_visibility_full_content_reveal_enabled.is_(True), Tenant.user_visibility_prompt_retention_days >= 1)
    ).all()
    for tenant in tenants:
        count = purge_prompt_text(db, tenant.id, older_than=moment - timedelta(days=int(tenant.user_visibility_prompt_retention_days)))
        if count:
            purged[tenant.id] = count
    return purged
