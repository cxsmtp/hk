"""Answer checking: application profiles per AI system, the "check this answer" call, and check rates.

- GET/PUT/PATCH/DELETE /output-guardrails/profiles/{ai_system_id}: the application profile (owners and admins change it;
  every change is audit-logged without the texts).
- POST /output-guardrails/check: check one model answer (for wrappers and test harnesses that call models themselves).
- GET /output-guardrails/rates/{ai_system_id}: how often each check did not allow, per model / prompt / policy version.
- GET /output-guardrails/drift: the tenant's AI systems with answer-check traffic, those drifting or on watch first.
- GET /output-guardrails/drift/{ai_system_id}: metrics, baseline, per-check verdicts, version changes and daily series.
- GET/PUT/DELETE /output-guardrails/drift/{ai_system_id}/baseline: the pinned baseline (owners and admins pin and
  unpin; audit-logged). PATCH .../drift/{ai_system_id}/settings: red-team re-run on drift (default on).
- POST /output-guardrails/drift/{ai_system_id}/evaluate: evaluate now and alert on new drift (as the daily task does).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.ai_system import AISystem
from app.db.session import get_db
from app.services.output_guardrails import CHECK_IDS, ProfileError, output_check_rates, run_output_guardrails
from app.services.output_guardrails.service import ProfileNotFound, delete_profile, get_profile, save_profile
from app.services.output_guardrails import drift as drift_service
from app.services.output_guardrails.store import GROUP_BY_FIELDS

from app.services.gateway_app_key_service import bind_ids as bind_app_key_ids  # noqa: E402

router = APIRouter(prefix="/output-guardrails", tags=["output-guardrails"])

MAX_ANSWER_CHARS = 100_000
MAX_PASSAGE_CHARS = 50_000


class JudgeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: str = ""
    model: str = ""
    checks: list[str] = Field(default_factory=list)


class ProfileBody(BaseModel):
    """Fields left out keep their stored value (PATCH) or their default (PUT)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    intended_purpose: str | None = Field(default=None, max_length=8000)
    allowed_topics: list[str] | None = None
    excluded_topics: list[str] | None = None
    approved_sources: list[str] | None = None
    scope_message: str | None = Field(default=None, max_length=2000)
    insufficient_information_message: str | None = Field(default=None, max_length=2000)
    actions: dict[str, Literal["off", "flag", "redact", "block", "replace"]] | None = None
    groundedness_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    require_sources: bool | None = None
    sensitive_allowlist: list[str] | None = None
    judge: JudgeBody | None = None


class PassageBody(BaseModel):
    model_config = ConfigDict(extra="ignore")

    source_id: str = Field(default="", max_length=255)
    text: str = Field(max_length=MAX_PASSAGE_CHARS)
    approved: bool | None = None
    title: str = Field(default="", max_length=255)


class ToolOutputBody(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(default="", max_length=255)
    text: str = Field(max_length=MAX_PASSAGE_CHARS)


class CheckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # With an application key the AI system comes from the key (a value sent here must match it).
    ai_system_id: str = Field(default="", max_length=64)
    answer: str = Field(max_length=MAX_ANSWER_CHARS)
    prompt: str | None = Field(default=None, max_length=MAX_ANSWER_CHARS)
    passages: list[PassageBody] | None = Field(default=None, max_length=100)
    tool_outputs: list[ToolOutputBody | str] | None = Field(default=None, max_length=64)
    canary_tokens: list[str] | None = Field(default=None, max_length=32)
    model: str | None = Field(default=None, max_length=255)
    model_version: str | None = Field(default=None, max_length=255)
    prompt_version: str | None = Field(default=None, max_length=255)
    policy_version: str | None = Field(default=None, max_length=255)
    request_id: str | None = Field(default=None, max_length=255)
    # False for a trial run (the console's "Try an answer"): the result is returned but not recorded, so it never
    # counts toward rates or drift.
    record: bool = True


def _actor(ctx: TenantContext) -> tuple[str | None, str]:
    user = ctx.user
    return (user.id if user is not None else None), str(getattr(user, "email", "") or "")


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI system not found")


@router.get("/profiles/{ai_system_id}")
def read_profile(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The AI system's application profile; the defaults (``stored`` false) when none was saved."""
    try:
        return get_profile(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id)
    except ProfileNotFound:
        raise _not_found() from None


def _save(ai_system_id: str, body: ProfileBody, ctx: TenantContext, db: Session, *, replace: bool) -> dict[str, Any]:
    actor_id, actor_email = _actor(ctx)
    payload = body.model_dump(exclude_none=True)
    try:
        result = save_profile(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=ai_system_id,
            payload=payload,
            actor_user_id=actor_id,
            actor_email=actor_email,
            replace=replace,
        )
        db.commit()
        return result
    except ProfileNotFound:
        db.rollback()
        raise _not_found() from None
    except ProfileError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None


@router.put("/profiles/{ai_system_id}")
def replace_profile(
    ai_system_id: str,
    body: ProfileBody,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _save(ai_system_id, body, ctx, db, replace=True)


@router.patch("/profiles/{ai_system_id}")
def update_profile(
    ai_system_id: str,
    body: ProfileBody,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _save(ai_system_id, body, ctx, db, replace=False)


@router.delete("/profiles/{ai_system_id}")
def remove_profile(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor_id, _ = _actor(ctx)
    try:
        deleted = delete_profile(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, actor_user_id=actor_id)
        db.commit()
    except ProfileNotFound:
        db.rollback()
        raise _not_found() from None
    return {"ai_system_id": ai_system_id, "deleted": deleted}


@router.post("/check")
def check_answer(
    body: CheckBody,
    ctx: TenantContext = Depends(require_permission("gateway.operate")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Check one model answer against the AI system's profile (the defaults when none was saved) and return each
    check's result, the overall decision and the answer to show (redacted or replaced when a check says so)."""

    ai_system_id, bound_policy_version = bind_app_key_ids(ctx, ai_system_id=body.ai_system_id, policy_version_id=None)
    if not ai_system_id:
        raise HTTPException(status_code=422, detail="ai_system_id is required (or call with an application key).")
    exists = db.scalar(select(AISystem.id).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if exists is None:
        raise _not_found()
    request_id = body.request_id or str(uuid4())
    outcome = run_output_guardrails(
        db,
        tenant_id=ctx.tenant.id,
        ai_system_id=ai_system_id,
        answer=body.answer,
        prompt=body.prompt,
        passages=None if body.passages is None else [p.model_dump() for p in body.passages],
        tool_outputs=[t if isinstance(t, str) else t.model_dump() for t in (body.tool_outputs or [])],
        canary_tokens=body.canary_tokens,
        model=body.model,
        model_version=body.model_version,
        prompt_version=body.prompt_version,
        policy_version=body.policy_version or bound_policy_version or None,
        request_id=request_id,
        source="check_api",
        require_profile=False,
        record=body.record,
    )
    if outcome is None:  # pragma: no cover - require_profile=False always runs
        raise HTTPException(status_code=500, detail="Answer checking did not run")
    db.commit()
    return {"request_id": request_id, "ai_system_id": ai_system_id, **outcome.to_dict(), "recorded": outcome.recorded}


@router.get("/rates/{ai_system_id}")
def check_rates(
    ai_system_id: str,
    group_by: str = Query(default="model_version"),
    window_days: int = Query(default=30, ge=1, le=366),
    check_id: str | None = Query(default=None),
    ctx: TenantContext = Depends(require_permission("gateway.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if group_by not in GROUP_BY_FIELDS:
        raise HTTPException(status_code=422, detail=f"group_by must be one of: {', '.join(GROUP_BY_FIELDS)}")
    if check_id is not None and check_id not in CHECK_IDS:
        raise HTTPException(status_code=422, detail=f"check_id must be one of: {', '.join(CHECK_IDS)}")
    exists = db.scalar(select(AISystem.id).where(AISystem.id == ai_system_id, AISystem.tenant_id == ctx.tenant.id))
    if exists is None:
        raise _not_found()
    rows = output_check_rates(
        db,
        tenant_id=ctx.tenant.id,
        ai_system_id=ai_system_id,
        group_by=group_by,
        window=timedelta(days=window_days),
        check_id=check_id,
    )
    return {"ai_system_id": ai_system_id, "group_by": group_by, "window_days": window_days, "rates": rows}


# ---------------------------------------------------------------------------------------------------------------------
# Drift
# ---------------------------------------------------------------------------------------------------------------------


class BaselineBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["window", "version"]
    start: datetime | None = None
    end: datetime | None = None
    field: Literal["model", "model_version", "prompt_version", "policy_version"] | None = None
    value: str | None = Field(default=None, max_length=255)
    note: str = Field(default="", max_length=2000)


class DriftSettingsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rerun_redteam_on_drift: bool


def _drift_call(db: Session, action):
    try:
        return action()
    except drift_service.DriftNotFound:
        db.rollback()
        raise _not_found() from None
    except drift_service.DriftError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None


@router.get("/drift")
def drift_overview(
    window_days: int = Query(default=drift_service.DEFAULT_WINDOW_DAYS, ge=1, le=drift_service.MAX_WINDOW_DAYS),
    ctx: TenantContext = Depends(require_permission("gateway.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return drift_service.tenant_overview(db, tenant_id=ctx.tenant.id, window_days=window_days)


@router.get("/drift/{ai_system_id}")
def drift_report(
    ai_system_id: str,
    window_days: int = Query(default=drift_service.DEFAULT_WINDOW_DAYS, ge=1, le=drift_service.MAX_WINDOW_DAYS),
    include_redteam: bool = Query(default=False),
    ctx: TenantContext = Depends(require_permission("gateway.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    excluded = () if include_redteam else drift_service.DEFAULT_EXCLUDED_SOURCES
    return _drift_call(
        db,
        lambda: drift_service.evaluate_drift(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, window_days=window_days, excluded_sources=excluded),
    )


@router.get("/drift/{ai_system_id}/baseline")
def drift_baseline(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _drift_call(db, lambda: drift_service.get_baseline(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id))


@router.put("/drift/{ai_system_id}/baseline")
def pin_drift_baseline(
    ai_system_id: str,
    body: BaselineBody,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor_id, actor_email = _actor(ctx)
    result = _drift_call(
        db,
        lambda: drift_service.pin_baseline(
            db,
            tenant_id=ctx.tenant.id,
            ai_system_id=ai_system_id,
            kind=body.kind,
            start=body.start,
            end=body.end,
            field=body.field or "",
            value=body.value or "",
            note=body.note,
            actor_user_id=actor_id,
            actor_email=actor_email,
        ),
    )
    db.commit()
    return result


@router.delete("/drift/{ai_system_id}/baseline")
def unpin_drift_baseline(
    ai_system_id: str,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor_id, _ = _actor(ctx)
    result = _drift_call(db, lambda: drift_service.unpin_baseline(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, actor_user_id=actor_id))
    db.commit()
    return result


@router.patch("/drift/{ai_system_id}/settings")
def update_drift_settings(
    ai_system_id: str,
    body: DriftSettingsBody,
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    actor_id, _ = _actor(ctx)
    result = _drift_call(
        db,
        lambda: drift_service.update_settings(
            db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, rerun_redteam_on_drift=body.rerun_redteam_on_drift, actor_user_id=actor_id
        ),
    )
    db.commit()
    return result


@router.post("/drift/{ai_system_id}/evaluate")
def evaluate_drift_now(
    ai_system_id: str,
    window_days: int = Query(default=drift_service.DEFAULT_WINDOW_DAYS, ge=1, le=drift_service.MAX_WINDOW_DAYS),
    ctx: TenantContext = Depends(require_permission("gateway.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """What the daily task does, for one AI system now: evaluate, and alert (deduplicated) on new drift."""
    actor_id, _ = _actor(ctx)
    result = _drift_call(
        db,
        lambda: drift_service.evaluate_and_alert(db, tenant_id=ctx.tenant.id, ai_system_id=ai_system_id, window_days=window_days, actor_user_id=actor_id),
    )
    db.commit()
    return result
