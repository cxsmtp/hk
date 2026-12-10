"""AI connector connections policy (app/services/ai_connector_policy_service.py): allow / warn / block, per data source
and AI app, for an employee connecting a company data source (Google Drive, Gmail, OneDrive / SharePoint, ...) to an AI
assistant in the browser; and the connect attempts the browser extension reported."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.user import User
from app.db.session import get_db
from app.services.ai_connector_policy_service import AIConnectorPolicyError, list_attempts, policy_view, update_policy

router = APIRouter(prefix="/ai-connector-policy", tags=["ai-connector-policy"])

Action = Literal["allow", "warn", "block"]


class AIConnectorPolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    default_action: Action = "warn"
    source_actions: dict[str, Action] = Field(default_factory=dict)
    app_actions: dict[str, dict[str, Action]] = Field(default_factory=dict)


@router.get("")
def read_ai_connector_policy(
    ctx: TenantContext = Depends(require_permission("policies.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return policy_view(db, tenant_id=ctx.tenant.id)


@router.put("")
def write_ai_connector_policy(
    body: AIConnectorPolicyBody,
    ctx: TenantContext = Depends(require_permission("policies.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        update_policy(
            db,
            tenant_id=ctx.tenant.id,
            payload=body.model_dump(),
            actor_user_id=current_user.id,
            actor_email=str(getattr(current_user, "email", "") or ""),
        )
        db.commit()
    except AIConnectorPolicyError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    return policy_view(db, tenant_id=ctx.tenant.id)


@router.get("/attempts")
def read_ai_connector_attempts(
    limit: int = Query(default=200, ge=1, le=1000),
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return {"attempts": list_attempts(db, tenant_id=ctx.tenant.id, limit=limit)}
