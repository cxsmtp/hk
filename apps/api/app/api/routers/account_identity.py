"""Personal vs corporate AI accounts: tenant policy, what the extension saw, and gateway header configuration."""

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
from app.services.account_identity_service import (
    ACCOUNT_APPS,
    DETECTION_COVERAGE,
    AccountPolicyError,
    get_account_policy,
    list_account_observations,
    network_enforcement_config,
    update_account_policy,
)


router = APIRouter(prefix="/account-identity", tags=["account-identity"])


class NetworkEnforcementBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    microsoft_allowed_tenants: list[str] = Field(default_factory=list, max_length=50)
    microsoft_tenant_id: str = Field(default="", max_length=64)
    microsoft_trv2_policy_id: str = Field(default="", max_length=64)
    microsoft_block_consumer_accounts: bool = False
    google_allowed_domains: list[str] = Field(default_factory=list, max_length=50)
    google_allow_consumer_accounts: bool = False


class AccountPolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection_enabled: bool = True
    corporate_domains: list[str] = Field(default_factory=list, max_length=50)
    allowed_workspace_ids: dict[str, list[str]] = Field(default_factory=dict)
    personal_account_actions: dict[str, Literal["allow", "warn", "block"]] = Field(default_factory=dict)
    corporate_account_hints: dict[str, str] = Field(default_factory=dict)
    unknown_account_action: Literal["allow", "warn"] = "allow"
    network_enforcement: NetworkEnforcementBody = Field(default_factory=NetworkEnforcementBody)


def _policy_response(policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "policy": policy,
        "apps": [{"id": app, "label": label} for app, label in ACCOUNT_APPS.items()],
        "detection_coverage": DETECTION_COVERAGE,
        "network": network_enforcement_config(policy),
    }


@router.get("/policy")
def read_account_policy(
    ctx: TenantContext = Depends(require_permission("policies.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _policy_response(get_account_policy(db, tenant_id=ctx.tenant.id))


@router.put("/policy")
def write_account_policy(
    body: AccountPolicyBody,
    ctx: TenantContext = Depends(require_permission("policies.manage")),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        policy = update_account_policy(
            db,
            tenant_id=ctx.tenant.id,
            payload=body.model_dump(),
            actor_user_id=current_user.id,
            actor_email=str(getattr(current_user, "email", "") or ""),
        )
        db.commit()
    except AccountPolicyError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    return _policy_response(policy)


@router.get("/observations")
def read_account_observations(
    classification: Literal["corporate", "personal", "unknown"] | None = Query(default=None),
    app: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=500, ge=1, le=2000),
    ctx: TenantContext = Depends(require_permission("discovery.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if app and app not in ACCOUNT_APPS:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="unknown app")
    return list_account_observations(db, tenant_id=ctx.tenant.id, classification=classification, app=app, limit=limit)


@router.get("/network-config")
def read_network_config(
    ctx: TenantContext = Depends(require_permission("policies.view")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return network_enforcement_config(get_account_policy(db, tenant_id=ctx.tenant.id))
