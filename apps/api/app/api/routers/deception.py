"""Hawk AI Deceive (HK-00.03.82, app/services/deception_service.py). Licensed as its own module ("deceive",
app/core/module_gate.py): every route here answers 403 module_not_licensed without it.

Security team (deception.view to read, deception.manage to change; a provider operator in a delegated session reads
only, app/core/tenant.py DELEGATION_REFUSED):

- GET  /deception/summary, /deception/decoys, /deception/decoys/{decoy_id}, /deception/hits, /deception/allowlist
- POST /deception/decoys (a credential's whole value is in the answer, once), PATCH /deception/decoys/{decoy_id}
- POST /deception/decoys/{decoy_id}/retire, /rotate, /placements
- POST /deception/allowlist, DELETE /deception/allowlist/{entry_id}

Containment (HK-00.03.84), on Hawk AI's own systems, only after an administrator approves it:

- GET  /deception/containment, /deception/hits/{hit_id}/containment-options, /deception/settings
- POST /deception/hits/{hit_id}/containment {action, reason}
- POST /deception/containment/{action_id}/approve, /deception/containment/{action_id}/reject {reason}
- PUT  /deception/settings {allowSelfApproval}

The MCP proxy (gateway.operate, or an application key with the "mcp" scope):

- POST /deception/mcp/decoys: the decoy tools to add for an MCP server.
- POST /deception/mcp/hits: an agent called one (never its arguments: a digest and their key names).
- POST /deception/mcp/canaries: canary-shaped values the proxy saw in a tool call, as SHA-256 only (HK-00.03.85).
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.session import get_db
from app.services import deception_service
from app.services.deception_service import DeceptionRefusal

router = APIRouter(prefix="/deception", tags=["deception"])
NO_STORE = {"Cache-Control": "no-store"}

Viewer = Annotated[TenantContext, Depends(require_permission("deception.view"))]
Manager = Annotated[TenantContext, Depends(require_permission("deception.manage"))]
Proxy = Annotated[TenantContext, Depends(require_permission("gateway.operate"))]


def _ok(content: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(content=content, status_code=status_code, headers=NO_STORE)


def _refused(refusal: DeceptionRefusal) -> JSONResponse:
    return JSONResponse(content={"error": refusal.message, "detail": refusal.message}, status_code=refusal.status_code, headers=NO_STORE)


def _body(body: dict[str, Any] | None) -> dict[str, Any]:
    return body if isinstance(body, dict) else {}


def _user_id(ctx: TenantContext) -> str | None:
    return getattr(ctx.user, "id", None)


def _change(db: Session, action):
    try:
        result = action()
        db.commit()
        return result, None
    except DeceptionRefusal as refusal:
        db.rollback()
        return None, _refused(refusal)


# ---- Reading -----------------------------------------------------------------------------------------------------------


@router.get("/summary")
def get_summary(ctx: Viewer, db: Session = Depends(get_db)):
    return _ok(deception_service.summary(db, tenant_id=ctx.tenant.id))


@router.get("/decoys")
def get_decoys(ctx: Viewer, include_retired: bool = Query(default=False), db: Session = Depends(get_db)):
    return _ok({"decoys": deception_service.list_decoys(db, tenant_id=ctx.tenant.id, include_retired=include_retired)})


@router.get("/decoys/{decoy_id}")
def get_decoy(decoy_id: str, ctx: Viewer, db: Session = Depends(get_db)):
    try:
        row = deception_service.get_decoy(db, tenant_id=ctx.tenant.id, decoy_id=decoy_id)
    except DeceptionRefusal as refusal:
        return _refused(refusal)
    listed = [d for d in deception_service.list_decoys(db, tenant_id=ctx.tenant.id, include_retired=True) if d["id"] == row.id]
    return _ok({"decoy": listed[0] if listed else deception_service.serialize_decoy(row, []), "hits": deception_service.list_hits(db, tenant_id=ctx.tenant.id, decoy_id=row.id, limit=100)})


@router.get("/hits")
def get_hits(ctx: Viewer, decoy_id: str | None = Query(default=None), limit: int = Query(default=200, ge=1, le=500), db: Session = Depends(get_db)):
    return _ok({"hits": deception_service.list_hits(db, tenant_id=ctx.tenant.id, decoy_id=decoy_id, limit=limit)})


@router.get("/allowlist")
def get_allowlist(ctx: Viewer, db: Session = Depends(get_db)):
    return _ok({"entries": deception_service.list_allowlist(db, tenant_id=ctx.tenant.id)})


@router.get("/containment")
def get_containment(ctx: Viewer, limit: int = Query(default=200, ge=1, le=500), db: Session = Depends(get_db)):
    return _ok({"actions": deception_service.list_containment(db, tenant_id=ctx.tenant.id, limit=limit)})


@router.get("/hits/{hit_id}/containment-options")
def get_containment_options(hit_id: str, ctx: Viewer, db: Session = Depends(get_db)):
    try:
        return _ok({"options": deception_service.containment_options(db, tenant_id=ctx.tenant.id, hit_id=hit_id)})
    except DeceptionRefusal as refusal:
        return _refused(refusal)


@router.get("/settings")
def get_settings(ctx: Viewer, db: Session = Depends(get_db)):
    return _ok(deception_service.get_settings(db, tenant_id=ctx.tenant.id))


# ---- Changing ----------------------------------------------------------------------------------------------------------


@router.post("/decoys")
def create_decoy(ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    result, refused = _change(db, lambda: deception_service.create_decoy(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), body=_body(body)))
    if refused:
        return refused
    row, secret = result
    content: dict[str, Any] = {"decoy": deception_service.serialize_decoy(row, [])}
    if secret:
        # Shown once: only its SHA-256 is kept. Place it where only an intruder would find and use it.
        content["secret"] = secret
    return _ok(content, 201)


@router.patch("/decoys/{decoy_id}")
def update_decoy(decoy_id: str, ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    row, refused = _change(db, lambda: deception_service.update_decoy(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), decoy_id=decoy_id, body=_body(body)))
    return refused or _ok({"decoy": deception_service.serialize_decoy(row)})


@router.post("/decoys/{decoy_id}/retire")
def retire_decoy(decoy_id: str, ctx: Manager, db: Session = Depends(get_db)):
    row, refused = _change(db, lambda: deception_service.retire_decoy(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), decoy_id=decoy_id))
    return refused or _ok({"decoy": deception_service.serialize_decoy(row)})


@router.post("/decoys/{decoy_id}/rotate")
def rotate_decoy(decoy_id: str, ctx: Manager, db: Session = Depends(get_db)):
    result, refused = _change(db, lambda: deception_service.rotate_decoy(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), decoy_id=decoy_id))
    if refused:
        return refused
    row, secret = result
    return _ok({"decoy": deception_service.serialize_decoy(row), "secret": secret})


@router.post("/decoys/{decoy_id}/placements")
def add_placement(decoy_id: str, ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    placement, refused = _change(db, lambda: deception_service.add_placement(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), decoy_id=decoy_id, body=_body(body)))
    return refused or _ok({"id": placement.id, "location": placement.location, "note": placement.note}, 201)


@router.post("/allowlist")
def add_allowlist(ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    entry, refused = _change(db, lambda: deception_service.add_allowlist(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), body=_body(body)))
    return refused or _ok({"id": entry.id, "kind": entry.kind, "value": entry.value, "note": entry.note}, 201)


@router.delete("/allowlist/{entry_id}")
def remove_allowlist(entry_id: str, ctx: Manager, db: Session = Depends(get_db)):
    _, refused = _change(db, lambda: deception_service.remove_allowlist(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), entry_id=entry_id))
    return refused or _ok({"removed": True})


@router.post("/hits/{hit_id}/containment")
def request_containment(hit_id: str, ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    payload = _body(body)
    row, refused = _change(
        db,
        lambda: deception_service.request_containment(
            db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), hit_id=hit_id, action=str(payload.get("action") or ""), reason=str(payload.get("reason") or "")
        ),
    )
    return refused or _ok({"action": deception_service.serialize_containment(row)}, 201)


@router.post("/containment/{action_id}/approve")
def approve_containment(action_id: str, ctx: Manager, db: Session = Depends(get_db)):
    row, refused = _change(db, lambda: deception_service.approve_containment(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), action_id=action_id))
    return refused or _ok({"action": deception_service.serialize_containment(row)})


@router.post("/containment/{action_id}/reject")
def reject_containment(action_id: str, ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    reason = str(_body(body).get("reason") or "")
    row, refused = _change(db, lambda: deception_service.reject_containment(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), action_id=action_id, reason=reason))
    return refused or _ok({"action": deception_service.serialize_containment(row)})


@router.put("/settings")
def put_settings(ctx: Manager, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    result, refused = _change(db, lambda: deception_service.update_settings(db, tenant_id=ctx.tenant.id, user_id=_user_id(ctx), body=_body(body)))
    return refused or _ok(result)


# ---- The MCP proxy -----------------------------------------------------------------------------------------------------


def _caller(ctx: TenantContext) -> tuple[str | None, str, str | None]:
    """The caller's user id, application key prefix and bound AI system (from the key, never from the body)."""

    principal = getattr(ctx, "app_key", None)
    if principal is not None:
        return principal.service_user_id, principal.key_prefix, principal.ai_system_id
    return _user_id(ctx), "", None


@router.post("/mcp/decoys")
def proxy_decoys(ctx: Proxy, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    server = str(_body(body).get("mcp_server_id") or "")[:256]
    _user, _prefix, ai_system_id = _caller(ctx)
    return _ok(
        {
            "decoys": deception_service.decoy_tools_for(db, tenant_id=ctx.tenant.id, mcp_server_id=server, ai_system_id=ai_system_id),
            # HK-00.03.85: whether the proxy should look for context canaries in tool calls (POST /deception/mcp/canaries).
            "canaries": deception_service.tenant_has_canaries(db, tenant_id=ctx.tenant.id),
        }
    )


@router.post("/mcp/canaries")
def proxy_canaries(ctx: Proxy, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    user_id, prefix, ai_system_id = _caller(ctx)
    result, refused = _change(
        db,
        lambda: deception_service.record_mcp_canaries(
            db, tenant_id=ctx.tenant.id, body=_body(body), caller_user_id=user_id, app_key_prefix=prefix, ai_system_id=ai_system_id
        ),
    )
    return refused or _ok(result, 202)


@router.post("/mcp/hits")
def proxy_hit(ctx: Proxy, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    user_id, prefix, ai_system_id = _caller(ctx)
    result, refused = _change(
        db,
        lambda: deception_service.record_tool_call(
            db, tenant_id=ctx.tenant.id, body=_body(body), caller_user_id=user_id, app_key_prefix=prefix, ai_system_id=ai_system_id
        ),
    )
    return refused or _ok(result, 201)
