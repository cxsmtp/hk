"""Settings → Alert destinations, SIEM streaming and Scheduled reports (app/services/notifications).

Owners and admins of the workspace (``settings.manage``) see and change them; scheduling a report also needs the
permission that report needs to be read (the value report and the usage summary: ``activation.manage``; the
compliance summary: ``audit.view``). Every change and every test send is in the audit log, never with an address
that is itself a secret (a Slack or Teams webhook), a token, a password or a key.

- GET    /settings/alerts                               destinations, the events and severities, recent deliveries
- POST   /settings/alerts/destinations                  add one (a webhook's signing secret is answered once)
- PATCH  /settings/alerts/destinations/{id}             change it (a new address replaces the old)
- DELETE /settings/alerts/destinations/{id}
- POST   /settings/alerts/destinations/{id}/test        send a test alert now
- POST   /settings/alerts/destinations/{id}/rotate-secret   a new signing secret (webhooks; answered once)
- GET    /settings/alerts/deliveries?status=failed      recent deliveries
- POST   /settings/alerts/deliveries/{id}/retry         send a failed one again
- GET    /settings/siem                                 streams with their cursor and backlog
- POST   /settings/siem/streams, PATCH/DELETE /settings/siem/streams/{id}, POST /settings/siem/streams/{id}/test
- GET    /settings/report-schedules                     schedules, the reports this person may schedule, the email server
- POST   /settings/report-schedules, PATCH/DELETE /settings/report-schedules/{id}, POST /settings/report-schedules/{id}/send
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.installation import is_installation_admin
from app.core.rbac import require_permission
from app.core.tenant import TenantContext
from app.db.models.notifications import AlertDelivery
from app.db.session import get_db
from app.services.audit_service import write_audit_log
from app.services.notifications import alerts, events, siem_stream

router = APIRouter(tags=["notifications"])
ManageContext = Annotated[TenantContext, Depends(require_permission("settings.manage"))]
NO_STORE = {"Cache-Control": "no-store"}


def _answer(content: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(content, status_code=status_code, headers=NO_STORE)


def _refused(status_code: int, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": message, "detail": message}, headers=NO_STORE)


def _by(ctx: TenantContext) -> str:
    return ctx.user.email if ctx.user else ""


def _audit(db: Session, ctx: TenantContext, action: str, resource_type: str, resource_id: str, payload: dict[str, Any]) -> None:
    write_audit_log(
        db,
        tenant_id=ctx.tenant.id,
        actor_user_id=ctx.user.id if ctx.user else None,
        actor_type="human",
        action=action,
        resource_type=resource_type,
        resource_id=(resource_id or "-")[:128],
        payload={"actor_id": _by(ctx), **payload},
    )


def _body(body: Any) -> dict[str, Any]:
    return body if isinstance(body, dict) else {}


# ---- Alert destinations ---------------------------------------------------------------------------------------------


@router.get("/settings/alerts")
def alerts_view(ctx: ManageContext, db: Session = Depends(get_db)):
    destinations = alerts.list_destinations(db, ctx.tenant.id)
    deliveries = alerts.recent_deliveries(db, ctx.tenant.id, limit=50)
    failed = alerts.recent_deliveries(db, ctx.tenant.id, status="failed", limit=50)
    return _answer(
        {
            "destinations": [alerts.destination_view(row, db) for row in destinations],
            "eventTypes": [{"id": key, **meta} for key, meta in events.EVENT_TYPES.items()],
            "severities": list(events.SEVERITIES),
            "kinds": [{"id": key, "label": label} for key, label in alerts.KINDS.items()],
            "deliveries": [alerts.delivery_view(row) for row in deliveries],
            "failed": [alerts.delivery_view(row) for row in failed],
            "limits": {
                "destinations": alerts.MAX_DESTINATIONS_PER_TENANT,
                "groupWindowMinutes": alerts.GROUP_WINDOW_SECONDS // 60,
                "rateLimit": alerts.RATE_LIMIT,
                "attempts": alerts.MAX_ATTEMPTS,
                "replayWindowSeconds": alerts.REPLAY_WINDOW_SECONDS,
            },
            "installationEvents": is_installation_admin(db, ctx),
        }
    )


@router.post("/settings/alerts/destinations")
def create_destination(ctx: ManageContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    try:
        row, secret = alerts.create_destination(db, tenant_id=ctx.tenant.id, body=_body(body), by=_by(ctx), is_installation_tenant=is_installation_admin(db, ctx))
    except alerts.AlertConfigError as error:
        db.rollback()
        return _refused(400, str(error))
    _audit(db, ctx, "settings.alerts.destination.created", "alert_destination", row.id, {"kind": row.kind, "name": row.name, "eventTypes": row.event_types, "minSeverity": row.min_severity, "address": row.config.get("display", "")})
    db.commit()
    answer = {"destination": alerts.destination_view(row, db)}
    if secret:
        answer["signingSecret"] = secret
    return _answer(answer, 201)


@router.patch("/settings/alerts/destinations/{destination_id}")
def update_destination(destination_id: str, ctx: ManageContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    row = alerts.get_destination(db, ctx.tenant.id, destination_id)
    if row is None:
        return _refused(404, "No such alert destination in this workspace.")
    try:
        changed = alerts.update_destination(db, row, _body(body))
    except alerts.AlertConfigError as error:
        db.rollback()
        return _refused(400, str(error))
    _audit(db, ctx, "settings.alerts.destination.updated", "alert_destination", row.id, {"changed": changed, "name": row.name})
    db.commit()
    return _answer({"destination": alerts.destination_view(row, db)})


@router.delete("/settings/alerts/destinations/{destination_id}")
def delete_destination(destination_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = alerts.get_destination(db, ctx.tenant.id, destination_id)
    if row is None:
        return _refused(404, "No such alert destination in this workspace.")
    _audit(db, ctx, "settings.alerts.destination.deleted", "alert_destination", row.id, {"kind": row.kind, "name": row.name})
    db.query(AlertDelivery).filter(AlertDelivery.destination_id == row.id).delete(synchronize_session=False)
    db.delete(row)
    db.commit()
    return _answer({"ok": True})


@router.post("/settings/alerts/destinations/{destination_id}/test")
def test_destination(destination_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = alerts.get_destination(db, ctx.tenant.id, destination_id)
    if row is None:
        return _refused(404, "No such alert destination in this workspace.")
    delivery = alerts.send_test(db, row)
    ok = delivery.status == "delivered"
    _audit(db, ctx, "settings.alerts.destination.tested", "alert_destination", row.id, {"ok": ok, "httpStatus": delivery.last_http_status, "error": delivery.last_error})
    db.commit()
    if not ok:
        return _refused(400, f"The test alert was not delivered: {delivery.last_error or 'no answer'}")
    return _answer({"message": f"A test alert went to {row.name}.", "delivery": alerts.delivery_view(delivery)})


@router.post("/settings/alerts/destinations/{destination_id}/rotate-secret")
def rotate_destination_secret(destination_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = alerts.get_destination(db, ctx.tenant.id, destination_id)
    if row is None:
        return _refused(404, "No such alert destination in this workspace.")
    try:
        secret = alerts.rotate_secret(row)
    except alerts.AlertConfigError as error:
        return _refused(400, str(error))
    _audit(db, ctx, "settings.alerts.destination.secret_rotated", "alert_destination", row.id, {"name": row.name})
    db.commit()
    return _answer({"signingSecret": secret, "destination": alerts.destination_view(row, db)})


@router.get("/settings/alerts/deliveries")
def list_deliveries(ctx: ManageContext, status: str | None = Query(default=None), db: Session = Depends(get_db)):
    wanted = status if status in {"pending", "delivered", "failed"} else None
    rows = alerts.recent_deliveries(db, ctx.tenant.id, status=wanted, limit=200)
    return _answer({"deliveries": [alerts.delivery_view(row) for row in rows]})


@router.post("/settings/alerts/deliveries/{delivery_id}/retry")
def retry_delivery(delivery_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = db.get(AlertDelivery, str(delivery_id or ""))
    if row is None or row.tenant_id != ctx.tenant.id:
        return _refused(404, "No such delivery in this workspace.")
    if row.status != "failed":
        return _refused(409, "Only a failed delivery can be sent again.")
    alerts.retry(db, row)
    _audit(db, ctx, "settings.alerts.delivery.retried", "alert_delivery", row.id, {"destinationId": row.destination_id, "eventType": row.event_type})
    db.commit()
    return _answer({"delivery": alerts.delivery_view(row)})


# ---- SIEM streaming -------------------------------------------------------------------------------------------------


@router.get("/settings/siem")
def siem_view(ctx: ManageContext, db: Session = Depends(get_db)):
    streams = siem_stream.list_streams(db, ctx.tenant.id)
    return _answer(
        {
            "streams": [siem_stream.stream_view(db, row) for row in streams],
            "kinds": [{"id": key, "label": label} for key, label in siem_stream.KINDS.items()],
            "formats": list(siem_stream.FORMATS),
            "limits": {"streams": siem_stream.MAX_STREAMS_PER_TENANT, "batch": siem_stream.BATCH},
            "defaults": {"sourcetype": siem_stream.DEFAULT_SOURCETYPE, "streamName": siem_stream.DEFAULT_SENTINEL_STREAM, "port": 6514},
        }
    )


@router.post("/settings/siem/streams")
def create_stream(ctx: ManageContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    try:
        row = siem_stream.create_stream(db, tenant_id=ctx.tenant.id, body=_body(body), by=_by(ctx))
    except siem_stream.StreamConfigError as error:
        db.rollback()
        return _refused(400, str(error))
    _audit(db, ctx, "settings.siem.stream.created", "siem_stream", row.id, {"kind": row.kind, "name": row.name, "startFrom": "all" if row.cursor_seq == 0 else "now"})
    db.commit()
    return _answer({"stream": siem_stream.stream_view(db, row)}, 201)


@router.patch("/settings/siem/streams/{stream_id}")
def update_stream(stream_id: str, ctx: ManageContext, body: Annotated[dict[str, Any] | None, Body()] = None, db: Session = Depends(get_db)):
    row = siem_stream.get_stream(db, ctx.tenant.id, stream_id)
    if row is None:
        return _refused(404, "No such SIEM stream in this workspace.")
    try:
        changed = siem_stream.update_stream(row, _body(body))
    except siem_stream.StreamConfigError as error:
        db.rollback()
        return _refused(400, str(error))
    _audit(db, ctx, "settings.siem.stream.updated", "siem_stream", row.id, {"changed": changed, "name": row.name})
    db.commit()
    return _answer({"stream": siem_stream.stream_view(db, row)})


@router.delete("/settings/siem/streams/{stream_id}")
def delete_stream(stream_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = siem_stream.get_stream(db, ctx.tenant.id, stream_id)
    if row is None:
        return _refused(404, "No such SIEM stream in this workspace.")
    _audit(db, ctx, "settings.siem.stream.deleted", "siem_stream", row.id, {"kind": row.kind, "name": row.name, "cursor": int(row.cursor_seq or 0)})
    db.delete(row)
    db.commit()
    return _answer({"ok": True})


@router.post("/settings/siem/streams/{stream_id}/test")
def test_stream(stream_id: str, ctx: ManageContext, db: Session = Depends(get_db)):
    row = siem_stream.get_stream(db, ctx.tenant.id, stream_id)
    if row is None:
        return _refused(404, "No such SIEM stream in this workspace.")
    try:
        siem_stream.send_test(row)
    except (siem_stream.StreamSendError, siem_stream.StreamConfigError) as error:
        message = events.safe_text(str(error), 300)
        _audit(db, ctx, "settings.siem.stream.tested", "siem_stream", row.id, {"ok": False, "error": message})
        db.commit()
        return _refused(400, f"The test event was not accepted: {message}")
    _audit(db, ctx, "settings.siem.stream.tested", "siem_stream", row.id, {"ok": True})
    db.commit()
    return _answer({"message": f"A test event (hawk.siem.test) went to {row.name}."})
