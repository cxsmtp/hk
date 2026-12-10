"""Delivery of a guardian's ``notify`` (email / slack / teams) and ``create_ticket`` (jira / servicenow) actions.

A guardian that does not allow used to copy these into ``actions_taken`` only, which read as if someone had been told
or a ticket opened. Now each one carries a ``delivery`` entry that says what really happens:

- ``queued``: sent in the background by the worker (``app.jobs.enforcement_jobs.deliver_guardian_actions``), never
  in the request; the worker records the outcome in the audit log (``guardian.action.delivered`` /
  ``guardian.action.not_delivered``).
- ``not_delivered``: with the reason, e.g. no mail server set, no Slack connection, Jira not connected.

Email goes to the organisation's owners and administrators through the server's mail settings (app/services/mailer).
Tickets go through the Jira / ServiceNow integration (app/services/ai_orchestration/itsm.send_ticket). Hawk AI has no
Slack or Teams sender, so those are always ``not_delivered`` with that reason.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

QUEUED = "queued"
NOT_DELIVERED = "not_delivered"

_CHAT_CHANNELS = {"slack": "Slack", "teams": "Microsoft Teams"}


def _email_ready() -> bool:
    try:
        from app.services import mailer

        return mailer.configured()
    except Exception:  # noqa: BLE001 - an unreadable mail setting is "not set up"
        return False


def _ticket_ready(system: str) -> bool:
    try:
        from app.services.ai_orchestration.itsm import ticket_system_configured

        return ticket_system_configured(system)
    except Exception:  # noqa: BLE001
        return False


def plan_notify(notify_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """One delivery entry per channel of a guardian's ``notify`` action."""

    out: list[dict[str, Any]] = []
    for raw in list(notify_cfg.get("channels") or []):
        channel = str(raw or "").strip().lower()
        if not channel:
            continue
        if channel == "email":
            if _email_ready():
                out.append({"channel": "email", "status": QUEUED})
            else:
                out.append(
                    {
                        "channel": "email",
                        "status": NOT_DELIVERED,
                        "reason": "no mail server is set up (Settings → Email)",
                    }
                )
        elif channel in _CHAT_CHANNELS:
            out.append(
                {
                    "channel": channel,
                    "status": NOT_DELIVERED,
                    "reason": f"Hawk AI has no {_CHAT_CHANNELS[channel]} connection to send to",
                }
            )
        else:
            out.append({"channel": channel, "status": NOT_DELIVERED, "reason": f"unknown channel '{channel}'"})
    return out


def plan_ticket(ticket_cfg: dict[str, Any]) -> dict[str, Any]:
    system = str(ticket_cfg.get("system") or "jira").strip().lower()
    label = "ServiceNow" if system in {"servicenow", "snow", "service_now"} else "Jira"
    if _ticket_ready(system):
        return {"system": system, "status": QUEUED}
    return {
        "system": system,
        "status": NOT_DELIVERED,
        "reason": f"{label} is not connected (Integrations)",
    }


def annotate(actions_taken: dict[str, Any]) -> None:
    """Add ``delivery`` to the ``notify`` / ``create_ticket`` entries of one guardian's actions (in place)."""

    notify_cfg = actions_taken.get("notify")
    if isinstance(notify_cfg, dict) and notify_cfg.get("channels"):
        actions_taken["notify"] = {**notify_cfg, "delivery": plan_notify(notify_cfg)}
    ticket_cfg = actions_taken.get("create_ticket")
    if isinstance(ticket_cfg, dict) and ticket_cfg:
        actions_taken["create_ticket"] = {**ticket_cfg, "delivery": plan_ticket(ticket_cfg)}


def _queued_items(guardian_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for index, row in enumerate(guardian_results):
        actions = row.get("actions_taken") if isinstance(row, dict) else None
        if not isinstance(actions, dict):
            continue
        notify_cfg = actions.get("notify") if isinstance(actions.get("notify"), dict) else {}
        for entry in notify_cfg.get("delivery") or []:
            if isinstance(entry, dict) and entry.get("status") == QUEUED:
                items.append({"index": index, "kind": "notify", "channel": entry.get("channel"), "guardian_id": row.get("guardian_id"), "decision": row.get("decision")})
        ticket_cfg = actions.get("create_ticket") if isinstance(actions.get("create_ticket"), dict) else {}
        delivery = ticket_cfg.get("delivery") if isinstance(ticket_cfg.get("delivery"), dict) else {}
        if delivery.get("status") == QUEUED:
            items.append(
                {
                    "index": index,
                    "kind": "create_ticket",
                    "system": delivery.get("system"),
                    "severity": ticket_cfg.get("severity") or "med",
                    "guardian_id": row.get("guardian_id"),
                    "decision": row.get("decision"),
                }
            )
    return items


def _mark_not_delivered(guardian_results: list[dict[str, Any]], items: list[dict[str, Any]], reason: str) -> list[dict[str, Any]]:
    out = [dict(row) if isinstance(row, dict) else row for row in guardian_results]
    for item in items:
        row = out[item["index"]]
        actions = dict(row.get("actions_taken") or {})
        if item["kind"] == "notify":
            notify_cfg = dict(actions.get("notify") or {})
            notify_cfg["delivery"] = [
                ({**entry, "status": NOT_DELIVERED, "reason": reason} if entry.get("status") == QUEUED else entry)
                for entry in notify_cfg.get("delivery") or []
            ]
            actions["notify"] = notify_cfg
        else:
            ticket_cfg = dict(actions.get("create_ticket") or {})
            ticket_cfg["delivery"] = {**dict(ticket_cfg.get("delivery") or {}), "status": NOT_DELIVERED, "reason": reason}
            actions["create_ticket"] = ticket_cfg
        row["actions_taken"] = actions
    return out


def dispatch(
    *,
    tenant_id: str,
    event_id: str,
    ai_system_id: str | None,
    final_decision: str,
    guardian_results: list[dict[str, Any]],
) -> list[dict[str, Any]] | None:
    """Hand the queued notifications and tickets to the worker, without waiting for them. Returns the guardian results
    to store when something could not be queued (marked ``not_delivered: job queue unavailable``), else None."""

    items = _queued_items(guardian_results)
    if not items:
        return None
    try:
        from app.jobs.enforcement_jobs import deliver_guardian_actions

        deliver_guardian_actions.apply_async(
            kwargs={
                "tenant_id": tenant_id,
                "event_id": event_id,
                "ai_system_id": ai_system_id,
                "final_decision": final_decision,
                "items": [{k: v for k, v in item.items() if k != "index"} for item in items],
            },
            retry=False,
        )
        return None
    except Exception as exc:  # noqa: BLE001 - the request never waits on or fails for a notification
        logger.warning("Guardian actions not queued for event %s: %s", event_id, type(exc).__name__)
        return _mark_not_delivered(guardian_results, items, "the background job queue is unavailable")


def deliver(db: Any, *, tenant_id: str, event_id: str, ai_system_id: str | None, final_decision: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Send the queued items (in the worker). Each outcome goes to the audit log; returns them."""

    from sqlalchemy import select

    from app.db.models.user import User, UserTenantRole
    from app.services.audit_service import write_audit_log

    import hashlib
    import json

    from app.db.models.audit import AuditLog

    # The task can run twice for one event (a worker lost mid-run is redelivered, task_acks_late): an item already
    # delivered, said by its audit record, is not sent again. Each outcome is committed as soon as it is known.
    already = {
        str((row.payload or {}).get("delivery_key") or "")
        for row in db.scalars(
            select(AuditLog).where(
                AuditLog.tenant_id == tenant_id,
                AuditLog.resource_type == "enforcement_event",
                AuditLog.resource_id == event_id,
                AuditLog.action == "guardian.action.delivered",
            )
        )
        if isinstance(row.payload, dict)
    }
    outcomes: list[dict[str, Any]] = []
    subject = f"Hawk AI: a guardian decided {final_decision} (event {event_id[:8]})"
    for position, item in enumerate(items):
        delivery_key = f"{position}:" + hashlib.sha256(json.dumps(item, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:24]
        if delivery_key in already:
            outcomes.append({**item, "status": "delivered", "delivery_key": delivery_key, "repeat": True})
            continue
        guardian_id = str(item.get("guardian_id") or "guardian")
        text = (
            f"Guardian {guardian_id} decided {item.get('decision')} for a request of AI system {ai_system_id or '-'}.\n"
            f"Final decision: {final_decision}. Enforcement event: {event_id}.\n"
            "Open the event in the Hawk AI console for the details. No prompt text is included in this message."
        )
        outcome: dict[str, Any] = {k: v for k, v in item.items()}
        outcome["delivery_key"] = delivery_key
        try:
            if item.get("kind") == "notify" and item.get("channel") == "email":
                from app.services import mailer

                recipients = list(
                    db.scalars(
                        select(User.email)
                        .join(UserTenantRole, UserTenantRole.user_id == User.id)
                        .where(UserTenantRole.tenant_id == tenant_id, UserTenantRole.role.in_(["owner", "admin"]))
                    )
                )
                result = mailer.send_mail(recipients, subject=subject, text=text)
                outcome.update(status="delivered", accepted=len(result.get("accepted") or []))
            elif item.get("kind") == "create_ticket":
                from app.services.ai_orchestration.itsm import send_ticket

                sent = send_ticket(system=str(item.get("system") or "jira"), title=subject, description=text, severity=str(item.get("severity") or "med"), attempts=2)
                if sent["delivery"] == "created":
                    outcome.update(status="delivered", ticket_id=sent["ticket_id"], external_url=sent.get("external_url") or "")
                else:
                    outcome.update(status=NOT_DELIVERED, reason=sent.get("error") or sent.get("message") or "not sent")
            else:
                outcome.update(status=NOT_DELIVERED, reason="no sender for this channel")
        except Exception as exc:  # noqa: BLE001 - recorded, never raised into the worker's retry loop per item
            outcome.update(status=NOT_DELIVERED, reason=str(exc)[:300])
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_type="system",
            action="guardian.action.delivered" if outcome.get("status") == "delivered" else "guardian.action.not_delivered",
            resource_type="enforcement_event",
            resource_id=event_id,
            payload=outcome,
        )
        db.commit()
        outcomes.append(outcome)
    return outcomes


def summarize(guardian_results: Any) -> list[dict[str, Any]]:
    """The follow-ups of an enforcement event's guardians, for the console: one row per notify channel or ticket, with
    its status (``queued`` or ``not_delivered``) and reason. Older events without a ``delivery`` read as
    ``not_delivered`` ("recorded only"), which is what happened to them."""

    rows: list[dict[str, Any]] = []
    for row in guardian_results if isinstance(guardian_results, list) else []:
        actions = row.get("actions_taken") if isinstance(row, dict) else None
        if not isinstance(actions, dict):
            continue
        guardian_id = str(row.get("guardian_id") or "")
        notify_cfg = actions.get("notify") if isinstance(actions.get("notify"), dict) else None
        if notify_cfg:
            delivery = notify_cfg.get("delivery")
            if not isinstance(delivery, list):
                delivery = [
                    {"channel": str(ch), "status": NOT_DELIVERED, "reason": "recorded only (before delivery was wired)"}
                    for ch in notify_cfg.get("channels") or []
                ]
            for entry in delivery:
                if isinstance(entry, dict):
                    rows.append(
                        {
                            "guardian_id": guardian_id,
                            "action": "notify",
                            "target": str(entry.get("channel") or ""),
                            "status": str(entry.get("status") or NOT_DELIVERED),
                            "reason": str(entry.get("reason") or ""),
                        }
                    )
        ticket_cfg = actions.get("create_ticket") if isinstance(actions.get("create_ticket"), dict) else None
        if ticket_cfg:
            delivery = ticket_cfg.get("delivery")
            if not isinstance(delivery, dict):
                delivery = {"system": ticket_cfg.get("system"), "status": NOT_DELIVERED, "reason": "recorded only (before delivery was wired)"}
            rows.append(
                {
                    "guardian_id": guardian_id,
                    "action": "create_ticket",
                    "target": str(delivery.get("system") or ticket_cfg.get("system") or ""),
                    "status": str(delivery.get("status") or NOT_DELIVERED),
                    "reason": str(delivery.get("reason") or ""),
                }
            )
    return rows
