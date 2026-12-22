from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.observability import get_correlation_id
from app.db.models.audit import AuditLog
from app.services.privacy_sanitizer import sanitize_privacy_payload

#: Every audit record also makes one log line (app/core/log_config.py): what was done, to what, by whom, never the
#: record's payload. People, roles, sign-in, licence, backups, HTTPS and settings changes all go through here.
logger = logging.getLogger("app.audit")

#: Per-call records (one or more for each gateway, telemetry or runtime call): DEBUG, so the log is not flooded.
_HIGH_VOLUME_PREFIXES = (
    "gateway.",
    "llm_gateway.",
    "telemetry.",
    "runtime.",
    "runtime_control.",
    "runtime_intelligence.",
    "endpoint.",
    "extension.",
    "hmair.",
    "discovery.",
    "shadow_ai.",
    "tools.",
    # Sign-in events have their own line, with the address (app/api/routers/auth.py).
    "auth.sign_in",
)
_REFUSAL_WORDS = ("refused", "denied", "blocked", "failed", "fail_closed", "rejected", "locked")


def _outcome(payload: dict[str, Any] | None) -> str | None:
    if not isinstance(payload, dict):
        return None
    for key in ("outcome", "final_decision", "decision", "status"):
        value = payload.get(key)
        if isinstance(value, str) and 0 < len(value) <= 40:
            return value
    return None


def _log_audit_entry(
    *,
    tenant_id: str | None,
    actor_user_id: str | None,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: dict[str, Any] | None,
) -> None:
    try:
        from app.core.log_config import mask_email

        action_text = str(action or "")
        if action_text.startswith(_HIGH_VOLUME_PREFIXES):
            level = logging.DEBUG
        elif any(word in action_text for word in _REFUSAL_WORDS):
            level = logging.WARNING
        else:
            level = logging.INFO
        if not logger.isEnabledFor(level):
            return
        fields: dict[str, Any] = {
            "audit_action": action_text,
            "resource_type": resource_type,
            "resource_id": mask_email(str(resource_id or "")[:128]),
            "actor_type": actor_type,
        }
        if tenant_id:
            fields["tenant_id"] = tenant_id
        if actor_user_id:
            fields["actor_user_id"] = actor_user_id
        outcome = _outcome(payload)
        if outcome:
            fields["outcome"] = outcome
        logger.log(level, "Audit: %s %s", action_text, resource_type, extra=fields)
    except Exception:  # noqa: BLE001 - the log line never stands in the way of the audit record
        pass


def write_audit_log(
    db: Session,
    *,
    tenant_id: str | None,
    actor_user_id: str | None,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        tenant_id=tenant_id,
        correlation_id=correlation_id or get_correlation_id(),
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload=sanitize_privacy_payload(payload or {}),
    )
    if db.info.get(USE_AUDIT_LANES):
        entry._hawk_lane = audit_lane(db, entry.tenant_id)  # noqa: SLF001 - read by the chain (app/services/audit_chain.py)
    db.add(entry)
    db.flush()
    _log_audit_entry(
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        payload=payload,
    )
    return entry


# ---------------------------------------------------------------------------------------------------------------------
# The browser extension's calls and their background steps: a lane of the organisation's chain
# ---------------------------------------------------------------------------------------------------------------------
#
# Inserting an entry advances its chain's head (app/services/audit_chain.py), and that row stays locked until the
# transaction ends: every other write of the same chain waits for it. The browser extension's calls and their
# background steps (a browser event's analysis: findings, remediation, receipts) write several entries per event,
# from 200 and more browsers at once. Their sessions are marked, and each of their transactions writes to a lane of
# the organisation's chain that no other transaction holds: it never waits for another's head, so it is never part
# of a deadlock through one (load test, HK-00.03.67).

USE_AUDIT_LANES = "hawk_audit_lanes"
_LANE = "hawk_audit_lane"


def use_audit_lanes(db: Session) -> Session:
    db.info[USE_AUDIT_LANES] = True
    return db


def audit_lane(db: Session, tenant_id: str | None) -> str:
    """The lane this transaction writes the organisation's entries to: taken once, then held until it ends."""

    from app.services.audit_chain import chain_of, take_lane

    chain = chain_of(tenant_id)
    lanes = db.info.setdefault(_LANE, {})
    if chain not in lanes:
        connection = db.connection()
        lanes[chain] = (take_lane(connection, chain), db.get_nested_transaction())
    return lanes[chain][0]


@event.listens_for(Session, "after_transaction_end")
def _forget_the_lane(session: Session, transaction: Any) -> None:
    # The lane's head is held by the transaction: the next one takes a lane of its own. A savepoint rolled back gives
    # up what was locked in it: a lane taken there is taken again (when released, the transaction holds both).
    lanes = session.info.get(_LANE)
    if not lanes:
        return
    if transaction.parent is None:
        session.info.pop(_LANE, None)
        return
    for chain in [c for c, (_, taken_in) in lanes.items() if taken_in is transaction]:
        lanes.pop(chain, None)
