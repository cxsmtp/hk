"""Whether the browser extension is still reporting, so coverage is never claimed for a silent extension.

The extension sends a heartbeat (``/extension/status``) every two minutes. After three missed heartbeats an instance
is "stale / not reporting" and the browser surface is shown as not covered. An extension that reports it is installed
but not protecting (no sign-in, no policy) is "protection inactive" and is not covered either.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.monitoring import MonitoringSignal

EXTENSION_HEARTBEAT_INTERVAL_SECONDS = 120
EXTENSION_STALE_AFTER_MISSED_HEARTBEATS = 3
# Three missed heartbeats, with a little slack for the browser's alarm scheduling.
EXTENSION_STALE_AFTER_SECONDS = EXTENSION_HEARTBEAT_INTERVAL_SECONDS * EXTENSION_STALE_AFTER_MISSED_HEARTBEATS + 30

HEALTH_SIGNAL_TYPE = "browser.extension_health_status"


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def heartbeat_freshness(last_heartbeat_at: datetime | None, *, now: datetime | None = None) -> dict[str, Any]:
    """How long since the last heartbeat, and whether that is three missed heartbeats or more."""

    current = _aware(now) or datetime.now(timezone.utc)
    last = _aware(last_heartbeat_at)
    if last is None:
        return {"stale": True, "seconds_since_heartbeat": None, "reporting_state": "never_reported"}
    seconds = max(0, int((current - last).total_seconds()))
    stale = seconds > EXTENSION_STALE_AFTER_SECONDS
    return {
        "stale": stale,
        "seconds_since_heartbeat": seconds,
        "reporting_state": "stale" if stale else "reporting",
    }


def protection_inactive(payload: dict[str, Any] | None) -> bool:
    """The extension said it is installed but not protecting (not signed in, no policy)."""

    data = payload if isinstance(payload, dict) else {}
    if data.get("protection_active") is False:
        return True
    return str(data.get("status") or "").strip().lower() == "protection_inactive"


def browser_extension_reporting_state(db: Session, *, tenant_id: str, now: datetime | None = None) -> dict[str, Any]:
    """The tenant's browser-extension reporting state from the newest heartbeat of each instance."""

    rows = db.scalars(
        select(MonitoringSignal)
        .where(MonitoringSignal.tenant_id == tenant_id, MonitoringSignal.signal_type == HEALTH_SIGNAL_TYPE)
        .order_by(MonitoringSignal.created_at.desc())
        .limit(200)
    ).all()
    if not rows:
        return {
            "state": "never_reported",
            "covered": False,
            "last_heartbeat_at": None,
            "instances": 0,
            "reporting_instances": 0,
            "stale_instances": 0,
            "protection_inactive_instances": 0,
        }
    latest_by_instance: dict[tuple[str, ...], MonitoringSignal] = {}
    for row in rows:
        payload = row.payload if isinstance(row.payload, dict) else {}
        key = tuple(
            str(payload.get(field) or "")
            for field in ("browser", "browser_profile", "endpoint_id", "hostname", "extension_id")
        )
        latest_by_instance.setdefault(key, row)
    reporting = stale = inactive = 0
    for row in latest_by_instance.values():
        payload = row.payload if isinstance(row.payload, dict) else {}
        fresh = heartbeat_freshness(row.created_at, now=now)
        if fresh["stale"]:
            stale += 1
        elif protection_inactive(payload):
            inactive += 1
        else:
            reporting += 1
    if reporting:
        state = "reporting"
    elif inactive:
        state = "protection_inactive"
    else:
        state = "stale"
    last = _aware(rows[0].created_at)
    return {
        "state": state,
        "covered": reporting > 0,
        "last_heartbeat_at": last.isoformat() if last else None,
        "instances": len(latest_by_instance),
        "reporting_instances": reporting,
        "stale_instances": stale,
        "protection_inactive_instances": inactive,
    }


def apply_extension_reporting_state(summary: dict[str, Any], reporting: dict[str, Any]) -> dict[str, Any]:
    """Surface coverage with the browser row marked not covered while no extension is reporting."""

    if not isinstance(summary, dict):
        return summary
    summary["browser_extension_reporting"] = dict(reporting)
    state = str(reporting.get("state") or "")
    if state not in {"stale", "protection_inactive"}:
        return summary
    for row in summary.get("surface_rows") or []:
        if not isinstance(row, dict) or str(row.get("id") or "") != "browser":
            continue
        row["status"] = "not_reporting" if state == "stale" else "protection_inactive"
        row["covered"] = False
        row["coverage_note"] = (
            "The browser extension has missed 3 or more heartbeats: not reporting, so not covered."
            if state == "stale"
            else "The browser extension is installed but not protecting (not signed in or no policy): not covered."
        )
    return summary
