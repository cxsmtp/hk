"""Alert destinations: Slack, Microsoft Teams and signed HTTPS webhooks.

The worker (app/jobs/notification_jobs.py) calls :func:`run` every minute:

1. :func:`scan` reads each audit chain from its cursor (``alert_cursors``) and queues an alert for every destination
   that wants it (its event types, its minimum severity). The server's own events (an update, a backup, the licence)
   go to the destinations of the installation's first tenant, whose owners and admins run the server.
2. :func:`deliver_due` sends what is due, in the background, never in a request. A failed send is tried again after
   30 seconds, 2, 10 and 30 minutes, 2 and 6 hours; then it is kept as **failed** for the console (Retry sends it
   again). A refusal that will not change (400, 401, 403, 404, 410) fails at once.

A flood does not spam a channel: repeats of the same alert (same destination, type and subject: an AI site, a
connector) within :data:`GROUP_WINDOW_SECONDS` join the message waiting to go ("× 37"), and a repeat just after one
was sent waits for the end of that window to go out as one message. No destination gets more than
:data:`RATE_LIMIT` messages in :data:`GROUP_WINDOW_SECONDS`; the rest wait.

Webhooks are signed: ``X-Hawk-Signature: v1=<hex HMAC-SHA256 of "<timestamp>.<body>">`` with the destination's own
secret, and ``X-Hawk-Timestamp`` (Unix seconds), so a receiver can refuse a replay (older than 5 minutes) or a forgery.
``X-Hawk-Delivery`` names the delivery, the same on every try, so a receiver can drop a duplicate.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets as pysecrets
import uuid
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.audit import AuditChainHead, AuditLog
from app.db.models.notifications import AlertCursor, AlertDelivery, AlertDestination
from app.services.notifications import events, outbound
from app.services.notifications.events import EVENT_TYPES, SEVERITIES, Alert

KINDS = {"slack": "Slack", "teams": "Microsoft Teams", "webhook": "Webhook (HTTPS, signed)", "email": "Email (through Settings → Email (SMTP))"}
#: When the worker last ran the alerts (AlertCursor row, seq unused): the console says when alerts are not being sent.
HEARTBEAT_CURSOR = "alerts-heartbeat"
#: The worker runs every minute; longer than this without a run means the worker or beat is not running.
HEARTBEAT_STALE_SECONDS = 300
MAX_DESTINATIONS_PER_TENANT = 20
#: Tries before a delivery is kept as failed, and the wait before each next try.
BACKOFF_SECONDS = (30, 120, 600, 1800, 7200, 21600)
MAX_ATTEMPTS = len(BACKOFF_SECONDS) + 1
#: Repeats within this window are grouped; no destination gets more than RATE_LIMIT messages in it.
GROUP_WINDOW_SECONDS = 600
RATE_LIMIT = 20
#: E-mail through the installation's mail server, a tenant at a time: test e-mails, and alert e-mails, an hour.
EMAIL_TESTS_PER_HOUR = 5
EMAIL_ALERTS_PER_HOUR = 60
#: A webhook receiver should refuse a timestamp older than this (said in the guide).
REPLAY_WINDOW_SECONDS = 300
SCAN_BATCH = 500
DELIVER_BATCH = 50
PERMANENT_STATUSES = frozenset({400, 401, 403, 404, 410})
SYSTEM_CHAIN = "system"
LICENCE_CURSOR = "licence-check"


class AlertConfigError(ValueError):
    status_code = 400


# ---- Destinations ---------------------------------------------------------------------------------------------------


def _clean_name(value: Any) -> str:
    name = " ".join(str(value or "").split())[:120]
    if not name:
        raise AlertConfigError("Give the destination a name.")
    return name


def _clean_events(value: Any) -> list[str]:
    if value is None:
        return [key for key, meta in EVENT_TYPES.items() if meta["severity"] in {"high", "critical"}]
    if not isinstance(value, list):
        raise AlertConfigError("Choose the events to send.")
    chosen = [str(v) for v in value]
    unknown = [v for v in chosen if v not in EVENT_TYPES]
    if unknown:
        raise AlertConfigError(f"Unknown event type: {unknown[0][:40]}.")
    if not chosen:
        raise AlertConfigError("Choose at least one event to send.")
    return [key for key in EVENT_TYPES if key in chosen]


def _clean_recipients(value: Any) -> list[str]:
    from app.services.notifications.report_emails import ScheduleError, clean_recipients

    try:
        return clean_recipients(value)
    except ScheduleError as error:
        raise AlertConfigError(str(error)) from None


def _clean_severity(value: Any) -> str:
    text = str(value or "high").strip().lower()
    if text not in SEVERITIES:
        raise AlertConfigError("The minimum severity is low, medium, high or critical.")
    return text


def destination_view(row: AlertDestination, db: Session | None = None) -> dict[str, Any]:
    view = {
        "id": row.id,
        "kind": row.kind,
        "kindLabel": KINDS.get(row.kind, row.kind),
        "name": row.name,
        "enabled": bool(row.enabled),
        "address": str((row.config or {}).get("display") or ""),
        "eventTypes": list(row.event_types or []),
        "minSeverity": row.min_severity,
        "lastDeliveryAt": events.iso(row.last_delivery_at),
        "lastStatus": row.last_status or "",
        "lastError": row.last_error or "",
        "hasSigningSecret": row.kind == "webhook",
        "createdAt": events.iso(row.created_at),
        "createdBy": row.created_by or "",
    }
    if db is not None:
        counts = dict(
            db.execute(
                select(AlertDelivery.status, func.count()).where(AlertDelivery.destination_id == row.id).group_by(AlertDelivery.status)
            ).all()
        )
        view["queue"] = {"pending": int(counts.get("pending", 0)), "failed": int(counts.get("failed", 0)), "delivered": int(counts.get("delivered", 0))}
    return view


def list_destinations(db: Session, tenant_id: str) -> list[AlertDestination]:
    return list(db.scalars(select(AlertDestination).where(AlertDestination.tenant_id == tenant_id).order_by(AlertDestination.created_at, AlertDestination.name)))


def get_destination(db: Session, tenant_id: str, destination_id: str) -> AlertDestination | None:
    row = db.get(AlertDestination, str(destination_id or ""))
    return row if row is not None and row.tenant_id == tenant_id else None


def _start_cursor(db: Session, chain: str) -> None:
    """Alerts start from now: a new destination is not sent the history."""

    if db.get(AlertCursor, chain) is None:
        head = db.get(AuditChainHead, chain)
        db.add(AlertCursor(chain=chain, seq=int(head.seq) if head else 0, updated_at=events.now()))
        db.flush()


def check_email_allowed(recipients: list[str], *, is_installation_tenant: bool) -> None:
    """The installation's alert e-mail policy (Settings → Email (SMTP)): raises AlertConfigError with the sentence."""

    from app.services import mailer

    policy = mailer.alert_email_policy()
    if not is_installation_tenant and not policy.get("tenantsMayEmail", True):
        raise AlertConfigError("Alert e-mail is turned off for workspaces on this installation. Use Slack, Microsoft Teams or a webhook, or ask the installation's administrator.")
    refused = [address for address in recipients if not mailer.recipient_allowed(address, policy)]
    if refused:
        raise AlertConfigError(f"Alert e-mails may only go to {', '.join(policy.get('allowedDomains') or [])} on this installation ({len(refused)} address{'es' if len(refused) != 1 else ''} outside).")


def _is_installation(db: Session, tenant_id: str) -> bool:
    return bool(tenant_id) and tenant_id == _installation_tenant(db)


def _email_sent_last_hour(db: Session, tenant_id: str, at: datetime, *, tests: bool) -> int:
    since = at - timedelta(hours=1)
    query = (
        select(func.count())
        .select_from(AlertDelivery)
        .join(AlertDestination, AlertDestination.id == AlertDelivery.destination_id)
        .where(AlertDelivery.tenant_id == tenant_id, AlertDestination.kind == "email", AlertDelivery.is_test.is_(tests))
    )
    if tests:
        query = query.where(AlertDelivery.created_at >= since)
    else:
        query = query.where(AlertDelivery.status == "delivered", AlertDelivery.delivered_at >= since)
    return int(db.scalar(query) or 0)


def create_destination(db: Session, *, tenant_id: str, body: Mapping[str, Any], by: str, is_installation_tenant: bool = False) -> tuple[AlertDestination, str]:
    """A new destination; returns it and, for a webhook, its signing secret (shown once)."""

    kind = str(body.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise AlertConfigError("Choose Slack, Microsoft Teams or Webhook.")
    count = db.scalar(select(func.count()).select_from(AlertDestination).where(AlertDestination.tenant_id == tenant_id)) or 0
    if count >= MAX_DESTINATIONS_PER_TENANT:
        raise AlertConfigError(f"A workspace has at most {MAX_DESTINATIONS_PER_TENANT} alert destinations.")
    url = str(body.get("url") or "").strip()
    if kind == "email":
        recipients = _clean_recipients(body.get("recipients") if body.get("recipients") is not None else url)
        check_email_allowed(recipients, is_installation_tenant=is_installation_tenant)
        url = ", ".join(recipients)
    else:
        try:
            outbound.check_url(kind, url)
        except outbound.DestinationError as error:
            raise AlertConfigError(str(error)) from None
    signing_secret = pysecrets.token_urlsafe(32) if kind == "webhook" else ""
    at = events.now()
    row = AlertDestination(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        kind=kind,
        name=_clean_name(body.get("name") or KINDS[kind]),
        enabled=body.get("enabled") is not False,
        config={"display": url if kind in {"webhook", "email"} else outbound.display_url(url)},
        encrypted_secrets=outbound.seal({"url": url, "signing_secret": signing_secret}),
        event_types=_clean_events(body.get("eventTypes")),
        min_severity=_clean_severity(body.get("minSeverity")),
        created_at=at,
        updated_at=at,
        created_by=str(by or "")[:320],
    )
    db.add(row)
    db.flush()
    _start_cursor(db, tenant_id)
    if is_installation_tenant:
        _start_cursor(db, SYSTEM_CHAIN)
    return row, signing_secret


def update_destination(db: Session, row: AlertDestination, body: Mapping[str, Any], *, is_installation_tenant: bool | None = None) -> list[str]:
    """Changes what was given; a new address replaces the old one (the old one is never shown). Returns what changed."""

    changed: list[str] = []
    if "name" in body:
        row.name = _clean_name(body.get("name"))
        changed.append("name")
    if "enabled" in body:
        row.enabled = bool(body.get("enabled"))
        changed.append("enabled")
    if "eventTypes" in body:
        row.event_types = _clean_events(body.get("eventTypes"))
        changed.append("eventTypes")
    if "minSeverity" in body:
        row.min_severity = _clean_severity(body.get("minSeverity"))
        changed.append("minSeverity")
    if str(body.get("url") or "").strip() or (row.kind == "email" and body.get("recipients") is not None):
        url = str(body.get("url") or "").strip()
        if row.kind == "email":
            recipients = _clean_recipients(body.get("recipients") if body.get("recipients") is not None else url)
            installation = _is_installation(db, row.tenant_id) if is_installation_tenant is None else is_installation_tenant
            check_email_allowed(recipients, is_installation_tenant=installation)
            url = ", ".join(recipients)
        else:
            try:
                outbound.check_url(row.kind, url)
            except outbound.DestinationError as error:
                raise AlertConfigError(str(error)) from None
        sealed = outbound.unseal(row.encrypted_secrets)
        sealed["url"] = url
        row.encrypted_secrets = outbound.seal(sealed)
        row.config = {**(row.config or {}), "display": url if row.kind in {"webhook", "email"} else outbound.display_url(url)}
        changed.append("url")
    row.updated_at = events.now()
    return changed


def rotate_secret(row: AlertDestination) -> str:
    if row.kind != "webhook":
        raise AlertConfigError("Only a webhook has a signing secret.")
    sealed = outbound.unseal(row.encrypted_secrets)
    sealed["signing_secret"] = pysecrets.token_urlsafe(32)
    row.encrypted_secrets = outbound.seal(sealed)
    row.updated_at = events.now()
    return str(sealed["signing_secret"])


# ---- What is sent ---------------------------------------------------------------------------------------------------


_SEVERITY_EMOJI = {"low": ":large_blue_circle:", "medium": ":large_yellow_circle:", "high": ":large_orange_circle:", "critical": ":red_circle:"}
_TEAMS_COLOUR = {"low": "Accent", "medium": "Warning", "high": "Attention", "critical": "Attention"}


def _slack_escape(text: str) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _console_link() -> str:
    try:
        from app.services.password_reset_service import link_base

        base = link_base()
    except Exception:  # noqa: BLE001
        base = ""
    return f"{base}/settings/audit" if base else ""


def _with_count(alert: Mapping[str, Any], occurrences: int) -> tuple[str, list[list[str]]]:
    title = str(alert.get("title") or "Hawk AI alert")
    facts = [list(f) for f in alert.get("facts") or []]
    if occurrences > 1:
        title = f"{title} (×{occurrences} in {GROUP_WINDOW_SECONDS // 60} minutes)"
        facts.append(["Occurrences", str(occurrences)])
    return title, facts


def slack_payload(alert: Mapping[str, Any], *, occurrences: int = 1, link: str = "") -> dict[str, Any]:
    """Slack's Block Kit message (incoming webhook): a header, the summary, the facts as fields, and a context line."""

    title, facts = _with_count(alert, occurrences)
    severity = str(alert.get("severity") or "low")
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": title[:150], "emoji": True}},
    ]
    summary = str(alert.get("summary") or "")
    if summary:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _slack_escape(summary)}})
    fields = [{"type": "mrkdwn", "text": f"*Severity*\n{_SEVERITY_EMOJI.get(severity, '')} {severity.title()}"}, {"type": "mrkdwn", "text": f"*Event*\n{_slack_escape(alert.get('typeLabel') or alert.get('type') or '')}"}]
    fields += [{"type": "mrkdwn", "text": f"*{_slack_escape(k)}*\n{_slack_escape(v)}"} for k, v in facts]
    blocks.append({"type": "section", "fields": fields[:10]})
    context = f"Hawk AI · {alert.get('occurredAt') or ''}"
    if link:
        context += f" · <{link}|Open the audit log>"
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": context}]})
    return {"text": f"[{severity.upper()}] {_slack_escape(title)}", "blocks": blocks}


def teams_payload(alert: Mapping[str, Any], *, occurrences: int = 1, link: str = "") -> dict[str, Any]:
    """An Adaptive Card (1.4) in a message, as Teams workflows ("Post to a channel when a webhook request is received")
    and incoming webhooks take it."""

    title, facts = _with_count(alert, occurrences)
    severity = str(alert.get("severity") or "low")
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True, "color": _TEAMS_COLOUR.get(severity, "Default")},
    ]
    if alert.get("summary"):
        body.append({"type": "TextBlock", "text": str(alert["summary"]), "wrap": True})
    body.append(
        {
            "type": "FactSet",
            "facts": [{"title": "Severity", "value": severity.title()}, {"title": "Event", "value": str(alert.get("typeLabel") or "")}]
            + [{"title": k, "value": v} for k, v in facts]
            + [{"title": "When", "value": str(alert.get("occurredAt") or "")}],
        }
    )
    card: dict[str, Any] = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open the audit log", "url": link}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


def webhook_payload(alert: Mapping[str, Any], *, delivery_id: str, occurrences: int = 1, tenant_id: str = "", link: str = "") -> dict[str, Any]:
    return {
        "version": 1,
        "deliveryId": delivery_id,
        "tenantId": tenant_id,
        "event": {
            "type": alert.get("type"),
            "label": alert.get("typeLabel"),
            "severity": alert.get("severity"),
            "title": alert.get("title"),
            "summary": alert.get("summary"),
            "facts": {k: v for k, v in alert.get("facts") or []},
            "occurredAt": alert.get("occurredAt"),
            "eventId": alert.get("eventId"),
            "occurrences": occurrences,
        },
        "link": link,
    }


def sign(secret: str, timestamp: int, body: bytes) -> str:
    digest = hmac.new(str(secret).encode("utf-8"), f"{timestamp}.".encode("ascii") + body, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str, *, at: int, tolerance: int = REPLAY_WINDOW_SECONDS) -> bool:
    """What a receiver does (and the tests): the timestamp recent, the signature the one expected."""

    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(at - ts) > tolerance:
        return False
    return hmac.compare_digest(sign(secret, ts, body), str(signature or ""))


def build_request(row: AlertDestination, alert: Mapping[str, Any], *, delivery_id: str, occurrences: int, at: datetime) -> tuple[str, bytes, dict[str, str]]:
    """The address, body and headers of one message. The body is checked once more: nothing in it may still read as an
    email, phone, card or secret."""

    sealed = outbound.unseal(row.encrypted_secrets)
    url = str(sealed.get("url") or "")
    link = _console_link()
    if row.kind == "email":
        subject, text = events.email_text(alert, occurrences=occurrences, link=link)
        return f"mailto:{url}", text.encode("utf-8"), {"Subject": subject}
    if row.kind == "slack":
        payload = slack_payload(alert, occurrences=occurrences, link=link)
    elif row.kind == "teams":
        payload = teams_payload(alert, occurrences=occurrences, link=link)
    else:
        payload = webhook_payload(alert, delivery_id=delivery_id, occurrences=occurrences, tenant_id=row.tenant_id, link=link)
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "HawkAI-Alerts/1"}
    if row.kind == "webhook":
        timestamp = int(at.timestamp())
        headers.update(
            {
                "X-Hawk-Timestamp": str(timestamp),
                "X-Hawk-Signature": sign(str(sealed.get("signing_secret") or ""), timestamp, body),
                "X-Hawk-Event": str(alert.get("type") or ""),
                "X-Hawk-Delivery": delivery_id,
            }
        )
    return url, body, headers


#: How a request is sent: (kind, url, body, headers) -> (status, error). Tests replace it.
Sender = Callable[[str, str, bytes, dict[str, str]], tuple[int, str]]


def email_send(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
    """An email alert through the server's mail settings. 250 stands for "accepted" (the SMTP code), so a delivery is
    recorded the same way as an HTTP one; the reason is said when the mail server is not set up or refuses."""

    from app.services import mailer

    recipients = [item.strip() for item in url.removeprefix("mailto:").split(",") if item.strip()]
    try:
        if not mailer.configured(mailer.current()):
            return 0, "No email server is set up: fill in Settings → Email (SMTP) and send its test email."
        outcome = mailer.send_mail(recipients, subject=str(headers.get("Subject") or "Hawk AI alert"), text=body.decode("utf-8", "replace"))
    except Exception as error:  # noqa: BLE001 - MailError never carries the password
        return 0, events.safe_text(str(error) or type(error).__name__, 200)
    rejected = list((outcome or {}).get("rejected") or [])
    if rejected and len(rejected) >= len(recipients):
        return 550, "The mail server refused every recipient."
    return 250, ""


def http_send(kind: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
    from app.services.outbound_destination_policy import OutboundDestinationPolicyError

    if kind == "email":
        return email_send(url, body, headers)

    try:
        with outbound.http_client(kind, url) as client:
            response = client.post(url, content=body, headers=headers)
    except OutboundDestinationPolicyError as error:
        return 0, outbound.explain(error, kind=kind)
    except Exception as error:  # noqa: BLE001 - said on the delivery, without the address (a secret)
        return 0, f"Could not connect ({type(error).__name__})."
    status = int(getattr(response, "status_code", 0) or 0)
    if 200 <= status < 300:
        return status, ""
    text = events.safe_text(getattr(response, "text", "") or "", 120)
    return status, f"Answered {status}" + (f": {text}" if text else "")


# ---- The queue ------------------------------------------------------------------------------------------------------


def _wanted(row: AlertDestination, alert: Alert) -> bool:
    return bool(row.enabled) and alert.type in (row.event_types or []) and events.severity_at_least(alert.severity, row.min_severity)


def enqueue(db: Session, row: AlertDestination, alert: Alert, *, at: datetime | None = None) -> AlertDelivery:
    """Queue one alert for one destination, grouped with its repeats."""

    moment = at or events.now()
    key = events.group_key(row.id, alert)
    since = moment - timedelta(seconds=GROUP_WINDOW_SECONDS)
    latest = db.scalars(
        select(AlertDelivery)
        .where(AlertDelivery.destination_id == row.id, AlertDelivery.group_key == key, AlertDelivery.created_at >= since, AlertDelivery.is_test.is_(False))
        .order_by(AlertDelivery.created_at.desc())
        .limit(1)
    ).first()
    if latest is not None and latest.status == "pending" and latest.attempts == 0:
        latest.occurrences = int(latest.occurrences or 1) + 1
        latest.last_seen_at = moment
        if events.SEVERITY_RANK.get(alert.severity, 0) > events.SEVERITY_RANK.get(latest.severity, 0):
            latest.severity = alert.severity
            latest.alert = {**(latest.alert or {}), "severity": alert.severity}
        return latest
    due = moment
    if latest is not None:
        # A repeat just after one went out: held to the end of that window, so the next repeats join it.
        due = max(moment, events.aware(latest.created_at) + timedelta(seconds=GROUP_WINDOW_SECONDS))
    delivery = AlertDelivery(
        id=str(uuid.uuid4()),
        tenant_id=row.tenant_id,
        destination_id=row.id,
        event_type=alert.type,
        severity=alert.severity,
        group_key=key,
        title=events.safe_text(alert.title, 200),
        alert=alert.as_dict(),
        occurrences=1,
        first_seen_at=moment,
        last_seen_at=moment,
        status="pending",
        attempts=0,
        next_attempt_at=due,
        created_at=moment,
        source_ref=events.safe_code(alert.source_ref)[:128],
        is_test=alert.type == "test",
    )
    db.add(delivery)
    db.flush()
    return delivery


def route(db: Session, alert: Alert, destinations: list[AlertDestination], *, at: datetime | None = None) -> int:
    queued = 0
    for row in destinations:
        if _wanted(row, alert):
            enqueue(db, row, alert, at=at)
            queued += 1
    return queued


def _installation_tenant(db: Session) -> str | None:
    from app.core.installation import default_tenant

    try:
        return default_tenant(db)
    except Exception:  # noqa: BLE001
        return None


def scan(db: Session, *, at: datetime | None = None) -> dict[str, int]:
    """Read each audit chain from its cursor and queue the alerts in it. Returns {read, queued}."""

    moment = at or events.now()
    enabled = list(db.scalars(select(AlertDestination).where(AlertDestination.enabled.is_(True))))
    by_tenant: dict[str, list[AlertDestination]] = {}
    for row in enabled:
        by_tenant.setdefault(row.tenant_id, []).append(row)
    chains = {tenant: rows for tenant, rows in by_tenant.items()}
    installation = _installation_tenant(db)
    if installation and installation in by_tenant:
        chains[SYSTEM_CHAIN] = by_tenant[installation]
    read = queued = 0
    for chain, rows in chains.items():
        cursor = db.get(AlertCursor, chain)
        if cursor is None:
            _start_cursor(db, chain)
            continue
        entries = list(db.scalars(select(AuditLog).where(AuditLog.chain == chain, AuditLog.seq > cursor.seq).order_by(AuditLog.seq).limit(SCAN_BATCH)))
        for entry in entries:
            read += 1
            alert = events.classify(entry)
            if alert is not None:
                queued += route(db, alert, rows, at=moment)
        if entries:
            cursor.seq = int(entries[-1].seq or cursor.seq)
            cursor.updated_at = moment
    if installation and installation in by_tenant:
        queued += _licence_check(db, by_tenant[installation], at=moment)
    db.flush()
    return {"read": read, "queued": queued}


def _licence_check(db: Session, rows: list[AlertDestination], *, at: datetime) -> int:
    """Once a day: the licence ending or ended, to the installation's destinations."""

    day = int(at.strftime("%Y%m%d"))
    cursor = db.get(AlertCursor, LICENCE_CURSOR)
    if cursor is not None and int(cursor.seq) >= day:
        return 0
    try:
        from app.services.activation_service import load_store

        product = load_store(db).product()
    except Exception:  # noqa: BLE001 - no licence state is no alert
        return 0
    if cursor is None:
        db.add(AlertCursor(chain=LICENCE_CURSOR, seq=day, updated_at=at))
    else:
        cursor.seq = day
        cursor.updated_at = at
    alert = events.licence_alert(product, at=at)
    return route(db, alert, rows, at=at) if alert else 0


def _backoff(attempts: int) -> int:
    return BACKOFF_SECONDS[min(max(attempts - 1, 0), len(BACKOFF_SECONDS) - 1)]


def _rate_limited_until(db: Session, row: AlertDestination, at: datetime) -> datetime | None:
    since = at - timedelta(seconds=GROUP_WINDOW_SECONDS)
    sent = list(
        db.scalars(
            select(AlertDelivery.delivered_at)
            .where(AlertDelivery.destination_id == row.id, AlertDelivery.status == "delivered", AlertDelivery.delivered_at >= since, AlertDelivery.is_test.is_(False))
            .order_by(AlertDelivery.delivered_at)
        )
    )
    if len(sent) < RATE_LIMIT:
        return None
    return events.aware(sent[0]) + timedelta(seconds=GROUP_WINDOW_SECONDS)


def deliver_one(db: Session, delivery: AlertDelivery, *, at: datetime | None = None, sender: Sender | None = None) -> str:
    """Send one queued alert now. Returns its status afterwards."""

    moment = at or events.now()
    row = db.get(AlertDestination, delivery.destination_id)
    if row is None:
        delivery.status = "failed"
        delivery.last_error = "The destination was removed."
        return delivery.status
    if not delivery.is_test:
        held = _rate_limited_until(db, row, moment)
        if held is not None:
            delivery.next_attempt_at = held
            return delivery.status
    if row.kind == "email":
        # The installation's policy is checked again at sending time (it may have changed since the destination was
        # saved), and a tenant's alert e-mails are capped an hour.
        try:
            recipients = [item.strip() for item in str(outbound.unseal(row.encrypted_secrets).get("url") or "").removeprefix("mailto:").split(",") if item.strip()]
            check_email_allowed(recipients, is_installation_tenant=_is_installation(db, row.tenant_id))
        except AlertConfigError as refusal:
            delivery.attempts = int(delivery.attempts or 0) + 1
            delivery.status = "failed"
            delivery.next_attempt_at = None
            delivery.last_error = events.safe_text(str(refusal), 300)
            row.last_status, row.last_error, row.last_delivery_at = "failed", delivery.last_error, moment
            return delivery.status
        except Exception:  # noqa: BLE001, S110 - an unreadable address is reported by build_request below
            pass
        if not delivery.is_test and _email_sent_last_hour(db, row.tenant_id, moment, tests=False) >= EMAIL_ALERTS_PER_HOUR:
            delivery.next_attempt_at = moment + timedelta(minutes=10)
            return delivery.status
    try:
        url, body, headers = build_request(row, delivery.alert or {}, delivery_id=delivery.id, occurrences=int(delivery.occurrences or 1), at=moment)
    except Exception as error:  # noqa: BLE001 - an unreadable secret: said, never shown
        status, error_text = 0, f"The destination's address could not be read ({type(error).__name__})."
    else:
        status, error_text = (sender or http_send)(row.kind, url, body, headers)
    delivery.attempts = int(delivery.attempts or 0) + 1
    delivery.last_http_status = status or None
    if 200 <= status < 300 or (row.kind == "email" and status == 250):
        delivery.status = "delivered"
        delivery.delivered_at = moment
        delivery.last_error = ""
        delivery.next_attempt_at = None
        row.last_status = "delivered"
        row.last_error = ""
    else:
        delivery.last_error = events.safe_text(error_text or f"Answered {status}", 300)
        permanent = status in PERMANENT_STATUSES
        if permanent or delivery.attempts >= MAX_ATTEMPTS or delivery.is_test:
            delivery.status = "failed"
            delivery.next_attempt_at = None
        else:
            delivery.next_attempt_at = moment + timedelta(seconds=_backoff(delivery.attempts))
        row.last_status = "failed" if delivery.status == "failed" else "retrying"
        row.last_error = delivery.last_error
    row.last_delivery_at = moment
    return delivery.status


def deliver_due(db: Session, *, at: datetime | None = None, sender: Sender | None = None, limit: int = DELIVER_BATCH) -> dict[str, int]:
    moment = at or events.now()
    query = (
        select(AlertDelivery)
        .where(AlertDelivery.status == "pending", AlertDelivery.next_attempt_at <= moment)
        .order_by(AlertDelivery.next_attempt_at)
        .limit(limit)
    )
    if db.get_bind().dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    outcome = {"delivered": 0, "retrying": 0, "failed": 0, "held": 0}
    for delivery in list(db.scalars(query)):
        before = delivery.attempts
        status = deliver_one(db, delivery, at=moment, sender=sender)
        db.flush()  # the next one's cap counts this one
        if delivery.attempts == before:
            outcome["held"] += 1
        elif status == "delivered":
            outcome["delivered"] += 1
        elif status == "failed":
            outcome["failed"] += 1
        else:
            outcome["retrying"] += 1
    db.flush()
    return outcome


class EmailTestLimit(AlertConfigError):
    """Too many test e-mails from this workspace in the last hour."""


def send_test(db: Session, row: AlertDestination, *, sender: Sender | None = None) -> AlertDelivery:
    """Send a test alert, recorded as a delivery. Slack, Teams and webhooks now (the person is waiting for it); an
    e-mail is queued for the alert worker (it goes out within a minute: SMTP can be slow), at most
    EMAIL_TESTS_PER_HOUR a workspace an hour."""

    if row.kind == "email":
        if _email_sent_last_hour(db, row.tenant_id, events.now(), tests=True) >= EMAIL_TESTS_PER_HOUR:
            raise EmailTestLimit(f"This workspace has sent {EMAIL_TESTS_PER_HOUR} test e-mails in the last hour. Try again later.")
        delivery = enqueue(db, row, events.test_alert(row.name))
        db.flush()
        return delivery
    delivery = enqueue(db, row, events.test_alert(row.name))
    deliver_one(db, delivery, sender=sender)
    db.flush()
    return delivery


def retry(db: Session, delivery: AlertDelivery) -> None:
    delivery.status = "pending"
    delivery.attempts = 0
    delivery.next_attempt_at = events.now()
    delivery.last_error = ""
    db.flush()


def delivery_view(row: AlertDelivery) -> dict[str, Any]:
    return {
        "id": row.id,
        "destinationId": row.destination_id,
        "eventType": row.event_type,
        "severity": row.severity,
        "title": row.title,
        "occurrences": int(row.occurrences or 1),
        "status": row.status,
        "attempts": int(row.attempts or 0),
        "nextAttemptAt": events.iso(row.next_attempt_at),
        "lastError": row.last_error or "",
        "lastHttpStatus": row.last_http_status,
        "deliveredAt": events.iso(row.delivered_at),
        "createdAt": events.iso(row.created_at),
        "isTest": bool(row.is_test),
    }


def recent_deliveries(db: Session, tenant_id: str, *, status: str | None = None, limit: int = 100) -> list[AlertDelivery]:
    query = select(AlertDelivery).where(AlertDelivery.tenant_id == tenant_id)
    if status:
        query = query.where(AlertDelivery.status == status)
    return list(db.scalars(query.order_by(AlertDelivery.created_at.desc()).limit(limit)))


def _beat(db: Session, at: datetime) -> None:
    row = db.get(AlertCursor, HEARTBEAT_CURSOR)
    if row is None:
        db.add(AlertCursor(chain=HEARTBEAT_CURSOR, seq=0, updated_at=at))
    else:
        row.updated_at = at
    db.flush()


def sender_status(db: Session, *, at: datetime | None = None) -> dict[str, Any]:
    """Whether the worker is sending alerts: when it last ran, and what to do when it has stopped."""

    moment = at or events.now()
    row = db.get(AlertCursor, HEARTBEAT_CURSOR)
    last = events.aware(row.updated_at) if row is not None else None
    if last is None:
        return {"lastRunAt": "", "running": False, "message": "Alerts have not been sent by this server yet: the worker and beat services send them every minute. Check that both are running (Settings → Diagnostics, or the worker and beat logs in Logs)."}
    stale = (moment - last).total_seconds() > HEARTBEAT_STALE_SECONDS
    return {
        "lastRunAt": events.iso(last),
        "running": not stale,
        "message": "The worker last sent alerts more than 5 minutes ago: check that the worker and beat services are running (Settings → Diagnostics, or download the logs)." if stale else "",
    }


def run(db: Session, *, at: datetime | None = None, sender: Sender | None = None) -> dict[str, Any]:
    _beat(db, at or events.now())
    scanned = scan(db, at=at)
    delivered = deliver_due(db, at=at, sender=sender)
    return {**scanned, **delivered}
