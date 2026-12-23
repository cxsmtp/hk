"""Licensed users (https://docs.cyquake.com/t/licence): Hawk AI is licensed per person.

A licensed user is a distinct person seen using AI through Hawk AI in a rolling 30 days: the browser extension's AI
activity (its telemetry and prompt checks) and the desktop guard's, and LLM gateway calls made for a person. Console
administrators who do not use AI are not counted (they never appear here), nor are application keys' service
identities. Each person is counted once for the whole installation, by their email.

The count is kept as people use AI (``admit``), one row per person (licence_users), and counted on read with an index
on last_seen; the daily count is kept for the trend (``snapshot``, every day from Celery beat and on read).

Over the licence's number (``maxUsers`` of a v3 licence; a v2 licence has none): up to 10% more people
(rounded up) keep being admitted for a grace period of 7 days from the moment the number was first exceeded, and the
administrators are told at once (the console banner, an email to the owners and admins when email is set up, and the
audit log). After the 7 days, the people beyond the number are refused: the extension is told the person is not
licensed (its policy sync, and 403 on their AI activity) and the gateway refuses their calls. People already counted
keep working, first come first served by when their current stretch of use began. Once the count is back within the
number, the grace period resets.
"""

from __future__ import annotations

import csv
import io
import logging
import math
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.log_config import mask_email
from app.db.models.licence_usage import LicenceUsageDay, LicenceUsageState, LicenceUser
from app.services import activation_service


logger = logging.getLogger(__name__)

WINDOW_DAYS = 30
GRACE_DAYS = 7
#: How many more people than the licence's number may be admitted during the grace period (rounded up).
GRACE_EXTRA_SHARE = 0.10
#: Admins are warned from this share of the licensed users in use.
NEAR_PERCENT = 90
#: A person's last_seen is written at most this often (their activity is not a write each time).
SEEN_EVERY = timedelta(minutes=10)
#: The trend on Settings → Licence.
TREND_DAYS = 90
#: People not seen for this long are listed as inactive (their seat has been released).
INACTIVE_DAYS = 30
#: People quiet for this long are listed as about to release their seat.
QUIET_DAYS = 14
STATE_ROW_ID = 1

NOT_LICENSED_REASON = "licence_full"
NOT_LICENSED_MESSAGE = "Your organisation's Hawk AI licence is full — contact your administrator."

#: The extension's own lifecycle events: not AI use, never counted or refused.
ROUTINE_EVENTS = frozenset(
    {
        "extension_installed",
        "extension_connected",
        "extension_health_status",
        "policy_sync_success",
        "policy_sync_failed",
        "context_recovered",
        "extension_updated",
        "extension_disabled",
        "extension_enabled",
    }
)


# ---- Time --------------------------------------------------------------------------------------------------------


def now() -> datetime:
    """The licence's wall clock (tests move it through activation_service.now_ms)."""
    return datetime.fromtimestamp(activation_service.now_ms() / 1000, tz=timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    aware = _aware(value)
    return aware.isoformat().replace("+00:00", "Z") if aware else None


# ---- Who is a person ---------------------------------------------------------------------------------------------


def person_key(email: Any = None, user_id: Any = None) -> str:
    """A person's key: their email (lower case), or ``user:<id>`` when no email is known; '' when neither is."""
    text = str(email or "").strip().lower()
    if "@" in text and len(text) <= 320:
        return text
    uid = str(user_id or "").strip()
    return f"user:{uid}"[:320] if uid else ""


def is_person(user: Any) -> bool:
    """A Hawk user who is a person (not an application key's service identity)."""
    return user is not None and not bool(getattr(user, "is_service_account", False))


def extra_allowed(cap: int) -> int:
    return int(math.ceil(cap * GRACE_EXTRA_SHARE))


# ---- The count ---------------------------------------------------------------------------------------------------


def _since(at: datetime) -> datetime:
    return at - timedelta(days=WINDOW_DAYS)


def used(db: Session, at: datetime | None = None) -> int:
    at = at or now()
    return int(db.scalar(select(func.count()).select_from(LicenceUser).where(LicenceUser.last_seen >= _since(at))) or 0)


def _state(db: Session, *, create: bool) -> LicenceUsageState | None:
    row = db.get(LicenceUsageState, STATE_ROW_ID)
    if row is None and create:
        row = LicenceUsageState(id=STATE_ROW_ID, refused=0)
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            row = db.get(LicenceUsageState, STATE_ROW_ID)
    return row


def _position(db: Session, row: LicenceUser | None, at: datetime, count: int) -> int:
    """Where a person stands in the queue (1 = first): by when their current stretch of use began, then by email. A
    person not counted now would come after everyone counted."""
    since = _since(at)
    last_seen = _aware(row.last_seen) if row is not None else None
    if row is None or last_seen is None or last_seen < since:
        return count + 1
    active_since = _aware(row.active_since)
    ahead = db.scalar(
        select(func.count())
        .select_from(LicenceUser)
        .where(
            LicenceUser.last_seen >= since,
            or_(
                LicenceUser.active_since < active_since,
                and_(LicenceUser.active_since == active_since, LicenceUser.person_key < row.person_key),
            ),
        )
    )
    return int(ahead or 0) + 1


@dataclass(frozen=True)
class Decision:
    licensed: bool
    reason: str = ""
    message: str = ""
    counted: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"licensed": self.licensed, "reason": self.reason or None, "message": self.message or None}


LICENSED = Decision(True)
REFUSED = Decision(False, NOT_LICENSED_REASON, NOT_LICENSED_MESSAGE)


def _decide(db: Session, *, key: str, at: datetime, cap: int | None, state: LicenceUsageState | None) -> tuple[Decision, LicenceUser | None, int]:
    row = db.scalar(select(LicenceUser).where(LicenceUser.person_key == key))
    count = used(db, at)
    if cap is None:
        return LICENSED, row, count
    position = _position(db, row, at, count)
    if position <= cap:
        return LICENSED, row, count
    if position > cap + extra_allowed(cap):
        return REFUSED, row, count
    grace_since = _aware(state.grace_since) if state is not None else None
    # Within the extra 10%: admitted while the grace period runs (it starts now if it has not yet).
    if grace_since is None or at < grace_since + timedelta(days=GRACE_DAYS):
        return LICENSED, row, count
    return REFUSED, row, count


def check(db: Session, *, email: Any = None, user_id: Any = None, at: datetime | None = None, cap: Any = "licence") -> Decision:
    """Whether a person may use AI through Hawk AI now, without counting them (the extension's policy sync)."""
    key = person_key(email, user_id)
    if not key:
        return LICENSED
    at = at or now()
    cap_value = activation_service.licensed_user_cap() if cap == "licence" else cap
    decision, _row, _count = _decide(db, key=key, at=at, cap=cap_value, state=_state(db, create=False))
    return decision


def admit(
    db: Session,
    *,
    email: Any = None,
    user_id: Any = None,
    tenant_id: str | None = None,
    source: str = "",
    at: datetime | None = None,
    cap: Any = "licence",
) -> Decision:
    """A person using AI through Hawk AI now: counted when licensed, refused (and not counted) when the licence is
    full. Flushes; the caller's transaction commits it."""
    key = person_key(email, user_id)
    if not key:
        return LICENSED
    at = at or now()
    cap_value = activation_service.licensed_user_cap() if cap == "licence" else cap
    state = _state(db, create=cap_value is not None)
    decision, row, count = _decide(db, key=key, at=at, cap=cap_value, state=state)
    if not decision.licensed:
        if state is not None:
            last = _aware(state.last_refused_at)
            if last is None or at - last >= SEEN_EVERY:
                state.refused = int(state.refused or 0) + 1
                state.last_refused_at = at
        _update_grace(db, count=count, cap=cap_value, at=at, state=state)
        db.flush()
        return decision
    since = _since(at)
    clean_email = str(email or "").strip().lower()[:320] if "@" in str(email or "") else ""
    if row is None:
        row = LicenceUser(
            person_key=key, email=clean_email, user_id=str(user_id)[:36] if user_id else None, tenant_id=tenant_id,
            first_seen=at, active_since=at, last_seen=at, last_source=source[:32],
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            # Seen by another request at the same moment: theirs counts.
            return Decision(True, counted=True)
        count += 1
    else:
        last_seen = _aware(row.last_seen)
        if last_seen is None or last_seen < since:
            row.active_since = at
            count += 1
            row.last_seen = at
        elif at - last_seen >= SEEN_EVERY:
            row.last_seen = at
        if clean_email and not row.email:
            row.email = clean_email
        if user_id and not row.user_id:
            row.user_id = str(user_id)[:36]
        if tenant_id:
            row.tenant_id = tenant_id
        if source:
            row.last_source = source[:32]
    _update_grace(db, count=count, cap=cap_value, at=at, state=state)
    db.flush()
    return Decision(True, counted=True)


# ---- The grace period --------------------------------------------------------------------------------------------


def _update_grace(db: Session, *, count: int, cap: int | None, at: datetime, state: LicenceUsageState | None) -> None:
    """Start the grace period the first time the count goes over the number (and tell the admins), note once that it
    has ended, and reset it once the count is back within the number."""
    if state is None:
        return
    grace_since = _aware(state.grace_since)
    if cap is not None and count > cap:
        if grace_since is None:
            state.grace_since = at
            state.warned_at = at
            state.ended_noted_at = None
            state.refused = 0
            _tell_admins(db, kind="started", count=count, cap=cap, grace_since=at)
        elif state.ended_noted_at is None and at >= grace_since + timedelta(days=GRACE_DAYS):
            state.ended_noted_at = at
            _tell_admins(db, kind="ended", count=count, cap=cap, grace_since=grace_since)
    elif grace_since is not None:
        state.grace_since = None
        state.warned_at = None
        state.ended_noted_at = None
        state.refused = 0
        _tell_admins(db, kind="reset", count=count, cap=cap, grace_since=grace_since)


def refresh(db: Session, at: datetime | None = None, cap: Any = "licence") -> None:
    """Bring the grace period up to date with the count (on read and every day): it also resets when people stop."""
    at = at or now()
    cap_value = activation_service.licensed_user_cap() if cap == "licence" else cap
    state = _state(db, create=cap_value is not None)
    _update_grace(db, count=used(db, at), cap=cap_value, at=at, state=state)
    db.flush()


def _admin_emails(db: Session) -> list[str]:
    from app.db.models.user import User, UserTenantRole

    rows = db.scalars(
        select(User.email)
        .join(UserTenantRole, UserTenantRole.user_id == User.id)
        .where(UserTenantRole.role.in_(("owner", "admin")), User.is_active.is_(True), User.is_service_account.is_(False))
    ).all()
    return sorted({str(r).lower() for r in rows if r})


def deliver(addresses: list[str], subject: str, text: str) -> None:
    """Email the administrators in the background, when an email server is set up (never fails the request)."""
    from app.services import mailer

    try:
        if not addresses or mailer.smtp_settings() is None:
            return
    except Exception:  # noqa: BLE001
        return

    def send() -> None:
        for address in addresses:
            try:
                mailer.send_mail([address], subject=subject, text=text)
            except Exception as error:  # noqa: BLE001
                logger.warning("[licence] Could not email %s: %s", mask_email(address), error)

    threading.Thread(target=send, daemon=True, name="hawk-licence-usage").start()


def _tell_admins(db: Session, *, kind: str, count: int, cap: int | None, grace_since: datetime) -> None:
    from app.core.installation import default_tenant
    from app.services.audit_service import write_audit_log

    ends = grace_since + timedelta(days=GRACE_DAYS)
    extra = extra_allowed(cap) if cap else 0
    if kind == "started":
        subject = "Hawk AI: more people are using AI than the licence covers"
        reason = (
            f"{count} people used AI through Hawk AI in the last 30 days; the licence covers {cap}. Up to {cap + extra} "
            f"are admitted until {ends.strftime('%d %b %Y %H:%M')} UTC; after that, people beyond {cap} are refused. "
            "Ask for a licence with more users, or free seats, under Settings → Licence."
        )
        action = "licence.usage.over_cap"
    elif kind == "ended":
        subject = "Hawk AI: the licence's grace period has ended"
        reason = f"The 7-day grace period has ended with {count} people counted against {cap} licensed users: people beyond {cap} are now refused."
        action = "licence.usage.grace_ended"
    else:
        subject = ""
        reason = f"Licensed users are back within the licence ({count} of {cap if cap is not None else 'no cap'}): the grace period is reset."
        action = "licence.usage.grace_reset"
    try:
        tenant_id = default_tenant(db)
        with db.begin_nested():
            write_audit_log(
                db,
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_type="system",
                action=action,
                resource_type="licence",
                resource_id="licensed-users",
                payload={"outcome": "changed", "reason": reason, "used": count, "cap": cap, "graceSince": _iso(grace_since), "graceEnds": _iso(ends)},
            )
    except Exception:  # noqa: BLE001 - the count never fails a request
        logger.warning("licence_usage_audit_failed", exc_info=True)
    logger.warning("[licence] %s", reason)
    if subject:
        try:
            deliver(_admin_emails(db), subject, f"{reason}\n\nThis is about the number of people using AI through Hawk AI, not about the console's administrators.")
        except Exception:  # noqa: BLE001
            logger.warning("licence_usage_email_failed", exc_info=True)


# ---- What admins see ---------------------------------------------------------------------------------------------


def status(db: Session, at: datetime | None = None, cap: Any = "licence") -> dict[str, Any]:
    """The licensed users in use: {cap, used, available, percent, extra, over, level, grace: {...}}. ``level`` is
    ok, near (90% or more), grace (over the number, within the grace period) or over (refusing people)."""
    at = at or now()
    cap_value = activation_service.licensed_user_cap() if cap == "licence" else cap
    count = used(db, at)
    state = _state(db, create=False)
    grace_since = _aware(state.grace_since) if state is not None else None
    if cap_value is None:
        return {
            "cap": None, "used": count, "available": None, "percent": None, "extra": 0, "over": 0, "level": "ok",
            "grace": {"active": False, "since": None, "ends": None, "ended": False, "refused": 0},
            "windowDays": WINDOW_DAYS, "graceDays": GRACE_DAYS,
        }
    extra = extra_allowed(cap_value)
    over = max(0, count - cap_value)
    ends = grace_since + timedelta(days=GRACE_DAYS) if grace_since else None
    in_grace = bool(grace_since and at < ends)
    ended = bool(grace_since and not in_grace)
    percent = round(count * 100 / cap_value) if cap_value else 0
    if ended:
        level = "over"
    elif over or in_grace:
        level = "grace"
    elif percent >= NEAR_PERCENT:
        level = "near"
    else:
        level = "ok"
    return {
        "cap": cap_value,
        "used": count,
        "available": max(0, cap_value - count),
        "percent": percent,
        "extra": extra,
        "over": over,
        "level": level,
        "grace": {
            "active": in_grace,
            "since": _iso(grace_since),
            "ends": _iso(ends),
            "ended": ended,
            "refused": int(state.refused or 0) if state is not None else 0,
        },
        "windowDays": WINDOW_DAYS,
        "graceDays": GRACE_DAYS,
    }


def banner(db: Session) -> dict[str, Any] | None:
    """For the admins' banner (/auth/me): the status when it needs attention (90% or more, in grace, or over)."""
    try:
        current = status(db)
    except Exception:  # noqa: BLE001 - the table not there yet (a database before migration 0124)
        db.rollback()
        return None
    if current["cap"] is None or current["level"] == "ok":
        return None
    return {key: current[key] for key in ("cap", "used", "percent", "over", "level", "grace")}


def snapshot(db: Session, at: datetime | None = None, cap: Any = "licence") -> LicenceUsageDay:
    """Keep today's count for the trend (once a day from Celery beat; again on read, so it is never missing)."""
    at = at or now()
    cap_value = activation_service.licensed_user_cap() if cap == "licence" else cap
    refresh(db, at, cap=cap_value)
    day = at.strftime("%Y-%m-%d")
    count = used(db, at)
    current = status(db, at, cap=cap_value)
    in_grace = bool(current["grace"]["active"] or current["grace"]["ended"])
    row = db.get(LicenceUsageDay, day)
    if row is None:
        try:
            with db.begin_nested():
                row = LicenceUsageDay(day=day, used=count, cap=cap_value, in_grace=in_grace, recorded_at=at)
                db.add(row)
                db.flush()
            return row
        except IntegrityError:
            row = db.get(LicenceUsageDay, day)
            if row is None:
                raise
    row.used = count
    row.cap = cap_value
    row.in_grace = in_grace
    row.recorded_at = at
    db.flush()
    return row


def trend(db: Session, at: datetime | None = None, days: int = TREND_DAYS) -> list[dict[str, Any]]:
    at = at or now()
    first = (at - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    rows = db.scalars(select(LicenceUsageDay).where(LicenceUsageDay.day >= first).order_by(LicenceUsageDay.day)).all()
    return [{"day": r.day, "used": r.used, "cap": r.cap, "inGrace": bool(r.in_grace)} for r in rows]


def _teams_by_email(db: Session, emails: Iterable[str]) -> dict[str, str]:
    from app.db.models.iam import IamTeam
    from app.db.models.user import User, UserTenantRole

    wanted = [e for e in set(emails) if e]
    if not wanted:
        return {}
    rows = db.execute(
        select(User.email, IamTeam.name)
        .join(UserTenantRole, UserTenantRole.user_id == User.id)
        .join(IamTeam, IamTeam.id == UserTenantRole.team_id)
        .where(func.lower(User.email).in_(wanted))
    ).all()
    return {str(email).lower(): str(name) for email, name in rows if name}


def people(db: Session, at: datetime | None = None, *, include_inactive: bool = True) -> list[dict[str, Any]]:
    """Everyone seen, newest first: {email, firstSeen, lastSeen, activeSince, source, team, counted, licensed}."""
    at = at or now()
    since = _since(at)
    rows = db.scalars(select(LicenceUser).order_by(LicenceUser.active_since, LicenceUser.person_key)).all()
    teams = _teams_by_email(db, (r.email for r in rows))
    cap = activation_service.licensed_user_cap()
    state = _state(db, create=False)
    grace_since = _aware(state.grace_since) if state is not None else None
    in_grace = bool(grace_since and at < grace_since + timedelta(days=GRACE_DAYS))
    limit = None if cap is None else (cap + extra_allowed(cap) if (in_grace or grace_since is None) else cap)
    out: list[dict[str, Any]] = []
    position = 0
    for r in rows:
        last = _aware(r.last_seen)
        counted = bool(last and last >= since)
        if counted:
            position += 1
        elif not include_inactive:
            continue
        out.append(
            {
                "email": r.email or r.person_key,
                "firstSeen": _iso(r.first_seen),
                "activeSince": _iso(r.active_since),
                "lastSeen": _iso(r.last_seen),
                "source": r.last_source,
                "team": teams.get((r.email or "").lower(), ""),
                "counted": counted,
                "licensed": counted and (limit is None or position <= limit),
                "seatFreesOn": _iso(last + timedelta(days=WINDOW_DAYS)) if counted and last else None,
            }
        )
    return out


def view(db: Session, at: datetime | None = None) -> dict[str, Any]:
    """Settings → Licence: the count, the grace period, the trend, inactive and quiet people, the top teams."""
    at = at or now()
    snapshot(db, at)
    everyone = people(db, at)
    inactive_before = at - timedelta(days=INACTIVE_DAYS)
    quiet_before = at - timedelta(days=QUIET_DAYS)
    inactive = [p for p in everyone if not p["counted"] and (_parse(p["lastSeen"]) or at) < inactive_before]
    quiet = [p for p in everyone if p["counted"] and (_parse(p["lastSeen"]) or at) < quiet_before]
    teams: dict[str, int] = {}
    for p in everyone:
        if p["counted"] and p["team"]:
            teams[p["team"]] = teams.get(p["team"], 0) + 1
    top_teams = [{"team": name, "users": n} for name, n in sorted(teams.items(), key=lambda item: (-item[1], item[0]))[:8]]
    return {
        "usage": status(db, at),
        "trend": trend(db, at),
        "inactive": sorted(inactive, key=lambda p: p["lastSeen"] or "", reverse=True)[:100],
        "quiet": sorted(quiet, key=lambda p: p["lastSeen"] or "")[:100],
        "topTeams": top_teams,
    }


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return _aware(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


CSV_COLUMNS = ("email", "team", "first_seen", "last_seen", "active_since", "source", "counted", "licensed")


def export_csv(db: Session, at: datetime | None = None) -> str:
    """The licensed users (and those seen before), with first and last seen, for the CSV export."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for p in people(db, at):
        writer.writerow(
            [
                _csv_safe(p["email"]), _csv_safe(p["team"]), p["firstSeen"] or "", p["lastSeen"] or "", p["activeSince"] or "",
                p["source"], "yes" if p["counted"] else "no", "yes" if p["licensed"] else "no",
            ]
        )
    return buffer.getvalue()


def _csv_safe(value: Any) -> str:
    """A cell a spreadsheet will not run as a formula."""
    text = str(value or "")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# ---- Where people are counted ------------------------------------------------------------------------------------


def admit_or_refuse(
    db: Session,
    *,
    email: Any,
    user_id: Any,
    tenant_id: str | None,
    source: str,
    on_refused: Callable[[Decision], Exception],
) -> Decision:
    """Count a person's AI use, or raise what ``on_refused`` makes when the licence is full."""
    decision = admit(db, email=email, user_id=user_id, tenant_id=tenant_id, source=source)
    if not decision.licensed:
        db.commit()
        raise on_refused(decision)
    return decision
