"""Scheduled report emails: the reports Hawk AI already makes, emailed daily, weekly or monthly.

- ``value``: the value / POV report (app/services/pov_report_service.py) for the last day, 7 days or 30 days. As HTML
  it is the printable report itself (app/services/value_report_exports.py); as PDF, its summary and tables.
- ``compliance``: the compliance packs' summary (app/services/compliance_packs): each pack with how many of its
  requirements are met, partly met, not met or recorded.
- ``usage``: the licensed users in use, the grace period and the 30-day trend (app/services/licence_usage_service.py):
  counts only, no names. The whole server's figure, so only the installation's first workspace may schedule it.

Each email goes through the server's email settings (Settings → Email (SMTP), app/services/mailer.py) once they have
been tested, to at most :data:`MAX_RECIPIENTS` addresses, with the report attached (PDF made with PyMuPDF, or HTML).
Times are UTC. The worker (app/jobs/notification_jobs.py) sends what is due every minute.
"""

from __future__ import annotations

import html
import io
import re
import uuid
from datetime import datetime, timedelta
from email.utils import parseaddr
from typing import Any, Mapping

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.notifications import ReportSchedule
from app.services.notifications import events

REPORTS = {
    "value": {"label": "Value / POV report", "permission": "activation.manage"},
    "compliance": {"label": "Compliance packs summary", "permission": "audit.view"},
    "usage": {"label": "Licence usage summary", "permission": "activation.manage"},
}
FORMATS = ("pdf", "html")
FREQUENCIES = {"daily": 1, "weekly": 7, "monthly": 30}
MAX_RECIPIENTS = 20
MAX_SCHEDULES_PER_TENANT = 20
#: A run that failed is tried again this long after (and at most until its next regular run).
RETRY_AFTER = timedelta(minutes=30)
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


class ScheduleError(ValueError):
    status_code = 400


# ---- Schedules ------------------------------------------------------------------------------------------------------


def clean_recipients(value: Any) -> list[str]:
    raw = value if isinstance(value, list) else re.split(r"[,;\s]+", str(value or ""))
    from app.services import mailer

    out: list[str] = []
    for item in raw:
        address = str(item or "").strip().lower()
        if not address:
            continue
        if not mailer.EMAIL.match(address) or parseaddr(address)[1] != address or any(ch in address for ch in "\r\n,;"):
            raise ScheduleError(f"{address[:80]} is not an email address.")
        if address not in out:
            out.append(address)
    if not out:
        raise ScheduleError("Add at least one recipient.")
    if len(out) > MAX_RECIPIENTS:
        raise ScheduleError(f"At most {MAX_RECIPIENTS} recipients.")
    return out


def next_run(row: Any, after: datetime) -> datetime:
    """The first time after ``after`` (UTC) the schedule is due: its hour, on its weekday (weekly) or day of the month
    (monthly, 1 to 28)."""

    moment = events.aware(after) or events.now()
    hour = int(row.hour_utc)
    candidate = moment.replace(hour=hour, minute=0, second=0, microsecond=0)
    if row.frequency == "daily":
        return candidate if candidate > moment else candidate + timedelta(days=1)
    if row.frequency == "weekly":
        days = (int(row.weekday) - candidate.weekday()) % 7
        candidate = candidate + timedelta(days=days)
        return candidate if candidate > moment else candidate + timedelta(days=7)
    day = int(row.day_of_month)
    candidate = candidate.replace(day=day)
    if candidate <= moment:
        year, month = (candidate.year + 1, 1) if candidate.month == 12 else (candidate.year, candidate.month + 1)
        candidate = candidate.replace(year=year, month=month)
    return candidate


def _int(body: Mapping[str, Any], key: str, default: int, low: int, high: int, words: str) -> int:
    try:
        value = int(body.get(key, default))
    except (TypeError, ValueError):
        raise ScheduleError(words) from None
    if not low <= value <= high:
        raise ScheduleError(words)
    return value


def apply(row: ReportSchedule, body: Mapping[str, Any], *, creating: bool) -> list[str]:
    changed: list[str] = []
    if creating or "name" in body:
        name = " ".join(str(body.get("name") or "").split())[:120] or REPORTS.get(str(body.get("report")), {}).get("label", "")
        if not name:
            raise ScheduleError("Give the schedule a name.")
        row.name = name
        changed.append("name")
    if creating:
        report = str(body.get("report") or "")
        if report not in REPORTS:
            raise ScheduleError("Choose the value report, the compliance packs summary or the licence usage summary.")
        row.report = report
    if creating or "format" in body:
        fmt = str(body.get("format") or "pdf").lower()
        if fmt not in FORMATS:
            raise ScheduleError("The format is PDF or HTML.")
        row.format = fmt
        changed.append("format")
    if creating or "frequency" in body:
        frequency = str(body.get("frequency") or "weekly").lower()
        if frequency not in FREQUENCIES:
            raise ScheduleError("Send it daily, weekly or monthly.")
        row.frequency = frequency
        changed.append("frequency")
    if creating or "weekday" in body:
        row.weekday = _int(body, "weekday", 0, 0, 6, "The day of the week is 0 (Monday) to 6 (Sunday).")
    if creating or "dayOfMonth" in body:
        row.day_of_month = _int(body, "dayOfMonth", 1, 1, 28, "The day of the month is 1 to 28.")
    if creating or "hourUtc" in body:
        row.hour_utc = _int(body, "hourUtc", 6, 0, 23, "The hour is 0 to 23 (UTC).")
    if creating or "recipients" in body:
        row.recipients = clean_recipients(body.get("recipients"))
        changed.append("recipients")
    if "enabled" in body:
        row.enabled = bool(body.get("enabled"))
        changed.append("enabled")
    row.next_run_at = next_run(row, events.now())
    row.updated_at = events.now()
    return changed


def create(db: Session, *, tenant_id: str, body: Mapping[str, Any], by: str) -> ReportSchedule:
    from sqlalchemy import func

    count = db.scalar(select(func.count()).select_from(ReportSchedule).where(ReportSchedule.tenant_id == tenant_id)) or 0
    if count >= MAX_SCHEDULES_PER_TENANT:
        raise ScheduleError(f"A workspace has at most {MAX_SCHEDULES_PER_TENANT} report schedules.")
    row = ReportSchedule(id=str(uuid.uuid4()), tenant_id=tenant_id, enabled=body.get("enabled") is not False, created_at=events.now(), created_by=str(by or "")[:320])
    apply(row, body, creating=True)
    db.add(row)
    db.flush()
    return row


def get(db: Session, tenant_id: str, schedule_id: str) -> ReportSchedule | None:
    row = db.get(ReportSchedule, str(schedule_id or ""))
    return row if row is not None and row.tenant_id == tenant_id else None


def list_for(db: Session, tenant_id: str) -> list[ReportSchedule]:
    return list(db.scalars(select(ReportSchedule).where(ReportSchedule.tenant_id == tenant_id).order_by(ReportSchedule.created_at)))


def view(row: ReportSchedule) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "report": row.report,
        "reportLabel": REPORTS.get(row.report, {}).get("label", row.report),
        "format": row.format,
        "frequency": row.frequency,
        "weekday": int(row.weekday),
        "dayOfMonth": int(row.day_of_month),
        "hourUtc": int(row.hour_utc),
        "recipients": list(row.recipients or []),
        "enabled": bool(row.enabled),
        "nextRunAt": events.iso(row.next_run_at),
        "lastRunAt": events.iso(row.last_run_at),
        "lastStatus": row.last_status or "",
        "lastError": row.last_error or "",
        "createdBy": row.created_by or "",
    }


# ---- The reports ----------------------------------------------------------------------------------------------------


def _value_document(db: Session, tenant_id: str, days: int, at: datetime) -> tuple[dict[str, Any], dict[str, Any]]:
    from app.services import pov_report_service as reports
    from app.services import value_report_exports as exports

    licence = reports.licence_context(db)
    report = reports.build_report(db, tenant_id=tenant_id, start=at - timedelta(days=days), end=at, licence=licence)
    sections = []
    for key, (header, rows) in exports.tables(report).items():
        title = key.split("_", 1)[1].replace("_", " ").capitalize() if "_" in key else key
        sections.append((title, header, rows[:60]))
    document = {
        "title": str(report.get("title") or "Value report"),
        "subtitle": str((report.get("headline") or {}).get("sentence") or ""),
        "sections": sections,
        "note": str(report.get("estimateLabel") or ""),
    }
    return document, report


def _compliance_document(db: Session, tenant_id: str) -> dict[str, Any]:
    from app.services import compliance_packs, compliance_service

    overview = compliance_packs.overview(db, tenant_id, region=compliance_service.region(db))
    rows = []
    keys: list[str] = []
    for pack in overview.get("packs") or []:
        counts = pack.get("counts") or {}
        for key in counts:
            if key not in keys and isinstance(counts[key], (int, float)):
                keys.append(key)
    for pack in overview.get("packs") or []:
        counts = pack.get("counts") or {}
        rows.append([str(pack.get("framework") or pack.get("id")), str(pack.get("version") or "")] + [counts.get(k, "") for k in keys])
    return {
        "title": "Compliance packs summary",
        "subtitle": f"Evaluated {str(overview.get('evaluatedAt') or '')[:16].replace('T', ' ')} UTC",
        "sections": [("Packs", ["Framework", "Version", *[k.replace("_", " ") for k in keys]], rows)],
        "note": str(overview.get("disclaimer") or ""),
    }


def _usage_document(db: Session) -> dict[str, Any]:
    from app.services import licence_usage_service as usage

    status = usage.status(db)
    trend = usage.trend(db)
    summary = [
        ["Licensed users", status.get("cap") if status.get("cap") is not None else "no cap"],
        ["In use", status.get("used")],
        ["Available", status.get("available") if status.get("available") is not None else "—"],
        ["Level", status.get("level")],
        ["Grace period", "active" if (status.get("grace") or {}).get("active") else ("ended" if (status.get("grace") or {}).get("ended") else "no")],
    ]
    rows = [[str(item.get("day") or item.get("date") or ""), item.get("used", item.get("count", ""))] for item in trend[-30:]] if isinstance(trend, list) else []
    return {"title": "Licence usage summary", "subtitle": "Counts only: no names.", "sections": [("Summary", ["Item", "Value"], summary), ("Last 30 days", ["Day", "Users"], rows)], "note": ""}


_CSS = (
    "body{font-family:sans-serif;font-size:10pt;color:#131a2a}h1{font-size:18pt;margin:0 0 4pt 0}h2{font-size:12pt;margin:14pt 0 4pt 0}"
    "p.sub{color:#5b6577;margin:0 0 8pt 0}table{border-collapse:collapse;width:100%}th,td{border:1px solid #dce1ea;padding:3pt 5pt;text-align:left;vertical-align:top}"
    "th{background:#f4f6fa}p.note{color:#5b6577;font-size:8pt;margin-top:12pt}"
)


def document_html(document: Mapping[str, Any], *, generated: str) -> str:
    e = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
    parts = [f"<!doctype html><html><head><meta charset=\"utf-8\"><title>{e(document.get('title'))}</title><style>{_CSS}</style></head><body>"]
    parts.append(f"<h1>{e(document.get('title'))}</h1><p class=\"sub\">{e(document.get('subtitle'))}</p>")
    for title, header, rows in document.get("sections") or []:
        parts.append(f"<h2>{e(title)}</h2><table><tr>{''.join(f'<th>{e(h)}</th>' for h in header)}</tr>")
        for row in rows:
            parts.append("<tr>" + "".join(f"<td>{e(cell)}</td>" for cell in row) + "</tr>")
        parts.append("</table>")
    note = " ".join(p for p in (str(document.get("note") or ""), f"Generated by Hawk AI on {generated} UTC.") if p)
    parts.append(f"<p class=\"note\">{e(note)}</p></body></html>")
    return "".join(parts)


def html_to_pdf(markup: str) -> bytes:
    """A4 pages from simple HTML (PyMuPDF's Story)."""

    import pymupdf as fitz  # PyMuPDF, already a dependency (requirements.txt)

    story = fitz.Story(html=markup)
    buffer = io.BytesIO()
    writer = fitz.DocumentWriter(buffer)
    page = fitz.paper_rect("a4")
    area = page + (40, 40, -40, -40)
    more = 1
    pages = 0
    while more and pages < 200:
        device = writer.begin_page(page)
        more, _ = story.place(area)
        story.draw(device)
        writer.end_page()
        pages += 1
    writer.close()
    return buffer.getvalue()


def render(db: Session, row: ReportSchedule, *, at: datetime | None = None) -> tuple[str, bytes, str, str]:
    """(filename, content, content type, the email's text) for one run of a schedule."""

    moment = at or events.now()
    day = moment.strftime("%Y-%m-%d")
    generated = moment.strftime("%Y-%m-%d %H:%M")
    full_html = ""
    if row.report == "value":
        document, report = _value_document(db, row.tenant_id, FREQUENCIES.get(row.frequency, 7), moment)
        if row.format == "html":
            from app.services import value_report_exports as exports

            full_html = exports.html_report(report)
    elif row.report == "compliance":
        document = _compliance_document(db, row.tenant_id)
    else:
        document = _usage_document(db)
    markup = full_html or document_html(document, generated=generated)
    slug = re.sub(r"[^a-z0-9]+", "-", row.report.lower())
    if row.format == "pdf":
        filename, content, media = f"hawk-ai-{slug}-{day}.pdf", html_to_pdf(document_html(document, generated=generated)), "application/pdf"
    else:
        filename, content, media = f"hawk-ai-{slug}-{day}.html", markup.encode("utf-8"), "text/html"
    lines = [
        f"{document.get('title')}: {row.name}",
        str(document.get("subtitle") or ""),
        "",
        f"The report is attached ({row.format.upper()}). It is sent {row.frequency} by the schedule \"{row.name}\" under Settings → Scheduled reports.",
    ]
    return filename, content, media, "\n".join(line for line in lines if line is not None)


def send(db: Session, row: ReportSchedule, *, at: datetime | None = None, mail: Any = None) -> dict[str, Any]:
    """Make the report and email it now. Records the outcome on the schedule; raises nothing."""

    from app.services import mailer

    moment = at or events.now()
    row.last_run_at = moment
    try:
        smtp = mailer.current()
        if not mailer.configured(smtp):
            raise mailer.MailError("No email server is set up (Settings → Email (SMTP)).")
        if mail is None and not mailer.verified(db, smtp):
            raise mailer.MailError("The email settings have not been tested: send a test email under Settings → Email (SMTP) first.")
        filename, content, media, text = render(db, row, at=moment)
        subject = f"Hawk AI: {REPORTS.get(row.report, {}).get('label', row.report)} ({moment:%Y-%m-%d})"
        outcome = (mail or mailer.send_mail)(list(row.recipients or []), subject=subject, text=text, attachments=[(filename, content, media)])
    except Exception as error:  # noqa: BLE001 - said on the schedule, without a password (MailError never has one)
        row.last_status = "failed"
        row.last_error = events.safe_text(str(error) or type(error).__name__, 300)
        regular = next_run(row, moment)
        row.next_run_at = min(regular, moment + RETRY_AFTER)
        return {"ok": False, "error": row.last_error}
    rejected = list((outcome or {}).get("rejected") or [])
    row.last_status = "sent" if not rejected else "partial"
    row.last_error = f"Refused by the mail server: {', '.join(rejected)[:250]}" if rejected else ""
    row.next_run_at = next_run(row, moment)
    return {"ok": True, "rejected": rejected, "filename": filename, "bytes": len(content)}


def run_due(db: Session, *, at: datetime | None = None, mail: Any = None) -> dict[str, int]:
    moment = at or events.now()
    due = list(db.scalars(select(ReportSchedule).where(ReportSchedule.enabled.is_(True), ReportSchedule.next_run_at <= moment).limit(20)))
    sent = failed = 0
    for row in due:
        result = send(db, row, at=moment, mail=mail)
        sent += 1 if result["ok"] else 0
        failed += 0 if result["ok"] else 1
        db.commit()
    return {"sent": sent, "failed": failed}
