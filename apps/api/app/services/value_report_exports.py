"""The POV / value report's exports (app/services/pov_report_service.py, https://docs.cyquake.com/t/licence#pov-report): made from the
report's JSON (live or a frozen snapshot), so an export of a snapshot always shows what was frozen.

- datasheets(): a zip of CSV datasheets, one per section, plus the assumptions;
- html_report(): one standalone printable page (no scripts, light background; the browser's "Save as PDF" makes the
  PDF), in Hawk AI's own look;
- pptx_deck(): an editable PowerPoint deck (16:9, 13.33 × 7.5 in), made with python-pptx, offline.

Both the page and the deck tell the story in the same order: cover; the answer; what we observed; what we detected;
what Hawk AI did; value (ranges and the assumptions); adoption and administrator activity; success criteria; proven
in this POV beside what comes next; next steps. Every page has the same frame: an uppercase kicker, the title, a
short two-colour rule, and a footer band with "Hawk AI", the customer and the page number. Long lists continue on the
next page ("1 of 2"). Hawk AI's colours (the console's: apps/web/src/styles/theme.css and the @theme block of src/app/globals.css).
"""

from __future__ import annotations

import csv
import html
import io
import zipfile
from typing import Any, Iterable

from app.services.pov_report_service import money_text

# The console's brand tokens: the dark background (hsl 224 31% 5%), its card, the orange primary (brand-500) and the
# blue of the console's second glow; the light look's ink and lines.
BRAND_DARK = "0A0D14"
BRAND_PANEL = "141924"
BRAND_ORANGE = "F97316"
BRAND_ORANGE_SOFT = "FB923C"
BRAND_BLUE = "3B82F6"
INK = "131A2A"
MUTED = "5B6577"
LINE = "DCE1EA"
PAPER = "FFFFFF"
PANEL = "F4F6FA"
GOOD = "15803D"
WARN = "B45309"
BAD = "B91C1C"
STATUS_TEXT = {"met": "Met", "not_met": "Not met", "in_progress": "In progress"}
STATUS_COLOUR = {"met": GOOD, "not_met": BAD, "in_progress": WARN}
FONT_HEAD = "Aptos Display"
FONT_BODY = "Aptos"
CSS_FONTS = 'Aptos, "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif'
ROWS_PER_PAGE = 10


def _s(report: dict[str, Any]) -> dict[str, Any]:
    return report.get("sections") or {}


def _n(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:,.0f}" if value.is_integer() else f"{value:,.1f}"
    return "" if value is None else str(value)


def _label(report: dict[str, Any]) -> str:
    return "Proof of Value" if report.get("kind") == "pov" else "Value report"


def _chunks(rows: list[Any], size: int = ROWS_PER_PAGE, *, first: int | None = None, minimum: int = 3) -> list[list[Any]]:
    """Rows split into pages of at most ``size`` (``first`` on the first page, which may share it with tiles), balanced
    so that a continued page never holds only one or two rows: rows move back from the page before it."""
    first = size if first is None else first
    if len(rows) <= first:
        return [list(rows)]
    pages = [list(rows[:first])]
    for i in range(first, len(rows), size):
        pages.append(list(rows[i : i + size]))
    # Even out the continued pages, then make sure the last one is not a stub.
    rest = [row for page in pages[1:] for row in page]
    count = len(pages) - 1
    base, extra = divmod(len(rest), count)
    out, at = [pages[0]], 0
    for i in range(count):
        take = base + (1 if i < extra else 0)
        out.append(rest[at : at + take])
        at += take
    while len(out[-1]) < minimum and len(out[-2]) > minimum:
        out[-1].insert(0, out[-2].pop())
    return out


#: A slide title's size by its length: the largest that keeps it on one line across the 12.1" title box (allowing for
#: a fallback font about 0.6 em wide), else 18 pt on two lines, which still clears the accent rule.
TITLE_SIZES = ((28, 52), (24, 60), (20, 72))


def title_size(title: str) -> int:
    length = len(title or "")
    for size, most in TITLE_SIZES:
        if length <= most:
            return size
    return 18


def _short_source(source: Any, most: int = 120) -> str:
    """An assumption's source as a slide shows it: its first sentence, at most ``most`` characters."""
    text = str(source or "").strip()
    first = text.split(". ")[0].rstrip(".")
    first = first if len(first) <= most else first[: most - 1].rstrip() + "…"
    return first + "."


def _assumption_rows(assumptions: list[dict[str, Any]]) -> list[list[str]]:
    """The deck's assumption rows: "x_low" and "x_expected" together as one row ("5 – 10 minutes"), the others alone."""
    by_key = {a.get("key"): a for a in assumptions}
    rows = []
    for item in assumptions:
        key = str(item.get("key") or "")
        if key.endswith("_expected") and key[: -len("_expected")] + "_low" in by_key:
            continue
        if key.endswith("_low") and key[: -len("_low")] + "_expected" in by_key:
            high = by_key[key[: -len("_low")] + "_expected"]
            label = str(item.get("label") or "").replace(" (low)", "")
            rows.append([label, f"{_n(item.get('value'))} – {_n(high.get('value'))} {item.get('unit', '')}".strip(), _short_source(item.get("source"))])
        else:
            rows.append([str(item.get("label") or ""), f"{_n(item.get('value'))} {item.get('unit', '')}".strip(), _short_source(item.get("source"))])
    return rows


def _money(report: dict[str, Any], value: float) -> str:
    return money_text(float(value or 0), (_s(report).get("value") or {}).get("currency", "USD"))


# ---- The tables every export shares ---------------------------------------------------------------------------------


def tables(report: dict[str, Any]) -> dict[str, tuple[list[str], list[list[Any]]]]:
    """Each datasheet: (header, rows). The HTML page and the deck show the same rows."""
    s = _s(report)
    o, d, a, ad, v = s.get("observed", {}), s.get("detected", {}), s.get("actions", {}), s.get("adoption", {}), s.get("value", {})
    period = report.get("period", {})
    summary = [
        ["Customer", report.get("customer", "")],
        ["Report", report.get("title", "")],
        ["Period start", period.get("start")],
        ["Period end", period.get("end")],
        ["Days", period.get("days")],
        ["Licence", f"{report.get('licence', {}).get('type', '')} {report.get('licence', {}).get('id', '')}".strip()],
        ["Headline", (report.get("headline") or {}).get("sentence", "")],
        *[[k.get("label"), k.get("value")] for k in report.get("kpis") or []],
        ["Generated", report.get("generatedAt")],
        ["Generator version", report.get("generatorVersion")],
        ["Note", report.get("estimateLabel", "")],
    ]
    return {
        "01_executive_summary": (["item", "value"], summary + [["Narrative", " ".join(report.get("narrative") or [])]]),
        "02_adoption": (
            ["metric", "value"],
            [
                ["People covered", ad.get("people")],
                ["Licensed users seen", ad.get("licensedPeople")],
                ["Devices covered", ad.get("devices")],
                ["Browser extension devices", ad.get("extensionDevices")],
                ["Agents registered", ad.get("agents")],
                ["Agent capability tokens", ad.get("capabilityTokens")],
                ["Administrator actions (audit log)", ad.get("adminActions")],
                ["Policy changes", ad.get("policies_changed")],
                ["Approvals handled", ad.get("approvalsHandled")],
                ["AI systems registered in the period", ad.get("aiSystemsRegistered")],
            ],
        ),
        "02b_admin_activity": (["administrator", "actions", "areas"], [[r.get("admin"), r.get("actions"), r.get("areas")] for r in ad.get("admins") or []]),
        "02c_admin_areas": (["area", "actions"], [[r.get("area"), r.get("count")] for r in ad.get("areas") or []]),
        "03_tools_usage": (
            ["tool", "interactions", "people", "blocked", "masked", "warned", "held", "status"],
            [[r.get("name"), r.get("interactions"), r.get("people"), r.get("blocked"), r.get("masked"), r.get("warned"), r.get("held"), r.get("status")] for r in o.get("tools") or []],
        ),
        "03b_discovered_tools": (
            ["tool", "vendor", "status", "sanctioned", "risk_tier", "first_seen", "last_seen"],
            [[r.get("name"), r.get("vendor"), r.get("status"), r.get("sanctioned"), r.get("riskTier"), r.get("firstSeen"), r.get("lastSeen")] for r in o.get("discovered") or []],
        ),
        "03c_departments": (["department", "interactions"], [[r.get("name"), r.get("interactions")] for r in o.get("departments") or []]),
        "03d_teams": (["team", "people"], [[r.get("name"), r.get("people")] for r in o.get("teams") or []]),
        "03e_daily": (["day", "interactions", "protected", "detections"], [[r.get("day"), r.get("interactions"), r.get("protected"), r.get("detections")] for r in o.get("daily") or []]),
        "04_detections": (
            ["detection", "count"],
            [
                *[[f"Sensitive data: {r.get('category')}", r.get("count")] for r in d.get("sensitiveByCategory") or []],
                ["Sensitive data in prompts (total)", d.get("sensitive_total")],
                ["Prompt injection / jailbreak attempts", d.get("injection_attempts")],
                ["Answer-check findings", d.get("outputFindings")],
                *[[f"Answer check: {r.get('check')}", r.get("count")] for r in d.get("outputByCheck") or []],
                ["Policy violations (findings)", d.get("policyViolations")],
                *[[f"Finding: {r.get('category')}", r.get("count")] for r in d.get("findingsByCategory") or []],
                ["Risky integrations", d.get("riskyIntegrations")],
                ["Red-team runs", (d.get("redteam") or {}).get("runs")],
                ["Red-team tests passed", (d.get("redteam") or {}).get("passed")],
                ["Red-team tests failed", (d.get("redteam") or {}).get("failed")],
            ],
        ),
        "05_actions": (
            ["action", "count"],
            [
                ["Blocked", a.get("blocked")],
                ["Masked / redacted", a.get("masked")],
                ["Warned", a.get("warned")],
                ["Held for approval", a.get("held")],
                ["Allowed", a.get("allowed")],
                ["Approvals requested", (a.get("approvals") or {}).get("requested")],
                ["Approvals decided", (a.get("approvals") or {}).get("decided")],
                ["Median minutes to an approval decision", (a.get("approvals") or {}).get("medianMinutes")],
                ["Findings raised", a.get("findingsRaised")],
                ["Remediation actions", a.get("remediationActions")],
                ["Tickets", a.get("tickets")],
            ],
        ),
        "06_value": (
            ["line", "quantity", "what is counted", "formula", "low", "expected", "currency"],
            [[l.get("label"), l.get("quantity"), l.get("quantityLabel"), l.get("formula"), l.get("low"), l.get("expected"), v.get("currency")] for l in v.get("lines") or []]
            + [["Total (estimate)", "", "", "", (v.get("total") or {}).get("low"), (v.get("total") or {}).get("expected"), v.get("currency")]],
        ),
        "06b_assumptions": (
            ["assumption", "value", "unit", "default", "changed", "source"],
            [[x.get("label"), x.get("value"), x.get("unit"), x.get("default"), x.get("custom"), x.get("source")] for x in v.get("assumptions") or []],
        ),
        "07_success_criteria": (["criterion", "evidence", "status"], [[c.get("title"), c.get("evidence"), STATUS_TEXT.get(c.get("status"), c.get("status"))] for c in s.get("criteria") or []]),
        "08_recommendations": (["priority", "recommendation", "detail"], [[r.get("priority"), r.get("title"), r.get("detail")] for r in report.get("recommendations") or []]),
    }


def _csv_cell(value: Any) -> Any:
    # Spreadsheet formula injection: text starting with = + - @ is read as text.
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return "" if value is None else value


def datasheets(report: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, (header, rows) in tables(report).items():
            text = io.StringIO()
            writer = csv.writer(text)
            writer.writerow(header)
            for row in rows:
                writer.writerow([_csv_cell(cell) for cell in row])
            archive.writestr(f"{name}.csv", "﻿" + text.getvalue())
        archive.writestr(
            "README.txt",
            f"Hawk AI {_label(report)} datasheets for {report.get('customer', '')}, "
            f"{(report.get('period') or {}).get('label', '')}.\nGenerated {report.get('generatedAt', '')} "
            f"by report generator {report.get('generatorVersion', '')}.\n{report.get('estimateLabel', '')}\n",
        )
    return buffer.getvalue()


# ---- The printable HTML report ---------------------------------------------------------------------------------------


def _e(value: Any) -> str:
    return html.escape(_n(value), quote=True)


def _table_html(header: list[str], rows: Iterable[list[Any]], *, numeric_from: int = 1, status_col: int | None = None) -> str:
    head = "".join(f'<th class="{"num" if i >= numeric_from else ""}">{html.escape(h)}</th>' for i, h in enumerate(header))
    body = []
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            if status_col is not None and i == status_col:
                key = next((k for k, t in STATUS_TEXT.items() if t == cell), "")
                cells.append(f'<td class="st" style="color:#{STATUS_COLOUR.get(key, MUTED)}">{_e(cell)}</td>')
            else:
                cells.append(f'<td class="{"num" if i >= numeric_from and isinstance(cell, (int, float)) else ""}">{_e(cell)}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    if not body:
        body.append(f'<tr><td colspan="{len(header)}" class="muted">Nothing recorded in this period.</td></tr>')
    return f'<div class="tw"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


def _tiles_html(tiles: list[tuple[str, str, str]]) -> str:
    return '<div class="tiles">' + "".join(
        f'<div class="tile"><b>{html.escape(v)}</b><span class="tl">{html.escape(l)}</span><span class="ts">{html.escape(sub)}</span></div>' for v, l, sub in tiles
    ) + "</div>"


def _list_html(items: Iterable[str]) -> str:
    return "<ul>" + "".join(f"<li>{html.escape(i)}</li>" for i in items) + "</ul>"


def html_report(report: dict[str, Any]) -> str:
    s = _s(report)
    o, d, a, ad, v = s.get("observed", {}), s.get("detected", {}), s.get("actions", {}), s.get("adoption", {}), s.get("value", {})
    t = tables(report)
    customer = report.get("customer", "")
    label = _label(report)
    pages: list[tuple[str, str, str]] = []  # (kicker, title, body)

    def page(kicker: str, title: str, body: str) -> None:
        pages.append((kicker, title, body))

    head = report.get("headline") or {}
    kpi_tiles = [(k.get("display", ""), k.get("label", ""), k.get("sub", "")) for k in report.get("kpis") or []]
    page(head.get("kicker", ""), head.get("sentence", ""), _tiles_html(kpi_tiles) + "".join(f"<p>{html.escape(p)}</p>" for p in report.get("narrative") or []) + f'<p class="note">{html.escape(report.get("estimateLabel", ""))}</p>')
    tool_rows = [[r[0], r[1], r[2], r[3] + r[4], r[7]] for r in t["03_tools_usage"][1]]
    obs_tiles = [
        (_n(o.get("interactions")), "AI interactions", f"over {_n(report.get('period', {}).get('days'))} days"),
        (_n(o.get("tools_seen")), "AI tools seen", f"{_n(o.get('newTools'))} new in the period"),
        (_n(o.get("unsanctioned_count")), "Not sanctioned", f"{_n(o.get('highRisk'))} rated high risk"),
        (_n((o.get("ai_systems") or {}).get("total")), "AI systems registered", f"{_n((o.get('ai_systems') or {}).get('new'))} new in the period"),
    ]
    chunks = _chunks(tool_rows, 12, first=10)
    for i, chunk in enumerate(chunks):
        part = f" · {i + 1} of {len(chunks)}" if len(chunks) > 1 else ""
        page(f"What we observed{part}", "The AI tools in use, and who used them", (_tiles_html(obs_tiles) if i == 0 else "") + _table_html(["Tool", "Interactions", "People", "Protected", "Status"], chunk, status_col=None))
    unsanctioned = [[r[0], r[1], r[2], r[4]] for r in t["03b_discovered_tools"][1] if not r[3]]
    if unsanctioned or o.get("departments") or o.get("teams"):
        body = "<h3>Shadow AI: tools in use without being sanctioned</h3>" + _table_html(["Tool", "Vendor", "Status", "Risk"], unsanctioned[:ROWS_PER_PAGE], numeric_from=9)
        body += '<div class="cols"><div><h3>By department</h3>' + _table_html(["Department", "Interactions"], t["03c_departments"][1][:6]) + "</div>"
        body += "<div><h3>By team</h3>" + _table_html(["Team", "People"], t["03d_teams"][1][:6]) + "</div></div>"
        body += f'<p class="muted">Agents registered: {_e(ad.get("agents"))} · MCP tool calls seen: {_e(o.get("mcpEvents"))} · agent actions seen: {_e(o.get("agentEvents"))}</p>'
        page("What we observed", "Shadow AI, departments and teams", body)
    det_tiles = [
        (_n(d.get("sensitive_total")), "Sensitive data in prompts", f"{_n(len(d.get('sensitiveByCategory') or []))} categories"),
        (_n(d.get("injection_attempts")), "Injection / jailbreak", f"{_n(d.get('injectionStopped'))} stopped"),
        (_n(d.get("outputFindings")), "Answer-check findings", f"of {_n(d.get('outputChecked'))} answers checked"),
        (_n(d.get("policyViolations")), "Policy violations", f"{_n(d.get('riskyIntegrations'))} risky integrations"),
    ]
    page("What we detected", "What Hawk AI found in prompts, answers and integrations", _tiles_html(det_tiles) + _table_html(["Detection", "Count"], t["04_detections"][1][:ROWS_PER_PAGE + 2]))
    act_tiles = [
        (_n(a.get("blocked")), "Blocked", "before the prompt was sent"),
        (_n(a.get("masked")), "Masked", "sensitive data replaced, prompt sent"),
        (_n(a.get("warned")), "Warned", "the person was coached"),
        (_n(a.get("held")), "Held for approval", f"median decision {_n((a.get('approvals') or {}).get('medianMinutes')) or '—'} min"),
    ]
    page(
        "What Hawk AI did",
        "Every decision made inline, before data left the browser",
        _tiles_html(act_tiles) + _table_html(["Action", "Count"], t["05_actions"][1]),
    )
    total = v.get("total") or {}
    value_tiles = [(f"{_money(report, total.get('low', 0))} – {_money(report, total.get('expected', 0))}", "Estimated value", "low – expected; an estimate, not a measured saving")]
    value_body = _tiles_html(value_tiles) + _table_html(
        ["Line", "Counted", "Formula", "Low", "Expected"],
        [[l.get("label"), f"{_n(l.get('quantity'))} {l.get('quantityLabel', '')}", l.get("formula"), _money(report, l.get("low", 0)), _money(report, l.get("expected", 0))] for l in v.get("lines") or []],
        numeric_from=3,
    )
    page("Value", "What this is worth, conservatively", value_body + f'<p class="note">{html.escape(v.get("label", ""))}</p>')
    groups = _chunks(t["06b_assumptions"][1], 12)
    for i, chunk in enumerate(groups):
        part = f" · {i + 1} of {len(groups)}" if len(groups) > 1 else ""
        page(f"Value · assumptions{part}", "Every assumption, with its source", _table_html(["Assumption", "Value", "Unit", "Source"], [[r[0], r[1], r[2], r[5]] for r in chunk], numeric_from=1))
    adm_tiles = [
        (_n(ad.get("people")), "People covered", f"{_n(ad.get('licensedPeople'))} licensed users seen"),
        (_n(ad.get("devices")), "Devices", f"{_n(ad.get('extensionDevices'))} with the browser extension"),
        (_n(ad.get("adminActions")), "Administrator actions", "from the audit log"),
        (_n(ad.get("policies_changed")), "Policy changes", f"{_n(ad.get('approvalsHandled'))} approvals handled"),
    ]
    page("Adoption", "Who used Hawk AI, and what administrators did", _tiles_html(adm_tiles) + _table_html(["Administrator", "Actions", "Areas"], t["02b_admin_activity"][1][:8]))
    crit = t["07_success_criteria"][1]
    crit_pages = _chunks(crit)
    for i, chunk in enumerate(crit_pages):
        part = f" · {i + 1} of {len(crit_pages)}" if len(crit_pages) > 1 else ""
        page(f"Success criteria{part}", "What we set out to prove", _table_html(["Criterion", "Evidence from the data", "Status"], chunk, numeric_from=9, status_col=2))
    proven = report.get("proven") or ["The POV is still running: what is proven appears here as the data comes in."]
    page(
        f"{label}",
        "From proof to production",
        f'<div class="cols"><div><h3 class="acc">Proven in this {"POV" if report.get("kind") == "pov" else "period"}</h3>{_list_html(proven)}</div>'
        f'<div><h3 class="acc">What comes next</h3>{_list_html(report.get("comesNext") or [])}</div></div>',
    )
    recs = "".join(f'<tr><td class="pri pri-{html.escape(r.get("priority", ""))}">{html.escape(r.get("priority", "").title())}</td><td><b>{html.escape(r.get("title", ""))}</b><div class="muted">{html.escape(r.get("detail", ""))}</div></td></tr>' for r in report.get("recommendations") or [])
    page("Next steps", "From here", _list_html(report.get("nextSteps") or []) + f'<h3>Recommendations from the findings</h3><div class="tw"><table><tbody>{recs}</tbody></table></div>')

    total_pages = len(pages) + 1
    body = [
        f'<section class="cover"><div class="brand">Hawk AI</div><div class="ck">{html.escape(label.upper())}</div>'
        f'<h1>{html.escape(customer)}</h1><div class="rule"><i></i><i></i></div>'
        f'<p class="cs">{html.escape(report.get("title", ""))} · {html.escape(report.get("period", {}).get("label", ""))}</p>'
        f'<p class="cm">Generated {html.escape(str(report.get("generatedAt", ""))[:10])} · report generator {html.escape(str(report.get("generatorVersion", "")))}</p>'
        f'<footer class="band"><span>Hawk AI</span><span>{html.escape(customer)} · {html.escape(label)}</span><span>1 / {total_pages}</span></footer></section>'
    ]
    for number, (kicker, title, content) in enumerate(pages, start=2):
        body.append(
            f'<section class="page"><div class="ck">{html.escape(kicker.upper())}</div><h2>{html.escape(title)}</h2><div class="rule"><i></i><i></i></div>'
            f'<div class="content">{content}</div>'
            f'<footer class="band"><span>Hawk AI</span><span>{html.escape(customer)} · {html.escape(label)}</span><span>{number} / {total_pages}</span></footer></section>'
        )
    css = f"""
  :root {{ --ink:#{INK}; --muted:#{MUTED}; --line:#{LINE}; --panel:#{PANEL}; --orange:#{BRAND_ORANGE}; --blue:#{BRAND_BLUE}; --dark:#{BRAND_DARK}; }}
  * {{ box-sizing: border-box; }}
  html, body {{ overflow-x: hidden; }}
  body {{ margin: 0; background: #e9ecf2; color: var(--ink); font: 14px/1.5 {CSS_FONTS}; overflow-wrap: anywhere; }}
  /* On screen the pages are fluid (up to about 1100px, never wider than the window); printed, they are A4 landscape. */
  section {{ position: relative; width: calc(100% - 24px); max-width: 1100px; min-height: 560px; margin: 12px auto; padding: clamp(18px, 4vw, 48px) clamp(16px, 4vw, 56px) 72px; background: #fff; overflow: hidden; break-after: page; page-break-after: always; }}
  .tw {{ max-width: 100%; overflow-x: auto; }}
  .cover {{ background: var(--dark); color: #fff; display: flex; flex-direction: column; justify-content: center; }}
  .cover .brand {{ position: absolute; top: 14mm; left: 16mm; font-weight: 700; letter-spacing: .04em; color: var(--orange); }}
  .cover h1 {{ font-size: clamp(28px, 5vw, 40px); line-height: 1.15; margin: 6px 0 0; }}
  .cover .cs {{ font-size: 18px; color: #cbd5e1; margin: 18px 0 4px; }} .cover .cm {{ color: #94a3b8; font-size: 12px; }}
  .ck {{ font-size: 11px; letter-spacing: .14em; color: var(--orange); font-weight: 600; text-transform: uppercase; }}
  h2 {{ font-size: clamp(20px, 3.2vw, 28px); line-height: 1.2; margin: 6px 0 0; }} h3 {{ font-size: 13px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin: 16px 0 6px; }}
  h3.acc {{ color: var(--orange); }}
  .rule {{ display: flex; gap: 0; margin: 10px 0 16px; }} .rule i {{ display: block; width: 72px; height: 3px; background: var(--orange); }} .rule i + i {{ background: var(--blue); }}
  .tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr)); gap: 10px; margin: 4px 0 14px; }}
  .tile {{ border: 1px solid var(--line); background: var(--panel); border-radius: 10px; padding: 12px 10px; text-align: center; }}
  .tile b {{ display: block; font-size: clamp(22px, 3vw, 28px); line-height: 1.15; }} .tile .tl {{ display: block; font-size: 10.5px; letter-spacing: .1em; text-transform: uppercase; color: var(--muted); margin-top: 4px; }}
  .tile .ts {{ display: block; font-size: 11.5px; color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }} th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }}
  th {{ font-size: 10.5px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); background: var(--panel); font-weight: 600; }}
  td.num, th.num {{ text-align: right; }} td.st {{ font-weight: 700; text-align: center; white-space: nowrap; }}
  .pri {{ width: 80px; font-weight: 700; }} .pri-high {{ color: #{BAD}; }} .pri-medium {{ color: #{WARN}; }} .pri-low {{ color: #{GOOD}; }}
  .cols {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr)); gap: 18px; }} ul {{ margin: 6px 0; padding-left: 18px; }} li {{ margin: 4px 0; }}
  .muted {{ color: var(--muted); }} .note {{ color: var(--muted); font-size: 11.5px; font-style: italic; }}
  .band {{ position: absolute; left: 0; right: 0; bottom: 0; display: flex; flex-wrap: wrap; gap: 4px 12px; justify-content: space-between; padding: 8px clamp(16px, 4vw, 56px); font-size: 11px; background: var(--dark); color: #cbd5e1; }}
  .band span:first-child {{ color: var(--orange); font-weight: 700; }}
  @page {{ size: A4 landscape; margin: 0; }}
  @media print {{
    html, body {{ overflow: visible; background: #fff; }}
    section {{ width: 297mm; max-width: none; height: 210mm; min-height: 0; margin: 0; padding: 14mm 16mm 22mm; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .tiles {{ grid-template-columns: repeat(4, 1fr); }} .cols {{ grid-template-columns: 1fr 1fr; }} .tw {{ overflow: visible; }}
    h2 {{ font-size: 28px; }} .tile b {{ font-size: 28px; }} .cover h1 {{ font-size: 40px; }} .band {{ padding: 8px 16mm; }}
    tr {{ break-inside: avoid; }}
  }}
"""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(customer)} — Hawk AI {html.escape(label)}</title><style>{css}</style></head><body>" + "".join(body) + "</body></html>"
    )


# ---- The PowerPoint deck -----------------------------------------------------------------------------------------------


def pptx_deck(report: dict[str, Any]) -> bytes:
    from pptx import Presentation
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
    from pptx.util import Inches, Pt

    s = _s(report)
    o, d, a, ad, v = s.get("observed", {}), s.get("detected", {}), s.get("actions", {}), s.get("adoption", {}), s.get("value", {})
    t = tables(report)
    customer = report.get("customer", "")
    label = _label(report)
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]
    prs.core_properties.title = f"{customer} — Hawk AI {label}"
    prs.core_properties.author = "Hawk AI"
    state = {"page": 0}

    def rgb(hex_text: str) -> RGBColor:
        return RGBColor.from_string(hex_text)

    def text(slide, x, y, w, h, value, *, size=14, colour=INK, bold=False, font=FONT_BODY, align=None, spacing=None, anchor=None, italic=False):
        box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
        frame = box.text_frame
        frame.word_wrap = True
        frame.margin_left = frame.margin_right = 0
        if anchor:
            frame.vertical_anchor = anchor
        lines = value if isinstance(value, list) else [value]
        for i, line in enumerate(lines):
            para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
            run = para.add_run()
            run.text = str(line)
            run.font.size = Pt(size)
            run.font.bold = bold
            run.font.italic = italic
            run.font.name = font
            run.font.color.rgb = rgb(colour)
            if align:
                para.alignment = align
            if spacing:
                run.font._element.set("spc", str(int(spacing * 100)))
        return box

    def rect(slide, x, y, w, h, fill, line=None):
        shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
        shape.fill.solid()
        shape.fill.fore_color.rgb = rgb(fill)
        if line:
            shape.line.color.rgb = rgb(line)
            shape.line.width = Pt(0.75)
        else:
            shape.line.fill.background()
        shape.shadow.inherit = False
        return shape

    def footer(slide):
        state["page"] += 1
        rect(slide, 0, 7.05, 13.333, 0.45, BRAND_DARK)
        text(slide, 0.6, 7.12, 3, 0.3, "Hawk AI", size=10, colour=BRAND_ORANGE, bold=True)
        text(slide, 3.6, 7.12, 6.1, 0.3, f"{customer} · {label}", size=10, colour="CBD5E1", align=PP_ALIGN.CENTER)
        text(slide, 10.7, 7.12, 2.03, 0.3, str(state["page"]), size=10, colour="CBD5E1", align=PP_ALIGN.RIGHT)

    def page(kicker: str, title: str):
        slide = prs.slides.add_slide(blank)
        slide.background.fill.solid()
        slide.background.fill.fore_color.rgb = rgb(PAPER)
        text(slide, 0.6, 0.35, 12.1, 0.3, kicker.upper(), size=10, colour=BRAND_ORANGE, bold=True, spacing=1.5)
        box = text(slide, 0.6, 0.6, 12.1, 0.78, title, size=title_size(title), colour=INK, font=FONT_HEAD, anchor=MSO_ANCHOR.TOP)
        box.text_frame.margin_top = box.text_frame.margin_bottom = 0
        rect(slide, 0.6, 1.47, 1.0, 0.04, BRAND_ORANGE)
        rect(slide, 1.6, 1.47, 1.0, 0.04, BRAND_BLUE)
        footer(slide)
        return slide

    def tiles(slide, items, *, y=1.75, per_row=4, h=1.6):
        width = (12.1 - (per_row - 1) * 0.2) / per_row
        for i, (value, name, sub) in enumerate(items):
            x = 0.6 + (i % per_row) * (width + 0.2)
            top = y + (i // per_row) * (h + 0.2)
            rect(slide, x, top, width, h, PANEL, LINE)
            # The number, its label and the line under it, spread over the tile's height (a short tile keeps all three inside).
            pad = 0.08 if h < 1.3 else 0.12
            text(slide, x + 0.1, top + pad, width - 0.2, h * 0.5 - pad, value, size=(30 if h >= 1.3 else 26) if len(value) < 12 else 22, colour=INK, font=FONT_HEAD, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
            text(slide, x + 0.1, top + h * 0.52, width - 0.2, 0.25, name.upper(), size=9, colour=MUTED, align=PP_ALIGN.CENTER, spacing=1)
            text(slide, x + 0.1, top + h * 0.52 + 0.27, width - 0.2, 0.28, sub, size=10, colour=MUTED, align=PP_ALIGN.CENTER)

    def table(slide, header, rows, *, y=1.75, widths=None, status_col=None, row_h=0.4, size=10):
        rows = rows or [["Nothing recorded in this period."] + [""] * (len(header) - 1)]
        shape = slide.shapes.add_table(len(rows) + 1, len(header), Inches(0.6), Inches(y), Inches(12.1), Inches(row_h * (len(rows) + 1)))
        grid = shape.table
        widths = widths or [12.1 / len(header)] * len(header)
        for i, w in enumerate(widths):
            grid.columns[i].width = Inches(w)
        for c, name in enumerate(header):
            cell = grid.cell(0, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = rgb(PANEL)
            cell.text = name.upper()
            run = cell.text_frame.paragraphs[0].runs[0]
            run.font.size, run.font.color.rgb, run.font.name, run.font.bold = Pt(9), rgb(MUTED), FONT_BODY, True
        for r, row in enumerate(rows, start=1):
            for c, value in enumerate(row):
                cell = grid.cell(r, c)
                cell.fill.solid()
                cell.fill.fore_color.rgb = rgb(PAPER)
                cell.text = _n(value)[:220]
                run = cell.text_frame.paragraphs[0].runs[0] if cell.text_frame.paragraphs[0].runs else None
                if run is None:
                    continue
                run.font.size, run.font.name = Pt(size + 1 if c == 0 else size), FONT_BODY
                run.font.color.rgb = rgb(INK if c == 0 else MUTED)
                if isinstance(value, (int, float)):
                    cell.text_frame.paragraphs[0].alignment = PP_ALIGN.RIGHT
                if status_col is not None and c == status_col:
                    key = next((k for k, txt in STATUS_TEXT.items() if txt == value), "")
                    run.font.color.rgb = rgb(STATUS_COLOUR.get(key, MUTED))
                    run.font.bold = True
                    cell.text_frame.paragraphs[0].alignment = PP_ALIGN.CENTER
        return shape

    def bullets(slide, items, x, y, w, h, size=14):
        box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
        frame = box.text_frame
        frame.word_wrap = True
        for i, item in enumerate(items):
            para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
            para.space_after = Pt(8)
            run = para.add_run()
            run.text = f"▸  {item}"
            run.font.size, run.font.name, run.font.color.rgb = Pt(size), FONT_BODY, rgb(INK)

    # 1 — Cover (dark, the console's own look)
    cover = prs.slides.add_slide(blank)
    cover.background.fill.solid()
    cover.background.fill.fore_color.rgb = rgb(BRAND_DARK)
    text(cover, 0.6, 0.5, 6, 0.4, "Hawk AI", size=16, colour=BRAND_ORANGE, bold=True)
    text(cover, 0.6, 2.3, 12, 0.35, label.upper(), size=12, colour=BRAND_ORANGE_SOFT, bold=True, spacing=2)
    text(cover, 0.6, 2.7, 12, 1.2, customer, size=44, colour="FFFFFF", font=FONT_HEAD)
    rect(cover, 0.6, 3.95, 1.3, 0.05, BRAND_ORANGE)
    rect(cover, 1.9, 3.95, 1.3, 0.05, BRAND_BLUE)
    text(cover, 0.6, 4.2, 12, 0.5, f"{report.get('title', '')} · {report.get('period', {}).get('label', '')}", size=18, colour="CBD5E1")
    text(cover, 0.6, 4.75, 12, 0.4, f"Generated {str(report.get('generatedAt', ''))[:10]} from Hawk AI's usage data and audit log", size=12, colour="94A3B8")
    footer(cover)

    # 2 — The answer
    head = report.get("headline") or {}
    answer = page(head.get("kicker", ""), head.get("sentence", ""))
    tiles(answer, [(k.get("display", ""), k.get("label", ""), k.get("sub", "")) for k in report.get("kpis") or []])
    text(answer, 0.6, 3.6, 12.1, 3.0, (report.get("narrative") or [])[:5], size=13, colour=INK)
    text(answer, 0.6, 6.6, 12.1, 0.35, report.get("estimateLabel", ""), size=9, colour=MUTED, italic=True)

    # 3 — What we observed
    obs = [
        (_n(o.get("interactions")), "AI interactions", f"over {_n(report.get('period', {}).get('days'))} days"),
        (_n(o.get("tools_seen")), "AI tools seen", f"{_n(o.get('newTools'))} new in the period"),
        (_n(o.get("unsanctioned_count")), "Not sanctioned", f"{_n(o.get('highRisk'))} rated high risk"),
        (_n((o.get("ai_systems") or {}).get("total")), "AI systems registered", f"{_n(ad.get('agents'))} agents · {_n(o.get('mcpEvents'))} MCP calls"),
    ]
    tool_rows = [[r[0], r[1], r[2], r[3] + r[4], r[7]] for r in t["03_tools_usage"][1]]
    tool_pages = _chunks(tool_rows, 12, first=10)
    count = len(tool_pages)
    for i, chunk in enumerate(tool_pages, start=1):
        slide = page(f"What we observed{f' · {i} of {count}' if count > 1 else ''}", "The AI tools in use, and who used them")
        if i == 1:
            tiles(slide, obs, h=1.1)
            table(slide, ["Tool", "Interactions", "People", "Protected", "Status"], chunk, y=3.05, widths=[4.5, 2.0, 1.6, 1.8, 2.2], row_h=0.34)
        else:
            table(slide, ["Tool", "Interactions", "People", "Protected", "Status"], chunk, widths=[4.5, 2.0, 1.6, 1.8, 2.2])
    unsanctioned = [[r[0], r[1], r[2], r[4]] for r in t["03b_discovered_tools"][1] if not r[3]]
    shadow_pages = _chunks(unsanctioned, 12) if unsanctioned else []
    for i, chunk in enumerate(shadow_pages):
        part = f" · {i + 1} of {len(shadow_pages)}" if len(shadow_pages) > 1 else ""
        slide = page(f"What we observed · shadow AI{part}", "AI tools in use without being sanctioned")
        table(slide, ["Tool", "Vendor", "Status", "Risk"], chunk, widths=[4.6, 3.2, 2.2, 2.1])

    # 4 — What we detected
    detected = page("What we detected", "What Hawk AI found in prompts, answers and integrations")
    tiles(
        detected,
        [
            (_n(d.get("sensitive_total")), "Sensitive data", f"{_n(len(d.get('sensitiveByCategory') or []))} categories"),
            (_n(d.get("injection_attempts")), "Injection / jailbreak", f"{_n(d.get('injectionStopped'))} stopped"),
            (_n(d.get("outputFindings")), "Answer-check findings", f"of {_n(d.get('outputChecked'))} answers"),
            (_n(d.get("policyViolations")), "Policy violations", f"{_n(d.get('riskyIntegrations'))} risky integrations"),
        ],
        h=1.35,
    )
    det_rows = [[f"Sensitive data: {r.get('category')}", r.get("count")] for r in d.get("sensitiveByCategory") or []]
    det_rows += [[f"Finding: {r.get('category')}", r.get("count")] for r in d.get("findingsByCategory") or []]
    rt = d.get("redteam") or {}
    if rt.get("runs"):
        det_rows.append([f"Red team: {rt.get('runs')} runs, tests passed / failed", f"{rt.get('passed')} / {rt.get('failed')}"])
    table(detected, ["Detection", "Count"], det_rows[:7], y=3.35, widths=[9.6, 2.5])

    # 5 — What Hawk AI did
    did = page("What Hawk AI did", "Every decision made inline, before data left the browser")
    approvals = a.get("approvals") or {}
    median = approvals.get("medianMinutes")
    tiles(
        did,
        [
            (_n(a.get("blocked")), "Blocked", "before the prompt was sent"),
            (_n(a.get("masked")), "Masked", "sensitive data replaced"),
            (_n(a.get("warned")), "Warned", "the person was coached"),
            (_n(a.get("held")), "Held for approval", f"median decision {_n(median)} min" if median is not None else "no approvals yet"),
            (_n(a.get("findingsRaised")), "Findings raised", "triaged automatically"),
            (_n(a.get("remediationActions")), "Remediation actions", f"{_n(a.get('tickets'))} tickets"),
        ],
        per_row=3,
        h=2.3,
    )

    # 6 — Value
    value = page("Value", "What this is worth, conservatively")
    total = v.get("total") or {}
    tiles(value, [(f"{_money(report, total.get('low', 0))} – {_money(report, total.get('expected', 0))}", "Estimated value", "low – expected · an estimate, not a measured saving")], per_row=1, h=1.4)
    table(
        value,
        ["Line", "Counted", "Low", "Expected"],
        [[l.get("label"), f"{_n(l.get('quantity'))} {l.get('quantityLabel', '')}", _money(report, l.get("low", 0)), _money(report, l.get("expected", 0))] for l in v.get("lines") or []],
        y=3.4,
        widths=[4.0, 4.5, 1.8, 1.8],
    )
    text(value, 0.6, 6.55, 12.1, 0.4, "Formulas and every assumption, with its source, on the next slide. Change them under Reports → POV report → Assumptions.", size=10, colour=MUTED, italic=True)
    # The assumptions on one slide: a low/expected pair as one row, each source's first sentence (the full text is in
    # the printable report and the CSV).
    assumption_rows = _assumption_rows(v.get("assumptions") or [])
    groups = _chunks(assumption_rows, 10)
    for i, chunk in enumerate(groups):
        part = f" · {i + 1} of {len(groups)}" if len(groups) > 1 else ""
        slide = page(f"Value · assumptions{part}", "Every assumption, with its source")
        table(slide, ["Assumption", "Value", "Source"], chunk, widths=[4.3, 1.9, 5.9], row_h=0.5, size=9)

    # 7 — Adoption and administrator activity
    adoption = page("Adoption", "Who used Hawk AI, and what administrators did")
    tiles(
        adoption,
        [
            (_n(ad.get("people")), "People covered", f"{_n(ad.get('licensedPeople'))} licensed users seen"),
            (_n(ad.get("devices")), "Devices", f"{_n(ad.get('extensionDevices'))} with the extension"),
            (_n(ad.get("adminActions")), "Admin actions", "from the audit log"),
            (_n(ad.get("policies_changed")), "Policy changes", f"{_n(ad.get('approvalsHandled'))} approvals handled"),
        ],
        h=1.35,
    )
    table(adoption, ["Administrator", "Actions", "Areas"], t["02b_admin_activity"][1][:6], y=3.35, widths=[4.6, 1.6, 5.9])

    # Success criteria
    crit = t["07_success_criteria"][1]
    crit_pages = _chunks(crit, 8)
    for i, chunk in enumerate(crit_pages):
        part = f" · {i + 1} of {len(crit_pages)}" if len(crit_pages) > 1 else ""
        slide = page(f"Success criteria{part}", "What we set out to prove")
        table(slide, ["Criterion", "Evidence from the data", "Status"], chunk, widths=[5.0, 5.4, 1.7], status_col=2)

    # 8 — Proven and what comes next
    both = page(label, "From proof to production")
    text(both, 0.6, 1.75, 5.9, 0.3, f"PROVEN IN THIS {'POV' if report.get('kind') == 'pov' else 'PERIOD'}", size=10, colour=BRAND_ORANGE, bold=True, spacing=1)
    bullets(both, (report.get("proven") or ["The POV is still running: what is proven appears here as the data comes in."])[:6], 0.6, 2.1, 5.9, 4.6, size=13)
    text(both, 7.0, 1.75, 5.7, 0.3, "WHAT COMES NEXT", size=10, colour=BRAND_BLUE, bold=True, spacing=1)
    bullets(both, (report.get("comesNext") or [])[:6], 7.0, 2.1, 5.7, 4.6, size=13)

    # 9 — Next steps
    steps = page("Next steps", "From here")
    bullets(steps, (report.get("nextSteps") or [])[:7], 0.6, 1.8, 12.1, 5.0, size=18)

    out = io.BytesIO()
    prs.save(out)
    return out.getvalue()
