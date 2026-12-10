"use client";

import { useCallback, useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { AppShell } from "@/components/app-shell";
import { saveBlob } from "@/components/licence-tools";
import { PageHeader } from "@/components/page-header";
import { SimpleTable } from "@/components/simple-table";
import { api } from "@/lib/api";
import { errorMessageFrom, lastDayOf } from "@/lib/licence";
import {
  assumptionChanges,
  assumptionProblem,
  criterionStatusLabel,
  customCriteria,
  moneyText,
  periodInputs,
  rangeText,
  snapshotLine,
} from "@/lib/value-report";
import type { Criterion, ValueReport, ValueReportExportFormat, ValueReportSettings, ValueReportSnapshot } from "@/lib/value-report";

/**
 * Reports → POV / value report (/settings/guide/licence#pov-report): the answer first, then what Hawk AI observed,
 * detected and did, what it is worth (a range, from assumptions an admin can change, each with its source), the
 * success criteria, adoption and admin activity, what is proven and what comes next. Live for any period, or a frozen
 * snapshot (the final one at the POV's end, daily interim ones, or one an admin makes); exported as a printable report,
 * an editable deck and CSV datasheets. Owners and admins; it stays open after a POV licence ends.
 */
export default function ValueReportPage() {
  const [report, setReport] = useState<ValueReport | null>(null);
  const [settings, setSettings] = useState<ValueReportSettings | null>(null);
  const [snapshots, setSnapshots] = useState<ValueReportSnapshot[]>([]);
  const [viewing, setViewing] = useState<string>("live");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState<{ text: string; kind: "" | "ok" | "error" }>({ text: "", kind: "" });

  const failed = (error: unknown, fallback: string) => setMessage({ text: errorMessageFrom(error instanceof Error ? error.message : "", fallback), kind: "error" });

  const loadLive = useCallback(async (from?: string, to?: string) => {
    const next = await api.getValueReport(from, to);
    setReport(next);
    const inputs = periodInputs(next.period);
    setStart(inputs.start);
    setEnd(inputs.end);
  }, []);

  const loadSide = useCallback(async () => {
    const [nextSettings, list] = await Promise.all([api.getValueReportSettings(), api.listValueReportSnapshots()]);
    setSettings(nextSettings);
    setSnapshots(list.items);
  }, []);

  useEffect(() => {
    loadLive().catch((error) => failed(error, "The report is unavailable."));
    loadSide().catch(() => undefined);
  }, [loadLive, loadSide]);

  async function run(label: string, work: () => Promise<void>, fallback: string) {
    setBusy(label);
    setMessage({ text: "", kind: "" });
    try {
      await work();
    } catch (error) {
      failed(error, fallback);
    } finally {
      setBusy("");
    }
  }

  const showPeriod = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    run("period", async () => {
      setViewing("live");
      await loadLive(start, end);
    }, "The report for this period is unavailable.");
  };

  const open = (id: string) =>
    run("open", async () => {
      if (id === "live") {
        setViewing("live");
        await loadLive(start, end);
        return;
      }
      const snapshot = await api.getValueReportSnapshot(id);
      setViewing(id);
      setReport(snapshot.report);
    }, "This snapshot is unavailable.");

  const freeze = () =>
    run("freeze", async () => {
      const made = await api.createValueReportSnapshot(start, end);
      setSnapshots((before) => [made, ...before.filter((item) => item.id !== made.id)]);
      setViewing(made.id);
      setReport(made.report);
      setMessage({ text: "Snapshot saved: it keeps this report as it is now.", kind: "ok" });
    }, "The snapshot could not be saved.");

  const download = (format: ValueReportExportFormat) =>
    run(`export-${format}`, async () => {
      const blob = await api.downloadValueReport(format, viewing === "live" ? { start, end } : { snapshotId: viewing });
      const extension = format === "html" ? "html" : format === "pptx" ? "pptx" : "zip";
      const day = report?.period.start.slice(0, 10) ?? "report";
      saveBlob(blob, `hawk-ai-${report?.kind === "pov" ? "pov" : "value"}-report-${day}.${extension}`);
    }, "The export could not be made.");

  const settingsSaved = async (body: { assumptions?: Record<string, number | null>; criteria?: Criterion[] }) => {
    const next = await api.saveValueReportSettings(body);
    setSettings(next);
    if (viewing === "live") await loadLive(start, end);
    setMessage({ text: "Saved. The live report uses it now; snapshots keep what they were made with.", kind: "ok" });
  };

  const ended = report?.licence.type === "pov" && report.licence.ended;

  return (
    <AppShell>
      <div className="space-y-5" data-ui="value-report">
        <PageHeader
          eyebrow="Reports"
          title={report?.title ?? "POV / value report"}
          description="What Hawk AI observed, detected and did, what it is worth as an estimate you can adjust, and the success criteria. Export it as a printable report, an editable deck or CSV datasheets."
          actions={
            <>
              <ExportButton label="Printable report" busy={busy === "export-html"} onClick={() => download("html")} disabled={!report} />
              <ExportButton label="Deck (.pptx)" busy={busy === "export-pptx"} onClick={() => download("pptx")} disabled={!report} />
              <ExportButton label="Datasheets (CSV)" busy={busy === "export-zip"} onClick={() => download("zip")} disabled={!report} />
            </>
          }
        />

        {ended && report?.licence.povEnd ? (
          <p role="status" data-ui="pov-ended-note" className="rounded-xl border border-blue-900/60 bg-blue-950/40 px-4 py-3 text-sm text-blue-200">
            POV ended on {lastDayOf(report.licence.povEnd)}: the report is available, and its final snapshot is kept.
          </p>
        ) : null}

        <section className="rounded-xl border border-white/[0.08] bg-[#0a0f16] p-4 sm:p-5" data-ui="value-report-controls">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
            <form onSubmit={showPeriod} className="flex flex-wrap items-end gap-3">
              <label className="text-xs text-slate-400" htmlFor="value-report-start">
                From
                <input id="value-report-start" type="date" value={start} onChange={(e) => setStart(e.target.value)} className={field} />
              </label>
              <label className="text-xs text-slate-400" htmlFor="value-report-end">
                To (inclusive)
                <input id="value-report-end" type="date" value={end} onChange={(e) => setEnd(e.target.value)} className={field} />
              </label>
              <button type="submit" disabled={Boolean(busy)} className={secondaryButton}>
                Show this period
              </button>
              <button type="button" onClick={freeze} disabled={Boolean(busy)} className={primaryButton}>
                {busy === "freeze" ? "Saving…" : "Save a snapshot"}
              </button>
            </form>
            <label className="text-xs text-slate-400" htmlFor="value-report-viewing">
              Showing
              <select id="value-report-viewing" value={viewing} onChange={(e) => open(e.target.value)} className={`${field} lg:w-[26rem]`}>
                <option value="live">Live: as of now</option>
                {snapshots.map((item) => (
                  <option key={item.id} value={item.id}>
                    {snapshotLine(item)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <p role="status" aria-live="polite" className={`mt-2 min-h-5 text-[13px] ${message.kind === "error" ? "text-red-400" : message.kind === "ok" ? "text-emerald-400" : "text-slate-500"}`}>
            {message.text}
          </p>
        </section>

        {!report && !message.text ? <p className="text-sm text-slate-500">Loading…</p> : null}
        {report ? <ReportBody report={report} /> : null}

        {settings ? <AssumptionsPanel settings={settings} onSave={settingsSaved} /> : null}
        {settings ? <CriteriaPanel settings={settings} onSave={settingsSaved} /> : null}
        <SnapshotsPanel snapshots={snapshots} viewing={viewing} onOpen={open} />
      </div>
    </AppShell>
  );
}

const field = "mt-1 block w-full min-w-0 rounded-lg border border-white/[0.1] bg-[#07090d] px-3 py-2 text-sm text-slate-100";
const primaryButton = "min-h-[38px] rounded-lg bg-brand-500 px-4 text-sm font-semibold text-black disabled:opacity-60";
const secondaryButton = "min-h-[38px] rounded-lg border border-white/[0.12] px-4 text-sm font-semibold text-slate-200 hover:bg-white/[0.04] disabled:opacity-60";

function ExportButton({ label, busy, disabled, onClick }: { label: string; busy: boolean; disabled: boolean; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} disabled={disabled || busy} className={secondaryButton}>
      {busy ? "Preparing…" : label}
    </button>
  );
}

/** One page of the story, in the deck's frame: an uppercase kicker, a large title and a short two-colour rule. */
function StoryPage({ kicker, title, children, id }: { kicker: string; title: string; children: React.ReactNode; id: string }) {
  return (
    <section id={id} data-ui="value-report-page" className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0a0f16] p-4 sm:p-6">
      <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-500">{kicker}</p>
      <h2 className="mt-1.5 text-xl font-semibold tracking-[-0.02em] text-slate-100">{title}</h2>
      <div className="mt-3 flex h-1 w-20 overflow-hidden rounded-full" aria-hidden="true">
        <span className="w-1/2 bg-brand-500" />
        <span className="w-1/2 bg-blue-500" />
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

function List({ items, empty = "Nothing in this period." }: { items: string[]; empty?: string }) {
  if (!items.length) return <p className="text-sm text-slate-500">{empty}</p>;
  return (
    <ul className="space-y-1.5 text-sm text-slate-300">
      {items.map((item) => (
        <li key={item} className="flex gap-2">
          <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-500" aria-hidden="true" />
          <span className="min-w-0 break-words">{item}</span>
        </li>
      ))}
    </ul>
  );
}

const n = (value: number | null | undefined) => (Number.isFinite(Number(value)) ? Number(value).toLocaleString("en-US") : "0");

function ReportBody({ report }: { report: ValueReport }) {
  const s = report.sections;
  const currency = s.value.currency;
  return (
    <div className="space-y-5">
      <section data-ui="value-report-answer" className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0a0f16] p-5 sm:p-7">
        <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-orange-300">{report.headline.kicker}</p>
        <p className="mt-2 max-w-4xl text-2xl font-semibold leading-tight tracking-[-0.025em] text-slate-100 sm:text-3xl">{report.headline.sentence}.</p>
        <div className="mt-4 flex h-1 w-24 overflow-hidden rounded-full" aria-hidden="true">
          <span className="w-1/2 bg-brand-500" />
          <span className="w-1/2 bg-blue-500" />
        </div>
        <div className="mt-4 space-y-2 text-sm leading-6 text-slate-300">
          {report.narrative.map((line) => (
            <p key={line}>{line}</p>
          ))}
        </div>
      </section>

      {/* The deck's tiles: a big centred number, an uppercase label and a line under it, four across. */}
      <section data-ui="value-report-kpis" aria-label="Headline numbers" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {report.kpis.map((kpi) => (
          <div key={kpi.key} className="min-w-0 rounded-xl border border-white/[0.08] bg-[#0a0f16] px-4 py-5 text-center">
            <p className={`break-words text-3xl font-semibold tabular-nums tracking-[-0.02em] ${kpi.key === "value" ? "text-orange-300" : "text-slate-100"}`}>{kpi.display}</p>
            <p className="mt-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{kpi.label}</p>
            <p className="mt-1 break-words text-xs text-slate-500">{kpi.sub}</p>
          </div>
        ))}
      </section>

      <StoryPage id="observed" kicker="What we observed" title={`${n(s.observed.tools_seen)} AI tools, ${n(s.observed.interactions)} interactions`}>
        <DailyChart report={report} />
        <div className="mt-4">
          <SimpleTable
            columns={["AI tool", "Interactions", "People", "Blocked", "Masked", "Status"]}
            rows={s.observed.tools.map((t) => [t.name, n(t.interactions), n(t.people), n(t.blocked), n(t.masked), t.sanctioned ? "Sanctioned" : t.status === "seen" ? "Not reviewed" : t.status])}
            emptyLabel="No AI tool was used through Hawk AI in this period."
          />
        </div>
        <p className="mt-3 text-xs text-slate-500">
          {n(s.observed.unsanctioned_count)} not sanctioned · {n(s.observed.newTools)} new in this period · {n(s.observed.highRisk)} high risk · {n(s.observed.ai_systems.total)} AI systems registered
          {s.observed.truncated ? " · the busiest days were sampled" : ""}
        </p>
      </StoryPage>

      <StoryPage id="detected" kicker="What we detected" title={`${n(s.detected.sensitive_total)} prompts with sensitive data, ${n(s.detected.injection_attempts)} injection attempts`}>
        <div className="grid gap-4 lg:grid-cols-2">
          <SimpleTable columns={["Sensitive data", "Prompts"]} rows={s.detected.sensitiveByCategory.map((r) => [r.category, n(r.count)])} emptyLabel="No sensitive data detected." />
          <SimpleTable columns={["Policy finding", "Count"]} rows={s.detected.findingsByCategory.map((r) => [r.category, n(r.count)])} emptyLabel="No policy findings." />
        </div>
        <p className="mt-3 text-xs text-slate-500">
          {n(s.detected.outputChecked)} AI answers checked, {n(s.detected.outputFindings)} with a finding · {n(s.detected.riskyIntegrations)} risky integrations · {n(s.detected.redteam.runs)} red-team runs
        </p>
      </StoryPage>

      <StoryPage id="actions" kicker="What Hawk AI did" title={`${n(s.actions.protected)} prompts blocked or masked before they left`}>
        <SimpleTable
          columns={["Action", "Count"]}
          rows={[
            ["Blocked", n(s.actions.blocked)],
            ["Masked (sensitive data replaced before sending)", n(s.actions.masked)],
            ["Warned", n(s.actions.warned)],
            ["Held for approval", n(s.actions.held)],
            ["Approvals decided", `${n(s.actions.approvals.decided)} of ${n(s.actions.approvals.requested)}${s.actions.approvals.medianMinutes != null ? ` · median ${s.actions.approvals.medianMinutes} min` : ""}`],
            ["Findings raised", n(s.actions.findingsRaised)],
            ["Remediation actions", n(s.actions.remediationActions)],
            ["Tickets", n(s.actions.tickets)],
          ]}
        />
      </StoryPage>

      <StoryPage id="value" kicker="Value and cost savings" title={`${rangeText(s.value.total.low, s.value.total.expected, currency)} (estimate)`}>
        <p className="mb-3 text-xs text-slate-500">{s.value.label}</p>
        <SimpleTable
          columns={["Value", "Measured", "How it is worked out", "Low", "Expected"]}
          rows={[
            ...s.value.lines.map((line) => [line.label, `${n(line.quantity)} ${line.quantityLabel}`, line.formula, moneyText(line.low, currency), moneyText(line.expected, currency)]),
            [<strong key="total">Total</strong>, `${n(s.value.hours.low)}–${n(s.value.hours.expected)} hours saved`, "", <strong key="low">{moneyText(s.value.total.low, currency)}</strong>, <strong key="expected">{moneyText(s.value.total.expected, currency)}</strong>],
          ]}
        />
      </StoryPage>

      <StoryPage id="criteria" kicker="Success criteria" title={`${s.criteria.filter((c) => c.status === "met").length} of ${s.criteria.length} met`}>
        <SimpleTable
          columns={["Criterion", "Evidence", "Result"]}
          rows={s.criteria.map((c) => [c.title, c.evidence, <CriterionBadge key={c.id} status={c.status} />])}
          emptyLabel="No success criteria."
        />
      </StoryPage>

      <StoryPage id="adoption" kicker="Adoption and admin activity" title={`${n(s.adoption.people)} people on ${n(s.adoption.devices)} devices · ${n(s.adoption.adminActions)} admin actions`}>
        <div className="grid gap-4 lg:grid-cols-2">
          <SimpleTable columns={["Administrator", "Actions", "Mostly"]} rows={s.adoption.admins.map((a) => [a.admin, n(a.actions), a.areas])} emptyLabel="No admin activity in this period." />
          <SimpleTable columns={["Area", "Actions"]} rows={s.adoption.areas.map((a) => [a.area, n(a.count)])} emptyLabel="No admin activity in this period." />
        </div>
        <p className="mt-3 text-xs text-slate-500">
          {n(s.adoption.policies_changed)} policy changes · {n(s.adoption.approvalsHandled)} approvals handled · {n(s.adoption.agents)} agents · {n(s.adoption.aiSystemsRegistered)} AI systems registered in the period
        </p>
      </StoryPage>

      <StoryPage id="proven" kicker="From proof to production" title="What is proven, and what comes next">
        <div className="grid gap-5 lg:grid-cols-2">
          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-emerald-300">Proven</h3>
            <List items={report.proven} />
          </div>
          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-blue-300">What comes next</h3>
            <List items={report.comesNext} />
          </div>
        </div>
      </StoryPage>

      <StoryPage id="recommendations" kicker="Recommendations" title="What to do with what was found">
        <SimpleTable columns={["Priority", "Recommendation", "Why"]} rows={report.recommendations.map((r) => [r.priority, r.title, r.detail])} />
      </StoryPage>

      <StoryPage id="next-steps" kicker="Next steps" title="Agreed actions">
        <List items={report.nextSteps} />
        <p className="mt-4 text-xs text-slate-500">
          Generated {report.generatedAt.slice(0, 16).replace("T", " ")} UTC · {report.period.label} · report version {report.generatorVersion}
        </p>
      </StoryPage>
    </div>
  );
}

function CriterionBadge({ status }: { status: string }) {
  const tone = status === "met" ? "border-emerald-500/40 text-emerald-300" : status === "not_met" ? "border-red-500/40 text-red-300" : "border-amber-500/40 text-amber-300";
  return <span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-[0.08em] ${tone}`}>{criterionStatusLabel(status)}</span>;
}

function DailyChart({ report }: { report: ValueReport }) {
  const data = report.sections.observed.daily.map((d) => ({ ...d, day: d.day.slice(5) }));
  if (!data.length) return <p className="text-sm text-slate-500">No AI activity was recorded through Hawk AI in this period yet.</p>;
  return (
    <div className="h-56" role="img" aria-label="Interactions, prompts protected and detections per day">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
          <CartesianGrid stroke="#1d2635" vertical={false} />
          <XAxis dataKey="day" tick={{ fill: "#64748b", fontSize: 10 }} minTickGap={16} />
          <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} />
          <Tooltip contentStyle={{ background: "#0a1119", border: "1px solid #273445", borderRadius: 12, fontSize: 11 }} itemStyle={{ color: "#e2e8f0" }} />
          <Legend wrapperStyle={{ fontSize: 11 }} />
          <Bar dataKey="interactions" name="Interactions" fill="#3b82f6" radius={[3, 3, 0, 0]} />
          <Bar dataKey="detections" name="Detections" fill="#f59e0b" radius={[3, 3, 0, 0]} />
          <Bar dataKey="protected" name="Protected" fill="#f97316" radius={[3, 3, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

type SaveSettings = (body: { assumptions?: Record<string, number | null>; criteria?: Criterion[] }) => Promise<void>;

function AssumptionsPanel({ settings, onSave }: { settings: ValueReportSettings; onSave: SaveSettings }) {
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  async function save() {
    const problems = settings.assumptions.map((a) => (a.key in drafts ? assumptionProblem(a, drafts[a.key]) : "")).filter(Boolean);
    if (problems.length) {
      setProblem(problems[0]);
      return;
    }
    const changes = assumptionChanges(settings.assumptions, drafts);
    if (!Object.keys(changes).length) {
      setProblem("Nothing changed.");
      return;
    }
    setBusy(true);
    setProblem("");
    try {
      await onSave({ assumptions: changes });
      setDrafts({});
    } catch (error) {
      setProblem(errorMessageFrom(error instanceof Error ? error.message : "", "The assumptions could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section data-ui="value-report-assumptions" className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0a0f16]">
      <header className="border-b border-white/[0.07] px-4 py-3.5 sm:px-5">
        <h2 className="text-sm font-semibold text-slate-100">Assumptions</h2>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          The value is an estimate from these numbers. Change any of them to your own (empty puts the default back); each one names its source.
          {settings.updatedAt ? ` Last changed ${settings.updatedAt.slice(0, 10)}${settings.updatedBy ? ` by ${settings.updatedBy}` : ""}.` : ""}
        </p>
      </header>
      <div className="divide-y divide-white/[0.06]">
        {settings.assumptions.map((a) => (
          <div key={a.key} className="grid gap-2 px-4 py-3 sm:px-5 lg:grid-cols-[minmax(0,1fr)_12rem]">
            <div className="min-w-0">
              <label htmlFor={`assumption-${a.key}`} className="text-sm text-slate-200">
                {a.label}
                {a.custom ? <span className="ml-2 text-[11px] font-semibold uppercase tracking-[0.08em] text-orange-300">Changed</span> : null}
              </label>
              <p className="mt-0.5 break-words text-xs text-slate-500">
                {a.source} Default: {a.default} {a.unit}.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <input
                id={`assumption-${a.key}`}
                inputMode="decimal"
                value={drafts[a.key] ?? String(a.value)}
                onChange={(e) => setDrafts((before) => ({ ...before, [a.key]: e.target.value }))}
                className={`${field} mt-0 tabular-nums`}
              />
              <span className="shrink-0 text-xs text-slate-500">{a.unit}</span>
            </div>
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-3 border-t border-white/[0.07] px-4 py-3 sm:px-5">
        <button type="button" onClick={save} disabled={busy} className={primaryButton}>
          {busy ? "Saving…" : "Save assumptions"}
        </button>
        {problem ? <p className="text-[13px] text-red-400">{problem}</p> : null}
      </div>
    </section>
  );
}

function CriteriaPanel({ settings, onSave }: { settings: ValueReportSettings; onSave: SaveSettings }) {
  const [items, setItems] = useState<Criterion[]>(settings.criteria);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => setItems(settings.criteria), [settings.criteria]);

  const change = (index: number, patch: Partial<Criterion>) => setItems((before) => before.map((item, i) => (i === index ? { ...item, ...patch } : item)));

  async function save() {
    setBusy(true);
    setProblem("");
    try {
      await onSave({ criteria: customCriteria(items) });
    } catch (error) {
      setProblem(errorMessageFrom(error instanceof Error ? error.message : "", "The success criteria could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section data-ui="value-report-criteria" className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0a0f16]">
      <header className="border-b border-white/[0.07] px-4 py-3.5 sm:px-5">
        <h2 className="text-sm font-semibold text-slate-100">Success criteria</h2>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          The built-in criteria are measured from the data. Add the ones agreed for this POV: measured (a number and its target) or confirmed by the POV team.
        </p>
      </header>
      <div className="space-y-3 p-4 sm:p-5">
        {items.map((item, index) =>
          item.source !== "custom" ? (
            <p key={item.id ?? index} className="text-sm text-slate-400">
              {item.title} <span className="text-xs text-slate-600">· built in</span>
            </p>
          ) : (
            <div key={item.id ?? `new-${index}`} className="grid gap-2 rounded-lg border border-white/[0.08] p-3 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
              <input aria-label="Criterion" placeholder="What the POV must show" value={item.title} onChange={(e) => change(index, { title: e.target.value })} className={`${field} mt-0`} />
              <select aria-label="Measured by" value={item.metric ?? ""} onChange={(e) => change(index, e.target.value ? { metric: e.target.value, target: item.target ?? 1 } : { metric: undefined, status: item.status ?? "in_progress" })} className={`${field} mt-0`}>
                <option value="">Confirmed by the POV team</option>
                {settings.metrics.map((m) => (
                  <option key={m.key} value={m.key}>
                    {m.label}
                  </option>
                ))}
              </select>
              {item.metric ? (
                <input aria-label="Target" inputMode="decimal" value={String(item.target ?? "")} onChange={(e) => change(index, { target: Number(e.target.value) || 0 })} className={`${field} mt-0 tabular-nums`} />
              ) : (
                <select aria-label="Result" value={item.status ?? "in_progress"} onChange={(e) => change(index, { status: e.target.value })} className={`${field} mt-0`}>
                  <option value="met">Met</option>
                  <option value="in_progress">In progress</option>
                  <option value="not_met">Not met</option>
                </select>
              )}
              <button type="button" onClick={() => setItems((before) => before.filter((_, i) => i !== index))} className={secondaryButton}>
                Remove
              </button>
              {!item.metric ? (
                <input aria-label="Evidence" placeholder="Evidence (what was shown, and to whom)" value={item.evidence ?? ""} onChange={(e) => change(index, { evidence: e.target.value })} className={`${field} mt-0 lg:col-span-4`} />
              ) : null}
            </div>
          ),
        )}
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" onClick={() => setItems((before) => [...before, { title: "", source: "custom", status: "in_progress", evidence: "" }])} className={secondaryButton}>
            Add a criterion
          </button>
          <button type="button" onClick={save} disabled={busy} className={primaryButton}>
            {busy ? "Saving…" : "Save criteria"}
          </button>
          {problem ? <p className="text-[13px] text-red-400">{problem}</p> : null}
        </div>
      </div>
    </section>
  );
}

function SnapshotsPanel({ snapshots, viewing, onOpen }: { snapshots: ValueReportSnapshot[]; viewing: string; onOpen: (id: string) => void }) {
  return (
    <section data-ui="value-report-snapshots" className="overflow-hidden rounded-xl border border-white/[0.08] bg-[#0a0f16]">
      <header className="border-b border-white/[0.07] px-4 py-3.5 sm:px-5">
        <h2 className="text-sm font-semibold text-slate-100">Snapshots</h2>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          Frozen copies of the report: the final one when a POV ends, one a day while it runs, and those an admin saves. They are kept when the licence ends and are not removed by data retention.
        </p>
      </header>
      <div className="p-4 sm:p-5">
        <SimpleTable
          columns={["Snapshot", "Made", "By", "Answer", ""]}
          rows={snapshots.map((item) => [
            snapshotLine(item),
            `${item.generatedAt.slice(0, 16).replace("T", " ")} UTC`,
            item.generatedBy || "—",
            item.headline,
            viewing === item.id ? (
              <span key="shown" className="text-xs text-slate-500">
                Shown
              </span>
            ) : (
              <button key="open" type="button" onClick={() => onOpen(item.id)} className="text-xs font-semibold text-brand-300 underline underline-offset-2">
                Open
              </button>
            ),
          ])}
          emptyLabel="No snapshot yet."
        />
      </div>
    </section>
  );
}
