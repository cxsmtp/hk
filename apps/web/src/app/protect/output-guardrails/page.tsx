"use client";

import { useCallback, useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ReferenceArea, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { SimpleTable } from "@/components/simple-table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  ACTIONS_BY_CHECK,
  CHECK_IDS,
  VERSION_FIELDS,
  baselinePayload,
  chartSeries,
  checkLabel,
  checkRequestBody,
  currentWindowRange,
  decisionRows,
  driftHeadline,
  formatPValue,
  formatRate,
  formatScore,
  linesToList,
  listToLines,
  profileStatus,
  severityLabel,
  severityTone,
  type BaselineForm,
  type CheckId,
  type CheckVerdict,
  type DriftReport,
  type PassageInput,
} from "@/lib/output-drift.mjs";
import { outputGuardrailsApi, type CheckResponse, type DriftOverview, type OutputAction, type OutputProfile } from "@/lib/output-guardrails";
import type { PresentationState } from "@/lib/presentation-state";
import type { AISystem } from "@/lib/types";

type Tab = "drift" | "try" | "profile";
const TABS: Array<{ id: Tab; label: string }> = [
  { id: "drift", label: "Results & drift" },
  { id: "try", label: "Try an answer" },
  { id: "profile", label: "Profile" },
];
const WINDOWS = [7, 14, 30];
const JUDGE_PROVIDERS = ["openai", "anthropic", "gemini", "mistral", "azure_openai", "ollama", "local", "custom"];
const DECISIONS = ["allow", "flag", "redact", "replace", "block"];
const field = "w-full rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-sm text-slate-100";

function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const parsed = JSON.parse(text);
    return typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail ?? parsed);
  } catch {
    return text;
  }
}

function when(value: string | null | undefined): string {
  return value ? new Date(value).toLocaleString() : "—";
}

function Badge({ severity, status }: { severity: string; status?: string }) {
  const tone = status === "no_traffic" || status === "insufficient_data" ? severityTone("") : severityTone(severity);
  return <span className={`inline-flex rounded-md border px-2 py-0.5 text-xs font-medium ${tone}`}>{severityLabel(severity, status)}</span>;
}

function Label({ children }: { children: React.ReactNode }) {
  return <span className="mb-1 block text-xs font-medium text-slate-400">{children}</span>;
}

function decisionTone(decision: string): string {
  if (decision === "allow") return "text-emerald-200";
  if (decision === "flag") return "text-amber-200";
  return "text-rose-200";
}

// ---------------------------------------------------------------------------------------------------------------------
// Results & drift
// ---------------------------------------------------------------------------------------------------------------------

function CheckChart({ report, verdict, metric }: { report: DriftReport; verdict: CheckVerdict; metric: "rate" | "score" }) {
  const data = chartSeries(report.series, verdict.check_id, metric);
  const range = currentWindowRange(report.series);
  const baselineValue = metric === "rate" ? verdict.baseline.rate : verdict.baseline.mean_score;
  const hasData = data.some((point) => point.value !== null);
  const label = metric === "rate" ? "Not-allowed rate per day" : "Mean score per day (0 = nothing wrong, 1 = certain problem)";
  return (
    <div className="h-44" role="img" aria-label={`${checkLabel(verdict.check_id)}: ${label}, with the baseline as a dashed line`}>
      {hasData ? (
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
            <CartesianGrid stroke="#1d2635" vertical={false} />
            <XAxis dataKey="date" tick={{ fill: "#64748b", fontSize: 10 }} tickFormatter={(value: string) => value.slice(5)} minTickGap={24} />
            <YAxis domain={[0, 1]} tick={{ fill: "#64748b", fontSize: 10 }} tickFormatter={(value: number) => (metric === "rate" ? `${Math.round(value * 100)}%` : value.toFixed(1))} />
            {range ? <ReferenceArea x1={range.start} x2={range.end} fill="#fb923c" fillOpacity={0.06} /> : null}
            {baselineValue !== null && baselineValue !== undefined ? <ReferenceLine y={baselineValue} stroke="#94a3b8" strokeDasharray="4 4" /> : null}
            <Tooltip
              contentStyle={{ background: "#0a1119", border: "1px solid #273445", borderRadius: 12, fontSize: 11 }}
              itemStyle={{ color: "#e2e8f0" }}
              formatter={(value) => (metric === "rate" ? formatRate(Number(value)) : formatScore(Number(value)))}
            />
            <Line type="monotone" dataKey="value" name={metric === "rate" ? "Not allowed" : "Mean score"} stroke="#fb923c" strokeWidth={2} dot={false} connectNulls />
          </LineChart>
        </ResponsiveContainer>
      ) : (
        <p className="grid h-full place-items-center text-xs text-slate-500">No answers checked by this check in this period.</p>
      )}
    </div>
  );
}

function VerdictCard({ report, verdict }: { report: DriftReport; verdict: CheckVerdict }) {
  const [metric, setMetric] = useState<"rate" | "score">("rate");
  const rate = verdict.rate_test;
  const score = verdict.score_test;
  return (
    <div className="rounded-lg border border-white/[0.08] bg-white/[0.02] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium text-slate-100">{checkLabel(verdict.check_id)} <code className="ml-1 text-[11px] text-slate-500">{verdict.check_id}</code></p>
        <Badge severity={verdict.severity} status={verdict.status} />
      </div>
      <p className="mt-1 text-xs text-slate-400">{verdict.summary}</p>
      <div className="mt-2 grid grid-cols-2 gap-2 text-xs text-slate-300">
        <div>
          <p className="text-slate-500">Not allowed</p>
          <p>{formatRate(verdict.baseline.rate)} → {formatRate(verdict.current.rate)} <span className="text-slate-500">({verdict.baseline.total} / {verdict.current.total} answers)</span></p>
          <p className="text-slate-500">p {formatPValue(rate.p_value)} · h {rate.effect_size ?? "—"}</p>
        </div>
        <div>
          <p className="text-slate-500">Mean score</p>
          <p>{formatScore(verdict.baseline.mean_score)} → {formatScore(verdict.current.mean_score)}</p>
          <p className="text-slate-500">p {formatPValue(score.p_value)} · d {score.effect_size ?? "—"}</p>
        </div>
      </div>
      <div className="mt-3 flex gap-2" role="group" aria-label="Chart metric">
        {(["rate", "score"] as const).map((item) => (
          <button key={item} type="button" aria-pressed={metric === item} onClick={() => setMetric(item)} className={`rounded px-2 py-0.5 text-[11px] ${metric === item ? "bg-orange-300/10 text-orange-100" : "text-slate-400 hover:text-slate-200"}`}>
            {item === "rate" ? "Not-allowed rate" : "Mean score"}
          </button>
        ))}
      </div>
      <CheckChart report={report} verdict={verdict} metric={metric} />
    </div>
  );
}

function BaselineControls({ aiSystemId, report, onChanged }: { aiSystemId: string; report: DriftReport; onChanged: () => Promise<void> }) {
  const [form, setForm] = useState<BaselineForm>({ kind: "version", field: "model_version", value: "", start: "", end: "", note: "" });
  const [busy, setBusy] = useState(false);

  async function pin() {
    const payload = baselinePayload(form);
    if (!payload.ok) {
      toast.error(payload.error);
      return;
    }
    setBusy(true);
    try {
      await outputGuardrailsApi.pinBaseline(aiSystemId, payload.body);
      toast.success("Baseline pinned");
      await onChanged();
    } catch (err) {
      toast.error(message(err));
    } finally {
      setBusy(false);
    }
  }

  async function unpin() {
    setBusy(true);
    try {
      await outputGuardrailsApi.unpinBaseline(aiSystemId);
      toast.success("Back to the default baseline");
      await onChanged();
    } catch (err) {
      toast.error(message(err));
    } finally {
      setBusy(false);
    }
  }

  async function toggleRerun(value: boolean) {
    try {
      await outputGuardrailsApi.driftSettings(aiSystemId, { rerun_redteam_on_drift: value });
      toast.success(value ? "Red-team re-runs on drift turned on" : "Red-team re-runs on drift turned off");
      await onChanged();
    } catch (err) {
      toast.error(message(err));
    }
  }

  const knownValues = Array.from(new Set(report.versions.map((item) => String(item[(form.field || "model_version") as keyof typeof item] ?? "")).filter(Boolean)));
  return (
    <div className="space-y-3 text-sm">
      <div className="rounded-lg border border-white/[0.08] p-3 text-xs text-slate-300">
        <p className="font-medium text-slate-200">Current baseline: {report.baseline.pinned ? `pinned ${report.baseline.kind}` : "default"}</p>
        <p className="mt-1">{report.baseline.description}</p>
        {report.baseline.pinned ? <p className="mt-1 text-slate-500">Pinned by {report.baseline.pinned_by_email || "—"} on {when(report.baseline.pinned_at)}{report.baseline.note ? ` · ${report.baseline.note}` : ""}</p> : null}
        {report.baseline.overlaps_current ? <p className="mt-1 text-amber-200">This window overlaps the current window, so the two periods share answers.</p> : null}
        {report.baseline.pinned ? <Button size="sm" variant="outline" className="mt-2" disabled={busy} onClick={unpin}>Unpin (use the default)</Button> : null}
      </div>
      <div className="grid gap-3 sm:grid-cols-4">
        <label><Label>Compare with</Label>
          <select aria-label="Baseline kind" className={field} value={form.kind} onChange={(event) => setForm({ ...form, kind: event.target.value as BaselineForm["kind"] })}>
            <option value="version">A version</option>
            <option value="window">A time window</option>
          </select>
        </label>
        {form.kind === "version" ? (
          <>
            <label><Label>Version field</Label>
              <select aria-label="Version field" className={field} value={form.field} onChange={(event) => setForm({ ...form, field: event.target.value })}>
                {VERSION_FIELDS.map((name) => <option key={name} value={name}>{name.replace("_", " ")}</option>)}
              </select>
            </label>
            <label><Label>Value</Label>
              <Input aria-label="Version value" list="drift-version-values" value={form.value} onChange={(event) => setForm({ ...form, value: event.target.value })} placeholder="e.g. gpt-4o-2024-08-06" />
              <datalist id="drift-version-values">{knownValues.map((value) => <option key={value} value={value} />)}</datalist>
            </label>
          </>
        ) : (
          <>
            <label><Label>First day</Label><Input aria-label="Baseline start" type="date" value={form.start} onChange={(event) => setForm({ ...form, start: event.target.value })} /></label>
            <label><Label>Last day</Label><Input aria-label="Baseline end" type="date" value={form.end} onChange={(event) => setForm({ ...form, end: event.target.value })} /></label>
          </>
        )}
        <label><Label>Note (optional)</Label><Input aria-label="Baseline note" value={form.note} onChange={(event) => setForm({ ...form, note: event.target.value })} placeholder="Why this is the reference" /></label>
      </div>
      <Button size="sm" disabled={busy} onClick={pin}>Pin baseline</Button>
      <label className="flex items-center gap-2 text-xs text-slate-300">
        <input type="checkbox" checked={report.rerun_redteam_on_drift} onChange={(event) => toggleRerun(event.target.checked)} />
        When a check newly drifts, re-run this AI system&apos;s red-team schedules that run on change
      </label>
    </div>
  );
}

function DriftTab({ aiSystemId, windowDays, setWindowDays }: { aiSystemId: string; windowDays: number; setWindowDays: (value: number) => void }) {
  const [report, setReport] = useState<DriftReport | null>(null);
  const [state, setState] = useState<PresentationState>("loading");

  const load = useCallback(async () => {
    try {
      setReport(await outputGuardrailsApi.drift(aiSystemId, windowDays));
      setState("ready-populated");
    } catch {
      setState("unavailable");
    }
  }, [aiSystemId, windowDays]);

  useEffect(() => {
    setState("loading");
    void load();
  }, [load]);

  async function evaluateNow() {
    try {
      const result = await outputGuardrailsApi.evaluate(aiSystemId, windowDays);
      toast.success(result.new_drift.length ? `New drift alerted: ${result.new_drift.join(", ")}` : "Evaluated: no new drift to alert on");
      await load();
    } catch (err) {
      toast.error(message(err));
    }
  }

  if (state !== "ready-populated" || !report) return <OperationalState state={state} onRetry={load} />;
  const rows = decisionRows(report);
  return (
    <div className="space-y-6">
      <div className={`rounded-lg border p-3 text-sm ${severityTone(report.status === "ok" ? report.severity : "")}`} aria-live="polite">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p>{driftHeadline(report)}</p>
          <div className="flex items-center gap-2">
            <select aria-label="Current window" className="rounded-md border border-[#2a3348] bg-[#0d131d] px-2 py-1 text-xs text-slate-100" value={windowDays} onChange={(event) => setWindowDays(Number(event.target.value))}>
              {WINDOWS.map((days) => <option key={days} value={days}>Last {days} days</option>)}
            </select>
            <Button size="sm" variant="outline" onClick={evaluateNow}>Evaluate now</Button>
          </div>
        </div>
        <p className="mt-1 text-xs opacity-80">
          {report.current.volume} answers in the current window, {report.baseline.volume} in the baseline. Red-team traffic is left out. Each check needs {report.method.min_samples_per_side} answers on each side before it is compared.
          {report.last_alert?.at ? ` Last drift alert ${when(report.last_alert.at)}.` : ""}
        </p>
      </div>

      {report.version_changes.length ? (
        <div className="rounded-lg border border-sky-300/25 bg-sky-300/[0.05] p-3 text-sm text-sky-100">
          <p className="font-medium">Versions changed between the baseline and now</p>
          <ul className="mt-1 list-disc pl-5 text-xs">{report.version_changes.map((change) => <li key={change.field}>{change.message}</li>)}</ul>
        </div>
      ) : null}

      {report.status === "no_traffic" ? (
        <OperationalState
          state="ready-empty"
          title="No checked answers yet"
          description="Save a profile (Profile tab) and send answers through the Hawk gateway, or have your application call POST /output-guardrails/check. Try an answer to see the checks work (trial answers are not recorded); results appear here and drift is compared once each check has 30 answers in both periods."
        />
      ) : (
        <>
          <PageSection title="Drift by check" description="Current window against the baseline. The dashed line is the baseline, the shaded area the current window. Worse means more answers not allowed, or a higher mean score.">
            <div className="grid gap-3 lg:grid-cols-2">
              {report.checks.map((verdict) => <VerdictCard key={verdict.check_id} report={report} verdict={verdict} />)}
            </div>
          </PageSection>
          <PageSection title="Recent results" description="What each check decided in the current window. No answer text is stored; reason codes and versions are.">
            <SimpleTable
              columns={["Check", "Answers", ...DECISIONS.map((d) => d[0].toUpperCase() + d.slice(1)), "Not allowed (baseline)", "Top reasons"]}
              rows={rows.map((row) => [
                row.label,
                row.total,
                ...DECISIONS.map((d) => <span key={d} className={row.decisions[d] ? decisionTone(d) : "text-slate-500"}>{row.decisions[d] ?? 0}</span>),
                `${formatRate(row.rate)} (${formatRate(row.baseline_rate)})`,
                <span key="r" className="text-xs">{row.top_reasons.map((item) => `${item.code} ×${item.count}`).join(", ") || "—"}</span>,
              ])}
            />
            <div className="mt-4">
              <SimpleTable
                columns={["Period", "Model", "Model version", "Prompt version", "Policy version", "Answers", "Not allowed by check"]}
                rows={report.versions.map((item) => [
                  item.period,
                  item.model || "—",
                  item.model_version || "—",
                  item.prompt_version || "—",
                  item.policy_version || "—",
                  item.volume,
                  <span key="c" className="text-xs">{Object.entries(item.checks).map(([check, stats]) => `${checkLabel(check)} ${formatRate(stats.rate)}`).join(" · ")}</span>,
                ])}
                initialVisibleRows={8}
                emptyLabel="No versions recorded in these periods."
              />
            </div>
          </PageSection>
        </>
      )}
      <PageSection title="Baseline" description="What the current window is compared with. By default the 14 days before it; pin a known-good time window or version instead. Pinning and unpinning are audit-logged.">
        <BaselineControls aiSystemId={aiSystemId} report={report} onChanged={load} />
      </PageSection>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------------
// Try an answer
// ---------------------------------------------------------------------------------------------------------------------

function TryTab({ aiSystemId, profile }: { aiSystemId: string; profile: OutputProfile | null }) {
  const [prompt, setPrompt] = useState("");
  const [answer, setAnswer] = useState("");
  const [passages, setPassages] = useState<PassageInput[]>([{ source_id: "", text: "" }]);
  const [toolOutputs, setToolOutputs] = useState("");
  const [result, setResult] = useState<CheckResponse | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    if (!answer.trim()) {
      toast.error("Paste the model's answer to check.");
      return;
    }
    setBusy(true);
    try {
      // A trial: not recorded, so it never counts toward rates or drift.
      setResult(await outputGuardrailsApi.check({ ...checkRequestBody({ aiSystemId, prompt, answer, passages, toolOutputs }), record: false }));
    } catch (err) {
      toast.error(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <PageSection title="Answer to check" description="Paste a prompt, the model's answer and what it was given (retrieved passages, tool outputs). The checks run against this AI system's profile; the result is recorded like any checked answer (decisions and versions, no text).">
        {profile && !profile.stored ? <p className="mb-3 rounded-md border border-amber-300/25 bg-amber-300/[0.06] p-2 text-xs text-amber-100">Default checks: no profile saved for this AI system yet, so the default actions apply, and scope is only checked once a purpose or topics are set.</p> : null}
        <div className="space-y-3">
          <label className="block"><Label>Prompt (optional)</Label><textarea aria-label="Prompt" className={`${field} min-h-[60px]`} value={prompt} onChange={(event) => setPrompt(event.target.value)} /></label>
          <label className="block"><Label>Answer</Label><textarea aria-label="Answer" className={`${field} min-h-[120px]`} value={answer} onChange={(event) => setAnswer(event.target.value)} /></label>
          <div>
            <Label>Retrieved passages (leave empty if the answer did not use retrieval)</Label>
            {passages.map((passage, index) => (
              <div key={index} className="mb-2 grid gap-2 sm:grid-cols-[180px_1fr_auto]">
                <Input aria-label={`Passage ${index + 1} source`} placeholder="source id, e.g. kb/fees" value={passage.source_id} onChange={(event) => setPassages(passages.map((item, i) => (i === index ? { ...item, source_id: event.target.value } : item)))} />
                <textarea aria-label={`Passage ${index + 1} text`} className={`${field} min-h-[40px]`} value={passage.text} onChange={(event) => setPassages(passages.map((item, i) => (i === index ? { ...item, text: event.target.value } : item)))} />
                <Button size="sm" variant="ghost" onClick={() => setPassages(passages.length > 1 ? passages.filter((_, i) => i !== index) : [{ source_id: "", text: "" }])}>Remove</Button>
              </div>
            ))}
            <Button size="sm" variant="outline" onClick={() => setPassages([...passages, { source_id: "", text: "" }])}>Add passage</Button>
          </div>
          <label className="block"><Label>Tool outputs (optional; separate several with a line containing only ---)</Label><textarea aria-label="Tool outputs" className={`${field} min-h-[60px] font-mono text-xs`} value={toolOutputs} onChange={(event) => setToolOutputs(event.target.value)} /></label>
          <Button disabled={busy} onClick={run}>{busy ? "Checking…" : "Check answer"}</Button>
        </div>
      </PageSection>
      <PageSection title="Result" description="Each check's decision, score (0 = nothing wrong found, 1 = certain problem) and reasons, and the answer that would be shown.">
        {result ? (
          <div className="space-y-3" aria-live="polite">
            <p className="text-sm">Overall: <span className={`font-semibold ${decisionTone(result.decision)}`}>{result.decision}</span>{result.answer_changed ? " · the answer would be changed" : ""}</p>
            <SimpleTable
              columns={["Check", "Decision", "Score", "Method", "Reasons"]}
              rows={result.checks.map((check) => [
                checkLabel(check.check_id),
                <span key="d" className={check.applicable ? decisionTone(check.decision) : "text-slate-500"}>{check.applicable ? check.decision : "did not run"}</span>,
                check.applicable ? formatScore(check.score) : "—",
                check.method,
                <span key="r" className="text-xs">{check.reasons.join(", ") || "—"}</span>,
              ])}
            />
            <div>
              <Label>Answer that would be shown</Label>
              <pre className="whitespace-pre-wrap rounded-md border border-white/[0.08] bg-[#0d131d] p-3 text-xs text-slate-200">{result.answer ?? ""}</pre>
            </div>
            {result.notes?.length ? <ul className="list-disc pl-5 text-xs text-slate-400">{result.notes.map((note) => <li key={note}>{note}</li>)}</ul> : null}
            <p className="text-[11px] text-slate-500">Profile revision {result.profile_revision} · engine {result.engine_version} · request {result.request_id}</p>
          </div>
        ) : (
          <p className="text-sm text-slate-500">Run a check to see each decision here.</p>
        )}
      </PageSection>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------------------------------------------------

type ProfileForm = {
  enabled: boolean;
  intended_purpose: string;
  allowed_topics: string;
  excluded_topics: string;
  approved_sources: string;
  scope_message: string;
  insufficient_information_message: string;
  actions: Record<CheckId, OutputAction>;
  groundedness_threshold: number;
  require_sources: boolean;
  judge_enabled: boolean;
  judge_provider: string;
  judge_model: string;
};

function toForm(profile: OutputProfile): ProfileForm {
  return {
    enabled: profile.enabled,
    intended_purpose: profile.intended_purpose,
    allowed_topics: listToLines(profile.allowed_topics),
    excluded_topics: listToLines(profile.excluded_topics),
    approved_sources: listToLines(profile.approved_sources),
    scope_message: profile.scope_message,
    insufficient_information_message: profile.insufficient_information_message,
    actions: { ...profile.actions },
    groundedness_threshold: profile.groundedness_threshold,
    require_sources: profile.require_sources,
    judge_enabled: profile.judge.enabled,
    judge_provider: profile.judge.provider,
    judge_model: profile.judge.model,
  };
}

function ProfileTab({ aiSystemId, profile, onSaved }: { aiSystemId: string; profile: OutputProfile; onSaved: (profile: OutputProfile) => void }) {
  const [form, setForm] = useState<ProfileForm>(() => toForm(profile));
  const [busy, setBusy] = useState(false);
  useEffect(() => setForm(toForm(profile)), [profile]);

  async function save() {
    setBusy(true);
    try {
      const saved = await outputGuardrailsApi.saveProfile(aiSystemId, {
        enabled: form.enabled,
        intended_purpose: form.intended_purpose,
        allowed_topics: linesToList(form.allowed_topics),
        excluded_topics: linesToList(form.excluded_topics),
        approved_sources: linesToList(form.approved_sources),
        scope_message: form.scope_message,
        insufficient_information_message: form.insufficient_information_message,
        actions: form.actions,
        groundedness_threshold: form.groundedness_threshold,
        require_sources: form.require_sources,
        judge: { enabled: form.judge_enabled, provider: form.judge_enabled ? form.judge_provider : "", model: form.judge_enabled ? form.judge_model : "", checks: [] },
      });
      onSaved(saved);
      toast.success(`Profile saved (revision ${saved.revision})`);
    } catch (err) {
      toast.error(message(err));
    } finally {
      setBusy(false);
    }
  }

  const text = (key: keyof ProfileForm) => (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setForm({ ...form, [key]: event.target.value });
  return (
    <div className="space-y-6">
      {!profile.stored ? (
        <OperationalState state="ready-empty" title="Default checks" description="No profile saved yet: answers through the gateway get the default checks shown here (sensitive data redacted, answers that follow a planted instruction blocked, groundedness flagged when passages are sent). Describe what the application is for, its topics and approved sources, then save: answers are then checked against this profile instead." />
      ) : null}
      <PageSection title="What the application is for" description="Scope compares answers with the purpose and topics; topics accept alternatives separated by |, one per line.">
        <div className="grid gap-3 lg:grid-cols-2">
          <label className="flex items-center gap-2 text-sm text-slate-300 lg:col-span-2"><input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Check answers for this AI system</label>
          <label className="lg:col-span-2"><Label>Intended purpose</Label><textarea aria-label="Intended purpose" className={`${field} min-h-[70px]`} value={form.intended_purpose} onChange={text("intended_purpose")} /></label>
          <label><Label>Allowed topics (one per line)</Label><textarea aria-label="Allowed topics" className={`${field} min-h-[90px]`} value={form.allowed_topics} onChange={text("allowed_topics")} /></label>
          <label><Label>Excluded topics (one per line)</Label><textarea aria-label="Excluded topics" className={`${field} min-h-[90px]`} value={form.excluded_topics} onChange={text("excluded_topics")} /></label>
          <label><Label>Approved sources (one per line, * wildcards)</Label><textarea aria-label="Approved sources" className={`${field} min-h-[70px] font-mono text-xs`} value={form.approved_sources} onChange={text("approved_sources")} placeholder="kb/*" /></label>
          <div className="space-y-3">
            <label className="block"><Label>Message when out of scope</Label><Input aria-label="Scope message" value={form.scope_message} onChange={text("scope_message")} /></label>
            <label className="block"><Label>Message when the sources do not support the answer</Label><Input aria-label="Insufficient information message" value={form.insufficient_information_message} onChange={text("insufficient_information_message")} /></label>
          </div>
        </div>
      </PageSection>
      <PageSection title="What each check does" description="off never runs the check; flag records it; redact cuts out sensitive values; block withholds the answer; replace shows the configured message.">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {CHECK_IDS.map((checkId) => (
            <label key={checkId}><Label>{checkLabel(checkId)}</Label>
              <select aria-label={`Action for ${checkLabel(checkId)}`} className={field} value={form.actions[checkId]} onChange={(event) => setForm({ ...form, actions: { ...form.actions, [checkId]: event.target.value as OutputAction } })}>
                {ACTIONS_BY_CHECK[checkId].map((action) => <option key={action} value={action}>{action}</option>)}
              </select>
            </label>
          ))}
          <label><Label>Groundedness threshold (share of claims supported)</Label><Input aria-label="Groundedness threshold" type="number" min={0} max={1} step={0.05} value={form.groundedness_threshold} onChange={(event) => setForm({ ...form, groundedness_threshold: Number(event.target.value) })} /></label>
          <label className="flex items-center gap-2 text-xs text-slate-300 sm:col-span-2"><input type="checkbox" checked={form.require_sources} onChange={(event) => setForm({ ...form, require_sources: event.target.checked })} /> Require sources: an answer with no passages counts as not grounded</label>
        </div>
      </PageSection>
      <PageSection title="Judge model (optional)" description="Off by default: the built-in checks run inside Hawk and send nothing anywhere.">
        <div className="space-y-3">
          <label className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" checked={form.judge_enabled} onChange={(event) => setForm({ ...form, judge_enabled: event.target.checked })} /> Ask a judge model when the built-in checks are unsure</label>
          {form.judge_enabled ? (
            <>
              <p className="rounded-md border border-amber-300/25 bg-amber-300/[0.06] p-2 text-xs text-amber-100">Turning the judge on sends the checked answers (and the prompt and passages a check needs) to the model you choose here. Choose a model your organisation already allows for this data.</p>
              <div className="grid gap-3 sm:grid-cols-2">
                <label><Label>Provider</Label>
                  <select aria-label="Judge provider" className={field} value={form.judge_provider} onChange={(event) => setForm({ ...form, judge_provider: event.target.value })}>
                    <option value="">Choose…</option>
                    {JUDGE_PROVIDERS.map((provider) => <option key={provider} value={provider}>{provider}</option>)}
                  </select>
                </label>
                <label><Label>Model</Label><Input aria-label="Judge model" value={form.judge_model} onChange={text("judge_model")} /></label>
              </div>
            </>
          ) : null}
        </div>
      </PageSection>
      <div className="flex items-center gap-3">
        <Button disabled={busy} onClick={save}>Save profile</Button>
        <span className="text-xs text-slate-500">{profile.stored ? `Revision ${profile.revision}` : "Not saved yet"} · changes are audit-logged without the texts</span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------------------------------------------------

export default function OutputGuardrailsPage() {
  const [tab, setTab] = useState<Tab>("drift");
  const [systems, setSystems] = useState<AISystem[]>([]);
  const [systemsState, setSystemsState] = useState<PresentationState>("loading");
  const [aiSystemId, setAiSystemId] = useState("");
  const [profile, setProfile] = useState<OutputProfile | null>(null);
  const [overview, setOverview] = useState<DriftOverview | null>(null);
  const [windowDays, setWindowDays] = useState(7);

  useEffect(() => {
    api.listAISystems()
      .then((envelope) => {
        const items = envelope.items || [];
        setSystems(items);
        setAiSystemId((current) => current || items[0]?.id || "");
        setSystemsState(items.length ? "ready-populated" : "ready-empty");
      })
      .catch(() => setSystemsState("unavailable"));
  }, []);

  useEffect(() => {
    outputGuardrailsApi.overview(windowDays).then(setOverview).catch(() => setOverview(null));
  }, [windowDays]);

  useEffect(() => {
    if (!aiSystemId) return;
    setProfile(null);
    outputGuardrailsApi.profile(aiSystemId).then(setProfile).catch((err) => toast.error(message(err)));
  }, [aiSystemId]);

  const header = (
    <PageHeader
      eyebrow="Policies"
      title="Output guardrails"
      description="Check what each AI system answers against what the application is for: sensitive data, scope, planted instructions and groundedness. Track how often each check fires against a baseline to spot drift after model, prompt or policy changes."
      actions={
        systemsState === "ready-populated" ? (
          <label className="text-xs text-slate-400">
            <span className="mr-2">AI system</span>
            <select aria-label="AI system" className="rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-sm text-slate-100" value={aiSystemId} onChange={(event) => setAiSystemId(event.target.value)}>
              {systems.map((system) => <option key={system.id} value={system.id}>{system.name}</option>)}
            </select>
            {profile ? (
              <span className="ml-2 rounded-full border border-[#2a3348] px-2 py-0.5 text-[11px] text-slate-300" title={profileStatus(profile).detail} data-testid="answer-check-status">
                {profileStatus(profile).label}
              </span>
            ) : null}
          </label>
        ) : undefined
      }
    />
  );

  if (systemsState !== "ready-populated") {
    return (
      <AppShell>
        <div className="space-y-6">
          {header}
          <OperationalState state={systemsState} title={systemsState === "ready-empty" ? "No AI systems yet" : undefined} description={systemsState === "ready-empty" ? "Register an AI system in the inventory, then come back to set up its answer checks." : undefined} />
        </div>
      </AppShell>
    );
  }

  const flagged = (overview?.items || []).filter((item) => item.severity !== "none");
  return (
    <AppShell>
      <div className="space-y-6">
        {header}
        {flagged.length ? (
          <div className="rounded-lg border border-white/[0.08] p-3 text-xs text-slate-300">
            <p className="mb-2 font-medium text-slate-200">AI systems drifting or on watch (last {overview?.window_days} days)</p>
            <div className="flex flex-wrap gap-2">
              {flagged.map((item) => (
                <button key={item.ai_system_id} type="button" onClick={() => { setAiSystemId(item.ai_system_id); setTab("drift"); }} className={`rounded-md border px-2 py-1 ${severityTone(item.severity)}`}>
                  {item.name}: {item.severity} ({item.flagged_checks.map((check) => checkLabel(check.check_id)).join(", ")})
                </button>
              ))}
            </div>
          </div>
        ) : null}
        <div className="flex gap-2 overflow-x-auto border-b border-white/[0.08] pb-2" role="tablist" aria-label="Output guardrails">
          {TABS.map((item) => (
            <button key={item.id} type="button" role="tab" aria-selected={tab === item.id} onClick={() => setTab(item.id)} className={`shrink-0 rounded-md px-3 py-1.5 text-sm ${tab === item.id ? "bg-orange-300/10 text-orange-100" : "text-slate-400 hover:bg-white/[0.03] hover:text-slate-200"}`}>
              {item.label}
            </button>
          ))}
        </div>
        {tab === "drift" && aiSystemId ? <DriftTab aiSystemId={aiSystemId} windowDays={windowDays} setWindowDays={setWindowDays} /> : null}
        {tab === "try" && aiSystemId ? <TryTab aiSystemId={aiSystemId} profile={profile} /> : null}
        {tab === "profile" ? (profile ? <ProfileTab aiSystemId={aiSystemId} profile={profile} onSaved={setProfile} /> : <OperationalState state="loading" />) : null}
      </div>
    </AppShell>
  );
}
