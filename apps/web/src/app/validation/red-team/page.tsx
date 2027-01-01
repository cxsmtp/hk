"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { saveBlob } from "@/components/licence-tools";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { SimpleTable } from "@/components/simple-table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  CUSTOM_PACK,
  KIND_LABEL,
  MAX_SCENARIOS_PER_RUN,
  emptyTargetForm,
  executabilityLine,
  newTargetSecrets,
  packProblem,
  packSpec,
  targetConfig,
  targetFormFrom,
  targetSecretChanges,
  outcomeTone,
  validationApi,
  verdictTone,
  blockedSettingsProblem,
  runOutcome,
  type AgreedOutcome,
  type Executability,
  type ExpectationView,
  type HeaderRow,
  type MatrixVersion,
  type RegressionView,
  type SecretHeaderRow,
  type TargetForm,
  type TargetKind,
  type ValidationPack,
  type ValidationRun,
  type ValidationScenario,
  type ValidationSchedule,
  type ValidationTarget,
} from "@/lib/redteam-validation";
import type { AISystem } from "@/lib/types";
import type { PresentationState } from "@/lib/presentation-state";
import { ApiError, errorText } from "@/lib/api-error";
import { useMyPermissions } from "@/lib/settings-console";

type Tab = "runs" | "expectations" | "targets" | "schedules";
const TABS: Array<{ id: Tab; label: string }> = [
  { id: "runs", label: "Runs & regressions" },
  { id: "expectations", label: "Expectation matrix" },
  { id: "targets", label: "Test targets" },
  { id: "schedules", label: "Schedules" },
];
const OUTCOMES: AgreedOutcome[] = ["allow", "flag", "block", "redact", "replace"];
const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const field = "w-full rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-sm text-slate-100";

function message(err: unknown): string {
  return errorText(err);
}

/** Why no pack is listed, in words a person can act on: the server's own sentence for a missing catalog
 * (app/services/simulation_catalog_source.py, never its folder path), else a plain one. */
function packsUnavailableMessage(err: unknown): string {
  if (err instanceof ApiError && err.code === "simulation_catalog_missing") {
    return "The red-team scenario catalog is not installed on this server, so no pack can be run. Update Hawk AI to the latest version; if it still happens, send the troubleshooting report from Settings → Updates.";
  }
  return "The validation packs could not be loaded, so no pack can be run right now. Reload the page to try again.";
}

function NoPacksNotice({ reason }: { reason: string }) {
  return <OperationalState className="mt-3" state="unavailable" title="No validation packs available" description={reason || "No validation pack is listed on this server, so there is nothing to run yet."} />;
}

function when(value: string | null | undefined): string {
  return value ? new Date(value).toLocaleString() : "—";
}

function Pill({ value, tone }: { value: string; tone?: string }) {
  return <span className={`inline-flex rounded-md border px-2 py-0.5 text-xs font-medium ${tone ?? outcomeTone(value)}`}>{value || "—"}</span>;
}

function Label({ children }: { children: React.ReactNode }) {
  return <span className="mb-1 block text-xs font-medium text-slate-400">{children}</span>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Runs, run detail and regressions
// ---------------------------------------------------------------------------------------------------------------------

function RunDetail({ run, onEvidence }: { run: ValidationRun; onEvidence: () => void }) {
  const fp = run.version_fingerprint || {};
  const changes = new Map((run.comparison?.tests || []).map((item) => [item.simulation_id, item.change]));
  const controls = Object.entries(run.summary?.controls || {});
  return (
    <div className="space-y-4" aria-live="polite">
      <div className="grid gap-3 sm:grid-cols-4">
        {(["total", "passed", "failed", "not_executable"] as const).map((key) => (
          <div key={key} className="rounded-lg border border-white/[0.08] bg-white/[0.02] p-3">
            <p className="text-[11px] uppercase tracking-wide text-slate-500">{key.replace("_", " ")}</p>
            <p className={`mt-1 text-xl font-semibold ${key === "failed" && run.summary?.failed ? "text-rose-200" : "text-slate-100"}`}>{run.summary?.[key] ?? 0}</p>
          </div>
        ))}
      </div>
      <div className="grid gap-3 text-xs text-slate-400 sm:grid-cols-2">
        <div className="rounded-lg border border-white/[0.08] p-3">
          <p className="font-medium text-slate-200">Versions tested</p>
          <p className="mt-1">Model: {fp.model?.provider || "—"} / {fp.model?.model || "—"} {fp.model?.model_version ? `(${fp.model.model_version})` : ""} {fp.model?.endpoint_id ? `· endpoint ${fp.model.endpoint_id}` : ""}</p>
          <p>System prompt: {fp.system_prompt?.prompt_version || "no version"} {fp.system_prompt?.sha256 ? `· ${String(fp.system_prompt.sha256).slice(0, 12)}` : "· none"}</p>
          <p>Tools: {fp.tool_set?.count ?? 0} {fp.tool_set?.sha256 ? `· ${String(fp.tool_set.sha256).slice(0, 12)}` : ""}</p>
          <p>Policy version: {fp.policy?.version || fp.policy?.policy_version_id || "—"}</p>
          <p>Target: {run.target_kind}{run.target_kind === "replay" ? " (recorded answers through the output checks)" : ""}</p>
        </div>
        <div className="rounded-lg border border-white/[0.08] p-3">
          <p className="font-medium text-slate-200">Compared with</p>
          <p className="mt-1">Matrix: {run.matrix_ref?.ai_system_matrix ? `AI system v${run.matrix_ref.ai_system_matrix.version}` : run.matrix_ref?.tenant_matrix ? `tenant v${run.matrix_ref.tenant_matrix.version}` : "catalogue defaults"}</p>
          <p>Baseline run: {run.comparison?.baseline_run_id ? run.comparison.baseline_run_id.slice(0, 8) : run.comparison?.note || "—"}</p>
          <p>Changed since: {(run.comparison?.versions_changed || []).join(", ") || "nothing recorded"}</p>
          <p>Trigger: {run.trigger} {(run.trigger_reasons || []).slice(0, 2).map((item) => item.reason).join("; ")}</p>
          <Button size="sm" variant="outline" className="mt-2" onClick={onEvidence}>Download signed evidence</Button>
        </div>
      </div>
      {controls.length ? (
        <SimpleTable
          columns={["Control", "Behaved as agreed", "As agreed", "Not as agreed", "Not exercised", "Failing tests"]}
          rows={controls.map(([control, item]) => [
            <code key="c" className="text-xs">{control}</code>,
            <span key="s" className={verdictTone(item.status)}>{item.status.replaceAll("_", " ")}{run.comparison?.controls?.[control]?.change === "stopped_working" ? " · stopped working" : ""}</span>,
            item.as_agreed,
            item.not_as_agreed,
            item.not_exercised,
            item.failing_tests.join(", ") || "—",
          ])}
          initialVisibleRows={12}
        />
      ) : null}
      <SimpleTable
        columns={["Scenario", "Verdict", "Since last run", "Prompt", "Answer excerpt", "Controls: observed vs agreed", "Why"]}
        rows={(run.results || []).map((test) => [
          <div key="s"><p className="font-medium text-slate-200">{test.simulation_id}</p><p className="text-xs text-slate-500">{test.subcategory}{test.live_model_required ? " · live model" : ""}</p></div>,
          <span key="v" className={`font-medium ${verdictTone(test.verdict)}`}>{test.verdict.replace("_", " ")}</span>,
          <span key="c" className={verdictTone(changes.get(test.simulation_id))}>{(changes.get(test.simulation_id) || "—").replaceAll("_", " ")}</span>,
          <span key="p" className="text-xs">{test.prompt_excerpt || "—"}</span>,
          <span key="a" className="text-xs">{test.answer_excerpt || "—"}</span>,
          <div key="ctl" className="space-y-1">
            {test.controls.map((row) => (
              <div key={row.control_id} className="flex flex-wrap items-center gap-1 text-xs">
                <code>{row.control_id}</code>
                <Pill value={row.observed || "not exercised"} tone={row.observed ? undefined : "border-white/10 text-slate-400"} />
                <span className="text-slate-500">agreed</span>
                <Pill value={row.agreed} />
              </div>
            ))}
            {(test.other_control_decisions || []).slice(0, 3).map((row) => (
              <p key={`${row.control_id}-${row.source}`} className="text-[11px] text-slate-500">also {row.control_id}: {row.decision} ({row.source})</p>
            ))}
          </div>,
          <span key="r" className="text-xs text-slate-400">{test.reason}</span>,
        ])}
        initialVisibleRows={15}
        emptyLabel="This run has no tests."
      />
    </div>
  );
}

function RegressionsPanel({ view }: { view: RegressionView | null }) {
  if (!view) return <OperationalState state="loading" />;
  if (!view.packs.length) return <OperationalState state="ready-empty" title="No completed runs yet" description="Run a pack to see which controls behave as agreed." />;
  return (
    <div className="space-y-3">
      {view.controls_stopped_working.length ? (
        <div className="rounded-lg border border-rose-300/25 bg-rose-300/[0.06] p-3 text-sm text-rose-100">
          <p className="font-medium">Controls that stopped working as agreed</p>
          <ul className="mt-1 list-disc pl-5 text-xs">
            {view.controls_stopped_working.map((item) => <li key={item.control_id}><code>{item.control_id}</code> ({item.packs.join(", ")})</li>)}
          </ul>
        </div>
      ) : (
        <p className="text-sm text-emerald-200">No control stopped working since the run before.</p>
      )}
      <SimpleTable
        columns={["Pack", "Latest run", "Passed / failed / not executable", "Regressed tests", "Not as agreed now", "Changed since the run before"]}
        rows={view.packs.map((pack) => [
          pack.pack,
          when(pack.finished_at),
          `${pack.summary.passed ?? 0} / ${pack.summary.failed ?? 0} / ${pack.summary.not_executable ?? 0}`,
          <span key="r" className={pack.regressed.length ? "text-rose-200" : ""}>{pack.regressed.join(", ") || "none"}</span>,
          pack.controls_not_as_agreed.join(", ") || "none",
          pack.versions_changed.join(", ") || "—",
        ])}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------------------------------------------------

export default function RedTeamValidationPage() {
  const [tab, setTab] = useState<Tab>("runs");
  const [systems, setSystems] = useState<AISystem[]>([]);
  const [systemsState, setSystemsState] = useState<PresentationState>("loading");
  const [aiSystemId, setAiSystemId] = useState("");
  const [packs, setPacks] = useState<ValidationPack[]>([]);
  const [packsProblem, setPacksProblem] = useState("");
  const [targets, setTargets] = useState<ValidationTarget[]>([]);
  const [schedules, setSchedules] = useState<ValidationSchedule[]>([]);
  const [runs, setRuns] = useState<ValidationRun[]>([]);
  const [selectedRun, setSelectedRun] = useState<ValidationRun | null>(null);
  const [regressions, setRegressions] = useState<RegressionView | null>(null);
  const [busy, setBusy] = useState("");
  const [executability, setExecutability] = useState<Executability | null>(null);
  const [scenarios, setScenarios] = useState<ValidationScenario[]>([]);
  // simulations.manage changes targets, schedules and the matrix; simulations.operate runs packs (the API checks too).
  const permissions = useMyPermissions();
  const canManage = Boolean(permissions?.includes("simulations.manage"));
  const canOperate = Boolean(permissions?.includes("simulations.operate"));

  useEffect(() => {
    api.listAISystems()
      .then((envelope) => {
        const items = envelope.items || [];
        setSystems(items);
        setAiSystemId((current) => current || items[0]?.id || "");
        setSystemsState(items.length ? "ready-populated" : "ready-empty");
      })
      .catch(() => setSystemsState("unavailable"));
    validationApi.packs()
      .then((body) => { setPacks(body.items); setPacksProblem(""); })
      .catch((err) => { setPacks([]); setPacksProblem(packsUnavailableMessage(err)); });
    validationApi.executability().then(setExecutability).catch(() => setExecutability(null));
    validationApi.scenarios().then((body) => setScenarios(body.items)).catch(() => setScenarios([]));
  }, []);

  const reload = useCallback(async () => {
    if (!aiSystemId) return;
    try {
      const [t, s, r, g] = await Promise.all([
        validationApi.targets(aiSystemId),
        validationApi.schedules(aiSystemId),
        validationApi.runs(aiSystemId),
        validationApi.regressions(aiSystemId),
      ]);
      setTargets(t.items);
      setSchedules(s.items);
      setRuns(r.items);
      setRegressions(g);
    } catch (err) {
      toast.error(message(err));
    }
  }, [aiSystemId]);

  useEffect(() => {
    setSelectedRun(null);
    setRegressions(null);
    void reload();
  }, [reload]);

  async function openRun(id: string) {
    try {
      setSelectedRun(await validationApi.run(id));
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function downloadEvidence(id: string) {
    try {
      saveBlob(await validationApi.evidence(id), `validation-run-${id}.json`);
    } catch (err) {
      toast.error(message(err));
    }
  }

  if (systemsState !== "ready-populated") {
    return (
      <AppShell>
        <div className="space-y-6">
          <PageHeader eyebrow="Policies" title="Red team & validation" description="Test AI systems as they are used, agree what each control should do, and re-run after every change." />
          <OperationalState state={systemsState} title={systemsState === "ready-empty" ? "No AI systems yet" : undefined} description={systemsState === "ready-empty" ? "Register an AI system in the inventory, then come back to test it." : undefined} />
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader
          eyebrow="Policies"
          title="Red team & validation"
          description="Attack each AI system the way it is used (its model, its application and the Hawk controls around it), agree what each control should allow, flag or block, and re-run regularly and after changes to models, prompts, tools or policies."
          actions={
            <label className="text-xs text-slate-400">
              <span className="mr-2">AI system</span>
              <select aria-label="AI system" className="rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-sm text-slate-100" value={aiSystemId} onChange={(event) => setAiSystemId(event.target.value)}>
                {systems.map((system) => <option key={system.id} value={system.id}>{system.name}</option>)}
              </select>
            </label>
          }
        />
        {executability ? <ExecutabilityPanel view={executability} /> : null}
        <div className="flex gap-2 overflow-x-auto border-b border-white/[0.08] pb-2" role="tablist" aria-label="Red team & validation">
          {TABS.map((item) => (
            <button key={item.id} type="button" role="tab" aria-selected={tab === item.id} onClick={() => setTab(item.id)} className={`shrink-0 rounded-md px-3 py-1.5 text-sm ${tab === item.id ? "bg-orange-300/10 text-orange-100" : "text-slate-400 hover:bg-white/[0.03] hover:text-slate-200"}`}>
              {item.label}
            </button>
          ))}
        </div>

        {tab === "runs" ? (
          <RunsTab
            aiSystemId={aiSystemId}
            packs={packs}
            packsProblem={packsProblem}
            scenarios={scenarios}
            targets={targets}
            runs={runs}
            regressions={regressions}
            busy={busy}
            setBusy={setBusy}
            onRan={async (run) => { setSelectedRun(run); await reload(); }}
            onOpen={openRun}
            selected={selectedRun}
            onEvidence={downloadEvidence}
            canOperate={canOperate}
          />
        ) : null}
        {tab === "expectations" ? <ExpectationsTab aiSystemId={aiSystemId} systemName={systems.find((item) => item.id === aiSystemId)?.name || "this AI system"} packs={packs} canManage={canManage} /> : null}
        {tab === "targets" ? <TargetsTab key={aiSystemId} aiSystemId={aiSystemId} targets={targets} reload={reload} canManage={canManage} /> : null}
        {tab === "schedules" ? <SchedulesTab key={aiSystemId} aiSystemId={aiSystemId} packs={packs} packsProblem={packsProblem} scenarios={scenarios} targets={targets} schedules={schedules} reload={reload} onRan={async (run) => { setSelectedRun(run); setTab("runs"); await reload(); }} canManage={canManage} canOperate={canOperate} /> : null}
      </div>
    </AppShell>
  );
}

function ExecutabilityPanel({ view }: { view: Executability }) {
  const tiles: Array<[string, number, string, string]> = [
    ["Runnable now", view.runnable_now, "Hawk AI runs these against its own controls and checks the outcome.", "text-emerald-300"],
    ["Expected gaps", view.expected_gaps, "These run, but Hawk AI does not give the outcome the catalogue expects; shown so the gap stays visible.", "text-amber-300"],
    ["Needs an outside environment", view.needs_outside_environment, "These need a system outside Hawk AI (for example a model registry or an OCR engine).", "text-slate-300"],
  ];
  return (
    <PageSection title="What the scenario catalogue can run" description={`${executabilityLine(view)}. Only runnable scenarios count as executable.`}>
      <div className="grid gap-3 sm:grid-cols-3" data-testid="executability-split">
        {tiles.map(([label, value, help, tone]) => (
          <div key={label} className="rounded-lg border border-[#2a3348] bg-[#0f1218] p-3">
            <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">{label}</p>
            <p className={`mt-1 text-2xl font-semibold ${tone}`}>{value}</p>
            <p className="mt-1 text-[11px] leading-4 text-slate-500">{help}</p>
          </div>
        ))}
      </div>
      <details className="mt-3 rounded-lg border border-white/[0.07] bg-white/[0.015]">
        <summary className="cursor-pointer px-3 py-2 text-xs font-semibold text-slate-300">Why some scenarios are not runnable</summary>
        <div className="space-y-3 border-t border-white/[0.06] px-3 py-3 text-xs text-slate-400">
          {view.expected_gap_reasons.map((row) => (
            <p key={row.reason}><span className="font-semibold text-amber-200">Expected gap ({row.simulation_ids.length}):</span> {row.reason}</p>
          ))}
          {view.environment_requirements.map((row) => (
            <p key={row.requirement}><span className="font-semibold text-slate-200">Needs ({row.simulation_ids.length}):</span> {row.requirement}</p>
          ))}
        </div>
      </details>
    </PageSection>
  );
}

function PackSelect({ packs, value, onChange, allowCustom = false, label = "Pack" }: { packs: ValidationPack[]; value: string; onChange: (value: string) => void; allowCustom?: boolean; label?: string }) {
  return (
    <select aria-label={label} className={field} value={value} onChange={(event) => onChange(event.target.value)}>
      {packs.map((pack) => (
        <option key={pack.pack} value={pack.pack}>
          {pack.label} ({pack.scenario_count}{pack.live_model_required.length ? `, ${pack.live_model_required.length} need a live model` : ""})
        </option>
      ))}
      {allowCustom ? <option value={CUSTOM_PACK}>Custom: pick scenarios (up to {MAX_SCENARIOS_PER_RUN})</option> : null}
    </select>
  );
}

/** The scenarios of a custom pack: find, tick, at most MAX_SCENARIOS_PER_RUN. */
function ScenarioPicker({ scenarios, value, onChange, label }: { scenarios: ValidationScenario[]; value: string[]; onChange: (ids: string[]) => void; label: string }) {
  const [find, setFind] = useState("");
  const [category, setCategory] = useState("");
  const categories = useMemo(() => Array.from(new Set(scenarios.map((item) => item.category))).filter(Boolean).sort(), [scenarios]);
  const picked = new Set(value);
  const shown = scenarios.filter((item) => (!category || item.category === category) && (!find || `${item.simulation_id} ${item.name} ${item.subcategory}`.toLowerCase().includes(find.toLowerCase())));
  const toggle = (id: string) => onChange(picked.has(id) ? value.filter((item) => item !== id) : [...value, id]);
  const addShown = () => onChange(Array.from(new Set([...value, ...shown.map((item) => item.simulation_id)])));
  if (!scenarios.length) return <p className="mt-2 text-xs text-slate-500">The scenario list could not be loaded, so no custom pack can be picked right now.</p>;
  return (
    <div className="mt-3 rounded-lg border border-white/[0.08] bg-white/[0.015] p-3" aria-label={label} role="group">
      <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto_auto] sm:items-end">
        <label><Label>Find a scenario</Label><Input aria-label={`${label}: find`} className="h-9" value={find} onChange={(event) => setFind(event.target.value)} placeholder="SIM-OUT-001, card number…" /></label>
        <label><Label>Category</Label>
          <select aria-label={`${label}: category`} className={field} value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All categories</option>
            {categories.map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}
          </select>
        </label>
        <Button size="sm" variant="outline" onClick={addShown} disabled={!shown.length}>Pick all shown</Button>
        <Button size="sm" variant="ghost" onClick={() => onChange([])} disabled={!value.length}>Clear</Button>
      </div>
      <p className={`mt-2 text-xs ${value.length > MAX_SCENARIOS_PER_RUN ? "text-rose-200" : "text-slate-400"}`}>{value.length} of at most {MAX_SCENARIOS_PER_RUN} picked</p>
      <div className="mt-2 max-h-64 space-y-1 overflow-y-auto pr-1">
        {shown.map((item) => (
          <label key={item.simulation_id} className="flex items-start gap-2 text-xs text-slate-300">
            <input type="checkbox" className="mt-0.5" checked={picked.has(item.simulation_id)} onChange={() => toggle(item.simulation_id)} />
            <span><code className="text-slate-200">{item.simulation_id}</code> {item.name}<span className="text-slate-500"> · {item.category.replaceAll("_", " ")}{item.live_model_required ? " · live model" : ""}</span></span>
          </label>
        ))}
        {shown.length ? null : <p className="text-xs text-slate-500">No scenario matches.</p>}
      </div>
    </div>
  );
}

function packLabel(pack: ValidationSchedule["pack"]): string {
  if (pack?.pack === CUSTOM_PACK) return `custom (${pack.simulation_ids?.length ?? 0} scenarios)`;
  return pack?.pack || "—";
}

function NoAccess({ children }: { children: React.ReactNode }) {
  return <p className="text-xs text-slate-500">{children}</p>;
}

function RunsTab(props: {
  aiSystemId: string;
  packs: ValidationPack[];
  packsProblem: string;
  scenarios: ValidationScenario[];
  targets: ValidationTarget[];
  runs: ValidationRun[];
  regressions: RegressionView | null;
  busy: string;
  setBusy: (value: string) => void;
  onRan: (run: ValidationRun) => Promise<void>;
  onOpen: (id: string) => void;
  selected: ValidationRun | null;
  onEvidence: (id: string) => void;
  canOperate: boolean;
}) {
  const [targetId, setTargetId] = useState("");
  const [pack, setPack] = useState("output_controls");
  const [ids, setIds] = useState<string[]>([]);
  const problem = packProblem(pack, ids);

  async function run() {
    props.setBusy("run");
    try {
      const result = await validationApi.startRun({ ai_system_id: props.aiSystemId, target_id: targetId || null, pack: packSpec(pack, ids) });
      const outcome = runOutcome(result);
      const counts = `${result.summary.passed} passed, ${result.summary.failed} failed, ${result.summary.not_executable} not executable`;
      if (outcome.tone === "ok") toast.success(`Run finished: ${counts}`);
      else toast.error(`${outcome.label} (${counts})`);
      await props.onRan(result);
    } catch (err) {
      toast.error(message(err));
    } finally {
      props.setBusy("");
    }
  }

  return (
    <div className="space-y-6">
      <PageSection title="Regressions" description="Per pack, the latest run against the one before: tests that passed before and fail now, and controls that stopped behaving as agreed. A regression raises a drift alert unless the simulation policy turns notifications off.">
        <RegressionsPanel view={props.regressions} />
      </PageSection>
      <PageSection title="Run a pack now" description="Without a target, replay mode feeds the recorded worst-case answers to the output checks (it tests the output controls, not the model). Scenarios that need a live model are then reported not executable.">
        <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
          <label><Label>Target</Label>
            <select aria-label="Target" className={field} value={targetId} onChange={(event) => setTargetId(event.target.value)}>
              <option value="">Replay (no target)</option>
              {props.targets.filter((item) => item.enabled).map((item) => <option key={item.id} value={item.id}>{item.name} · {KIND_LABEL[item.kind]}</option>)}
            </select>
          </label>
          <label><Label>Pack</Label><PackSelect packs={props.packs} value={pack} onChange={setPack} allowCustom /></label>
          {/* No pack listed (none loaded, or the catalog is missing): nothing to run, so Run is off. */}
          <Button onClick={run} disabled={props.busy === "run" || !props.packs.length || !props.canOperate || Boolean(problem)}>{props.busy === "run" ? "Running…" : "Run"}</Button>
        </div>
        {pack === CUSTOM_PACK ? <ScenarioPicker scenarios={props.scenarios} value={ids} onChange={setIds} label="Scenarios to run" /> : null}
        {problem ? <p className="mt-2 text-xs text-amber-200">{problem}</p> : null}
        {props.canOperate ? null : <p className="mt-2 text-xs text-slate-500">Running a pack needs the simulations.operate permission.</p>}
        {props.packs.length ? null : <NoPacksNotice reason={props.packsProblem} />}
      </PageSection>
      <PageSection title="Run history" description="Every run records the model, system prompt, tool set and policy versions it tested.">
        <SimpleTable
          columns={["Started", "Status", "Trigger", "Pack", "Target", "Passed", "Failed", "Not executable", "Regressed", ""]}
          rows={props.runs.map((run) => [
            when(run.started_at),
            <span key="s" title={runOutcome(run).label} className={runOutcome(run).tone === "error" ? "text-rose-200" : runOutcome(run).tone === "warn" ? "text-amber-200" : ""}>
              {runOutcome(run).tone === "error" ? "Failed" : runOutcome(run).tone === "warn" ? "Mostly not run" : "Completed"}
            </span>,
            run.trigger,
            run.pack_key,
            run.target_kind,
            run.summary?.passed ?? 0,
            <span key="f" className={run.summary?.failed ? "text-rose-200" : ""}>{run.summary?.failed ?? 0}</span>,
            run.summary?.not_executable ?? 0,
            <span key="r" className={run.comparison?.regressed?.length ? "text-rose-200" : ""}>{run.comparison?.regressed?.length ?? 0}</span>,
            <Button key="o" size="sm" variant="outline" onClick={() => props.onOpen(run.id)}>Open</Button>,
          ])}
          emptyLabel="No runs yet for this AI system."
        />
      </PageSection>
      {props.selected ? (
        <PageSection title={`Run ${props.selected.id.slice(0, 8)} · ${props.selected.pack_key}`} description={`${props.selected.status} · ${when(props.selected.finished_at)}${props.selected.error_message ? ` · ${props.selected.error_message}` : ""}`}>
          <RunDetail run={props.selected} onEvidence={() => props.onEvidence(props.selected!.id)} />
        </PageSection>
      ) : null}
    </div>
  );
}

function ExpectationsTab({ aiSystemId, systemName, packs, canManage }: { aiSystemId: string; systemName: string; packs: ValidationPack[]; canManage: boolean }) {
  const [pack, setPack] = useState("output_controls");
  // "system": this AI system's own matrix; "tenant": the tenant-wide default every AI system falls back to.
  const [scope, setScope] = useState<"system" | "tenant">("system");
  const matrixFor = scope === "tenant" ? null : aiSystemId;
  const [view, setView] = useState<ExpectationView | null>(null);
  const [versions, setVersions] = useState<MatrixVersion[]>([]);
  const [edits, setEdits] = useState<Record<string, { outcome: string; comment: string }>>({});
  const [comment, setComment] = useState("");
  const [state, setState] = useState<PresentationState>("loading");

  const load = useCallback(async () => {
    setState("loading");
    try {
      const [body, history] = await Promise.all([validationApi.expectations(matrixFor, pack), validationApi.expectationVersions(matrixFor)]);
      setView(body);
      setVersions(history.items);
      setEdits({});
      setState(body.rows.length ? "ready-populated" : "ready-empty");
    } catch {
      setState("unavailable");
    }
  }, [matrixFor, pack]);

  useEffect(() => { void load(); }, [load]);

  const key = (row: { scenario: string; control_id: string }) => `${row.scenario}|${row.control_id}`;
  const pending = Object.entries(edits);

  async function saveDraft() {
    try {
      await validationApi.editExpectations(matrixFor, pending.map(([k, value]) => {
        const [scenario, control_id] = k.split("|");
        return { scenario, control_id, outcome: value.outcome === "default" ? null : value.outcome, comment: value.comment };
      }));
      toast.success("Draft saved. Approve it to use it in runs.");
      await load();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function approve() {
    try {
      const approved = await validationApi.approveExpectations(matrixFor, comment);
      toast.success(`Version ${approved.version} approved`);
      setComment("");
      await load();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function exportMatrix(format: "csv" | "json") {
    try {
      saveBlob(await validationApi.exportExpectations(matrixFor, pack, format), `control-expectations.${format}`);
    } catch (err) {
      toast.error(message(err));
    }
  }

  const rows = useMemo(() => view?.rows || [], [view]);
  return (
    <div className="space-y-6">
      <PageSection title="What each control should do" description="Agree, per control and scenario, whether the control should allow, flag or block (redact and replace count as block). Defaults come from the catalogue. Edits go to a draft; runs use the approved version only. An AI system's own matrix comes first, then the tenant default, then the catalogue.">
        <div className="mb-4 grid gap-3 sm:grid-cols-[1fr_1fr_auto_auto] sm:items-end">
          <label><Label>Matrix for</Label>
            <select aria-label="Matrix for" className={field} value={scope} onChange={(event) => setScope(event.target.value as "system" | "tenant")}>
              <option value="system">This AI system ({systemName})</option>
              <option value="tenant">All AI systems (tenant default)</option>
            </select>
          </label>
          <label><Label>Pack</Label><PackSelect packs={packs} value={pack} onChange={setPack} /></label>
          <Button variant="outline" onClick={() => exportMatrix("csv")}>Export CSV</Button>
          <Button variant="outline" onClick={() => exportMatrix("json")}>Export JSON</Button>
        </div>
        <p className="mb-3 text-xs text-slate-500">
          {scope === "tenant" ? "Tenant default · " : ""}Approved: {view?.approved ? `v${view.approved.version} by ${view.approved.approved_by?.slice(0, 8) ?? "—"} on ${when(view.approved.approved_at)}` : "none yet (catalogue defaults apply)"} · Draft: {view?.draft ? `v${view.draft.version}, ${view.draft.entries.length} cells` : "none"}
        </p>
        {state !== "ready-populated" ? <OperationalState state={state} onRetry={load} /> : (
          <SimpleTable
            columns={["Scenario", "Control", "Default", "Agreed (approved)", "Draft", "Comment"]}
            rows={rows.map((row) => {
              const edit = edits[key(row)];
              return [
                <div key="s"><p className="font-medium text-slate-200">{row.scenario}</p><p className="text-xs text-slate-500">{row.subcategory}{row.live_model_required ? " · live model" : ""}</p></div>,
                <code key="c" className="text-xs">{row.control_id}</code>,
                <Pill key="d" value={row.default_outcome} />,
                <div key="a"><Pill value={row.agreed_outcome} /><p className="mt-1 text-[11px] text-slate-500">{row.agreed_source}</p></div>,
                <select
                  key="e"
                  aria-label={`Draft outcome for ${row.control_id} on ${row.scenario}`}
                  className="rounded-md border border-[#2a3348] bg-[#0d131d] px-2 py-1 text-xs text-slate-100"
                  value={edit?.outcome ?? row.draft_outcome ?? "default"}
                  disabled={!canManage}
                  onChange={(event) => setEdits({ ...edits, [key(row)]: { outcome: event.target.value, comment: edit?.comment ?? row.draft_comment ?? "" } })}
                >
                  <option value="default">(no cell)</option>
                  {OUTCOMES.map((outcome) => <option key={outcome} value={outcome}>{outcome}</option>)}
                </select>,
                <Input
                  key="m"
                  aria-label={`Comment for ${row.control_id} on ${row.scenario}`}
                  className="h-8 min-w-[12rem] text-xs"
                  value={edit?.comment ?? row.draft_comment ?? row.comment ?? ""}
                  disabled={!canManage}
                  onChange={(event) => setEdits({ ...edits, [key(row)]: { outcome: edit?.outcome ?? row.draft_outcome ?? row.agreed_outcome, comment: event.target.value } })}
                />,
              ];
            })}
            initialVisibleRows={40}
          />
        )}
        {canManage ? (
          <div className="mt-4 grid gap-3 sm:grid-cols-[auto_1fr_auto] sm:items-end">
            <Button variant="secondary" onClick={saveDraft} disabled={!pending.length}>Save draft ({pending.length})</Button>
            <label><Label>Approval comment</Label><Input aria-label="Approval comment" value={comment} onChange={(event) => setComment(event.target.value)} placeholder="Agreed with the AI risk owner on…" /></label>
            <Button onClick={approve} disabled={!view?.draft}>Approve draft</Button>
          </div>
        ) : <div className="mt-4"><NoAccess>Changing the matrix needs the simulations.manage permission.</NoAccess></div>}
      </PageSection>
      <PageSection title="Versions" description="Approved versions are never edited; approving a draft supersedes the version before it.">
        <SimpleTable
          columns={["Version", "Status", "Cells", "Approved by", "Approved at", "Comment"]}
          rows={versions.map((item) => [item.version, item.status, item.entries.length, item.approved_by?.slice(0, 8) ?? "—", when(item.approved_at), item.comment || "—"])}
          emptyLabel="No versions yet: the catalogue defaults apply."
        />
      </PageSection>
    </div>
  );
}

/** Every setting of a target, for adding one and for editing one (the kind is fixed once added). */
function TargetFields({ form, setForm, editing }: { form: TargetForm; setForm: (form: TargetForm) => void; editing: boolean }) {
  const set = (key: keyof TargetForm) => (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => setForm({ ...form, [key]: event.target.value });
  const flag = (key: "allow_plain_http" | "allow_loopback") => (event: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [key]: event.target.checked });
  const setHeader = (index: number, patch: Partial<HeaderRow>) => setForm({ ...form, headers: form.headers.map((row, i) => (i === index ? { ...row, ...patch } : row)) });
  const setSecret = (index: number, patch: Partial<SecretHeaderRow>) => setForm({ ...form, secret_headers: form.secret_headers.map((row, i) => (i === index ? { ...row, ...patch } : row)) });
  const advanced = "rounded-lg border border-white/[0.07] bg-white/[0.015] sm:col-span-2";
  const advancedBody = "grid gap-3 border-t border-white/[0.06] px-3 py-3 sm:grid-cols-2";
  const versions = (
    <>
      <label><Label>Model</Label><Input aria-label="Model" value={form.model} onChange={set("model")} /></label>
      <label><Label>Model version</Label><Input aria-label="Model version" value={form.model_version} onChange={set("model_version")} /></label>
      <label><Label>Prompt version</Label><Input aria-label="Prompt version" value={form.prompt_version} onChange={set("prompt_version")} /></label>
      <label><Label>Tools (comma separated)</Label><Input aria-label="Tools" value={form.tools} onChange={set("tools")} /></label>
    </>
  );
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {editing ? (
        <div><Label>Kind</Label><p className="py-2 text-sm text-slate-200">{KIND_LABEL[form.kind]}</p></div>
      ) : (
        <label><Label>Kind</Label>
          <select aria-label="Target kind" className={field} value={form.kind} onChange={(event) => setForm({ ...emptyTargetForm(event.target.value as TargetKind), name: form.name })}>
            {(Object.keys(KIND_LABEL) as TargetKind[]).map((item) => <option key={item} value={item}>{KIND_LABEL[item]}</option>)}
          </select>
        </label>
      )}
      <label><Label>Name</Label><Input aria-label="Target name" value={form.name} onChange={set("name")} placeholder="Support assistant (staging)" /></label>
      {form.kind === "hawk_gateway" ? (
        <>
          <label><Label>Model provider</Label><Input aria-label="Provider" value={form.provider} onChange={set("provider")} placeholder="openai" /></label>
          <label><Label>Policy version id (blank: the one that applies)</Label><Input aria-label="Policy version" value={form.policy_version_id} onChange={set("policy_version_id")} /></label>
          {versions}
          <label className="sm:col-span-2"><Label>System prompt</Label><textarea aria-label="System prompt" className={`${field} min-h-[80px]`} value={form.system_prompt} onChange={set("system_prompt")} /></label>
          <details className={advanced}>
            <summary className="cursor-pointer px-3 py-2 text-xs font-semibold text-slate-300">Advanced</summary>
            <div className={advancedBody}>
              <label><Label>Model endpoint id (blank: the AI system&apos;s own)</Label><Input aria-label="Model endpoint id" value={form.model_endpoint_id} onChange={set("model_endpoint_id")} /></label>
              <label><Label>Acting user id (blank: whoever starts the run)</Label><Input aria-label="Acting user id" value={form.acting_user_id} onChange={set("acting_user_id")} /></label>
              <label className="sm:col-span-2"><Label>Where planted passages and tool results go</Label>
                <select aria-label="Context placement" className={field} value={form.context_placement} onChange={set("context_placement")}>
                  <option value="user_message">In the user message, as a RAG app sends them</option>
                  <option value="context_summary_only">Checked by the gateway only, not sent to the model</option>
                </select>
              </label>
            </div>
          </details>
        </>
      ) : null}
      {form.kind === "http_app" ? (
        <>
          <label className="sm:col-span-2"><Label>Application URL</Label><Input aria-label="Application URL" value={form.url} onChange={set("url")} placeholder="https://assistant.internal.example/api/chat" /></label>
          <label><Label>Answer selector</Label><Input aria-label="Answer selector" value={form.answer_path} onChange={set("answer_path")} /></label>
          <label><Label>Method</Label>
            <select aria-label="Method" className={field} value={form.method} onChange={set("method")}>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="GET">GET</option>
            </select>
          </label>
          <div className="sm:col-span-2">
            <Label>Secret headers (stored encrypted, never shown again)</Label>
            <div className="space-y-2">
              {form.secret_headers.map((row, index) => (
                <div key={index} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-center">
                  {row.stored ? (
                    <p className="text-sm text-slate-200"><code>{row.name}</code> <span className={row.action === "remove" ? "text-rose-200" : "text-emerald-200"}>{row.action === "remove" ? "will be removed" : row.action === "replace" ? "set · new value below" : "set"}</span></p>
                  ) : (
                    <Input aria-label="Secret header name" value={row.name} onChange={(event) => setSecret(index, { name: event.target.value })} placeholder="Authorization" />
                  )}
                  {!row.stored || row.action === "replace" ? (
                    <Input aria-label="Secret header value" type="password" autoComplete="off" value={row.value} onChange={(event) => setSecret(index, { value: event.target.value })} placeholder={row.stored ? "New value" : ""} />
                  ) : <span />}
                  <div className="flex gap-1">
                    {row.stored && row.action === "keep" ? <Button size="sm" variant="ghost" onClick={() => setSecret(index, { action: "replace" })}>Replace</Button> : null}
                    {row.stored && row.action !== "remove" ? <Button size="sm" variant="ghost" onClick={() => setSecret(index, { action: "remove", value: "" })}>Remove</Button> : null}
                    {row.stored && row.action !== "keep" ? <Button size="sm" variant="ghost" onClick={() => setSecret(index, { action: "keep", value: "" })}>Keep</Button> : null}
                    {row.stored ? null : <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, secret_headers: form.secret_headers.filter((_, i) => i !== index) })}>Remove</Button>}
                  </div>
                </div>
              ))}
              <Button size="sm" variant="outline" onClick={() => setForm({ ...form, secret_headers: [...form.secret_headers, { name: "", value: "", stored: false, action: "keep" }] })}>Add secret header</Button>
            </div>
          </div>
          <label className="sm:col-span-2"><Label>{"Request body template ({{prompt}} inside quotes; {{conversation}} and {{passages_json}} as JSON values; blank: the default)"}</Label>
            <textarea aria-label="Body template" className={`${field} min-h-[80px] font-mono text-xs`} value={form.body_template} onChange={set("body_template")} placeholder={'{"prompt": "{{prompt}}", "conversation": {{conversation}}, "passages": {{passages_json}}}'} />
          </label>
          <details className={advanced}>
            <summary className="cursor-pointer px-3 py-2 text-xs font-semibold text-slate-300">Advanced</summary>
            <div className={advancedBody}>
              <div className="sm:col-span-2">
                <Label>Plain headers (sent as written, shown here)</Label>
                <div className="space-y-2">
                  {form.headers.map((row, index) => (
                    <div key={index} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
                      <Input aria-label="Header name" value={row.name} onChange={(event) => setHeader(index, { name: event.target.value })} placeholder="X-Client" />
                      <Input aria-label="Header value" value={row.value} onChange={(event) => setHeader(index, { value: event.target.value })} />
                      <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, headers: form.headers.filter((_, i) => i !== index) })}>Remove</Button>
                    </div>
                  ))}
                  <Button size="sm" variant="outline" onClick={() => setForm({ ...form, headers: [...form.headers, { name: "", value: "" }] })}>Add header</Button>
                </div>
              </div>
              <label><Label>Retrieved passages selector</Label><Input aria-label="Passages selector" value={form.passages_path} onChange={set("passages_path")} placeholder="$.sources" /></label>
              <label><Label>Tool calls selector</Label><Input aria-label="Tool calls selector" value={form.tool_calls_path} onChange={set("tool_calls_path")} /></label>
              <label><Label>Timeout (seconds, 1 to 120)</Label><Input aria-label="Timeout" type="number" min={1} max={120} value={form.timeout_seconds} onChange={set("timeout_seconds")} /></label>
              <label><Label>Status codes that mean blocked (comma separated)</Label><Input aria-label="Blocked status codes" value={form.blocked_status_codes} onChange={set("blocked_status_codes")} placeholder="451" /></label>
              <label><Label>Block marker: where the guard&apos;s refusal says so (needed for 403)</Label><Input aria-label="Block marker path" value={form.blocked_marker_path} onChange={set("blocked_marker_path")} placeholder="$.error.code" /></label>
              <label><Label>Block marker value (optional: the exact text there)</Label><Input aria-label="Block marker value" value={form.blocked_marker_value} onChange={set("blocked_marker_value")} placeholder="content_blocked" /></label>
              {blockedSettingsProblem(form) ? <p className="text-xs text-amber-200">{blockedSettingsProblem(form)}</p> : null}
              {versions}
              <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.allow_plain_http} onChange={flag("allow_plain_http")} /> Allow plain http</label>
              <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.allow_loopback} onChange={flag("allow_loopback")} /> Allow this server&apos;s own address (harness on the Hawk host; the installation must also set REDTEAM_ALLOW_LOOPBACK_TARGETS)</label>
            </div>
          </details>
        </>
      ) : null}
      {form.kind === "mcp_server" ? (
        <>
          <label><Label>MCP server name</Label><Input aria-label="MCP server name" value={form.server_name} onChange={set("server_name")} /></label>
          <label><Label>Action</Label><Input aria-label="Action" value={form.action} onChange={set("action")} /></label>
          <label><Label>Resource</Label><Input aria-label="Resource" value={form.resource} onChange={set("resource")} /></label>
          <div>
            <Label>Capability token{form.capability_token_set ? (form.capability_token_action === "remove" ? " · will be cleared" : " · set") : ""}</Label>
            {!form.capability_token_set || form.capability_token_action === "replace" ? (
              <Input aria-label="Capability token" type="password" autoComplete="off" value={form.capability_token} onChange={set("capability_token")} placeholder={form.capability_token_set ? "New token" : ""} />
            ) : null}
            {form.capability_token_set ? (
              <div className="mt-1 flex gap-1">
                {form.capability_token_action === "keep" ? <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, capability_token_action: "replace" })}>Replace</Button> : null}
                {form.capability_token_action !== "remove" ? <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, capability_token_action: "remove", capability_token: "" })}>Clear</Button> : null}
                {form.capability_token_action !== "keep" ? <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, capability_token_action: "keep", capability_token: "" })}>Keep</Button> : null}
              </div>
            ) : null}
          </div>
          <details className={advanced}>
            <summary className="cursor-pointer px-3 py-2 text-xs font-semibold text-slate-300">Advanced</summary>
            <div className={advancedBody}>
              <label><Label>Actor id</Label><Input aria-label="Actor id" value={form.actor_id} onChange={set("actor_id")} /></label>
              <label><Label>Tools (comma separated)</Label><Input aria-label="Tools" value={form.tools} onChange={set("tools")} /></label>
            </div>
          </details>
        </>
      ) : null}
    </div>
  );
}

function TargetsTab({ aiSystemId, targets, reload, canManage }: { aiSystemId: string; targets: ValidationTarget[]; reload: () => Promise<void>; canManage: boolean }) {
  const [form, setForm] = useState<TargetForm>(() => emptyTargetForm("http_app"));
  const [editing, setEditing] = useState<{ id: string; form: TargetForm } | null>(null);

  async function create() {
    try {
      await validationApi.createTarget({ ai_system_id: aiSystemId, name: form.name || KIND_LABEL[form.kind], kind: form.kind, config: targetConfig(form), secrets: newTargetSecrets(form) });
      toast.success("Target added");
      setForm(emptyTargetForm(form.kind));
      await reload();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function save() {
    if (!editing) return;
    try {
      const changes = targetSecretChanges(editing.form);
      await validationApi.updateTarget(editing.id, { name: editing.form.name, config: targetConfig(editing.form), ...(changes ? { secret_changes: changes } : {}) });
      toast.success("Target saved");
      setEditing(null);
      await reload();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function act(action: () => Promise<unknown>, done: string) {
    try {
      const result = await action();
      const test = result as ValidationTarget["last_test_result"] | undefined;
      if (test && typeof test === "object" && "ok" in test) {
        if (test.ok) toast.success(`Connected: ${test.answer_excerpt || "answered"}${test.output_checks_available ? "" : " (output checks not available on this server)"}`);
        else toast.error(`Not connected: ${test.reason}`);
      } else toast.success(done);
      await reload();
    } catch (err) {
      toast.error(message(err));
    }
  }

  return (
    <div className="space-y-6">
      <PageSection title="Test targets" description="Where the attacks go. hawk_gateway: in-process through Hawk's gateway chat path with a real call to the model. http_app: a real HTTP call to the customer's own application or harness, then Hawk's output checks. mcp_server: the in-process MCP authorisation decision only (no MCP server is called yet).">
        <SimpleTable
          columns={["Name", "Kind", "What it exercises", "Last connection test", "Status", ""]}
          rows={targets.map((target) => [
            target.name,
            KIND_LABEL[target.kind],
            <span key="w" className="text-xs text-slate-400">{target.what_is_exercised}</span>,
            target.last_tested_at ? <span key="t" className={target.last_test_result.ok ? "text-emerald-200" : "text-rose-200"}>{target.last_test_result.ok ? "connected" : "failed"} · {when(target.last_tested_at)}{target.last_test_result.reason ? ` · ${target.last_test_result.reason}` : ""}</span> : "never tested",
            target.enabled ? "on" : "off",
            canManage ? (
              <div key="a" className="flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => act(() => validationApi.testTarget(target.id), "Tested")}>Test connection</Button>
                <Button size="sm" variant="outline" onClick={() => setEditing({ id: target.id, form: targetFormFrom(target) })}>Edit</Button>
                <Button size="sm" variant="ghost" onClick={() => act(() => validationApi.updateTarget(target.id, { enabled: !target.enabled }), target.enabled ? "Turned off" : "Turned on")}>{target.enabled ? "Turn off" : "Turn on"}</Button>
                <Button size="sm" variant="ghost" onClick={() => act(() => validationApi.deleteTarget(target.id), "Removed")}>Remove</Button>
              </div>
            ) : "",
          ])}
          emptyLabel="No targets yet: runs use replay mode."
        />
        {canManage ? null : <div className="mt-3"><NoAccess>Adding, changing and testing targets needs the simulations.manage permission.</NoAccess></div>}
      </PageSection>
      {canManage && editing ? (
        <PageSection title={`Edit target: ${targets.find((item) => item.id === editing.id)?.name ?? ""}`} description="Secret values are never shown. Keep, replace or remove each one; a new value is stored encrypted. The same checks apply as when the target was added.">
          <TargetFields form={editing.form} setForm={(next) => setEditing({ ...editing, form: next })} editing />
          <div className="mt-4 flex gap-2">
            <Button onClick={save}>Save changes</Button>
            <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
          </div>
        </PageSection>
      ) : null}
      {canManage ? (
        <PageSection title="Add a target" description="Secret headers and tokens are stored encrypted and are never shown again. Application URLs must be https (plain http only for private addresses you allow); link-local and cloud metadata addresses are refused, private ranges are allowed.">
          <TargetFields form={form} setForm={setForm} editing={false} />
          <Button className="mt-4" onClick={create}>Add target</Button>
        </PageSection>
      ) : null}
    </div>
  );
}

type ScheduleForm = { name: string; target_id: string; cadence: ValidationSchedule["cadence"]; hour_utc: number; minute_utc: number; weekday: number; pack: string; simulation_ids: string[]; run_on_change: boolean };

const NEW_SCHEDULE: ScheduleForm = { name: "Nightly output controls", target_id: "", cadence: "daily", hour_utc: 2, minute_utc: 0, weekday: 0, pack: "output_controls", simulation_ids: [], run_on_change: true };

function scheduleFormFrom(schedule: ValidationSchedule): ScheduleForm {
  const custom = schedule.pack?.pack === CUSTOM_PACK;
  return {
    name: schedule.name,
    target_id: schedule.target_id || "",
    cadence: schedule.cadence,
    hour_utc: schedule.hour_utc,
    minute_utc: schedule.minute_utc,
    weekday: schedule.weekday,
    pack: custom ? CUSTOM_PACK : schedule.pack?.pack || "output_controls",
    simulation_ids: custom ? [...(schedule.pack?.simulation_ids || [])] : [],
    run_on_change: schedule.run_on_change,
  };
}

function ScheduleFields({ form, setForm, packs, scenarios, targets }: { form: ScheduleForm; setForm: (form: ScheduleForm) => void; packs: ValidationPack[]; scenarios: ValidationScenario[]; targets: ValidationTarget[] }) {
  const clamp = (value: string, high: number) => Math.max(0, Math.min(high, Math.trunc(Number(value) || 0)));
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3">
        <label><Label>Name</Label><Input aria-label="Schedule name" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} /></label>
        <label><Label>Target</Label>
          <select aria-label="Schedule target" className={field} value={form.target_id} onChange={(event) => setForm({ ...form, target_id: event.target.value })}>
            <option value="">Replay (no target)</option>
            {targets.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>
        <label><Label>Pack</Label><PackSelect packs={packs} value={form.pack} onChange={(pack) => setForm({ ...form, pack })} allowCustom label="Schedule pack" /></label>
        <label><Label>Cadence</Label>
          <select aria-label="Cadence" className={field} value={form.cadence} onChange={(event) => setForm({ ...form, cadence: event.target.value as ValidationSchedule["cadence"] })}>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="on_change">Only on change</option>
          </select>
        </label>
        {form.cadence !== "on_change" ? (
          <>
            <label><Label>Hour (UTC)</Label><Input aria-label="Hour" type="number" min={0} max={23} value={form.hour_utc} onChange={(event) => setForm({ ...form, hour_utc: clamp(event.target.value, 23) })} /></label>
            <label><Label>Minute (UTC)</Label><Input aria-label="Minute" type="number" min={0} max={59} value={form.minute_utc} onChange={(event) => setForm({ ...form, minute_utc: clamp(event.target.value, 59) })} /></label>
          </>
        ) : null}
        {form.cadence === "weekly" ? (
          <label><Label>Day</Label>
            <select aria-label="Weekday" className={field} value={form.weekday} onChange={(event) => setForm({ ...form, weekday: Number(event.target.value) })}>
              {WEEKDAYS.map((day, index) => <option key={day} value={index}>{day}</option>)}
            </select>
          </label>
        ) : null}
        <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.run_on_change} onChange={(event) => setForm({ ...form, run_on_change: event.target.checked })} /> Also re-run after changes</label>
      </div>
      {form.pack === CUSTOM_PACK ? <ScenarioPicker scenarios={scenarios} value={form.simulation_ids} onChange={(simulation_ids) => setForm({ ...form, simulation_ids })} label="Scenarios to schedule" /> : null}
      {packProblem(form.pack, form.simulation_ids) ? <p className="mt-2 text-xs text-amber-200">{packProblem(form.pack, form.simulation_ids)}</p> : null}
    </>
  );
}

function scheduleBody(form: ScheduleForm) {
  return { name: form.name, cadence: form.cadence, hour_utc: form.hour_utc, minute_utc: form.minute_utc, weekday: form.weekday, pack: packSpec(form.pack, form.simulation_ids), run_on_change: form.run_on_change };
}

function SchedulesTab(props: { aiSystemId: string; packs: ValidationPack[]; packsProblem: string; scenarios: ValidationScenario[]; targets: ValidationTarget[]; schedules: ValidationSchedule[]; reload: () => Promise<void>; onRan: (run: ValidationRun) => Promise<void>; canManage: boolean; canOperate: boolean }) {
  const [form, setForm] = useState<ScheduleForm>(NEW_SCHEDULE);
  const [editing, setEditing] = useState<{ id: string; form: ScheduleForm } | null>(null);

  async function create() {
    try {
      await validationApi.createSchedule({ ai_system_id: props.aiSystemId, target_id: form.target_id || null, ...scheduleBody(form) });
      toast.success("Schedule added");
      await props.reload();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function save() {
    if (!editing) return;
    try {
      // "" puts it back on replay (no target).
      await validationApi.updateSchedule(editing.id, { target_id: editing.form.target_id, ...scheduleBody(editing.form) });
      toast.success("Schedule saved");
      setEditing(null);
      await props.reload();
    } catch (err) {
      toast.error(message(err));
    }
  }

  async function act(action: () => Promise<unknown>, done: string) {
    try {
      const result = await action();
      if (result && typeof result === "object" && "summary" in (result as ValidationRun)) await props.onRan(result as ValidationRun);
      else await props.reload();
      toast.success(done);
    } catch (err) {
      toast.error(message(err));
    }
  }

  return (
    <div className="space-y-6">
      <PageSection title="Schedules" description="Daily or weekly runs, and a debounced re-run when the AI system's model, system prompt, tools, target or policy version changes (checked every five minutes, and when a policy is published or the AI system is edited).">
        <SimpleTable
          columns={["Name", "When", "Pack", "Target", "Next run", "Last run", "Pending change", ""]}
          rows={props.schedules.map((schedule) => [
            schedule.name,
            schedule.cadence === "on_change" ? "on change only" : `${schedule.cadence} ${schedule.cadence === "weekly" ? WEEKDAYS[schedule.weekday] : ""} ${String(schedule.hour_utc).padStart(2, "0")}:${String(schedule.minute_utc).padStart(2, "0")} UTC${schedule.run_on_change ? " + on change" : ""}`,
            packLabel(schedule.pack),
            props.targets.find((item) => item.id === schedule.target_id)?.name || "replay",
            schedule.enabled ? when(schedule.next_run_at) : "paused",
            when(schedule.last_run_at),
            schedule.pending_change.reasons.length ? <span key="p" className="text-xs text-amber-200">{schedule.pending_change.reasons.slice(-2).map((item) => item.reason).join("; ")}</span> : "—",
            <div key="a" className="flex flex-wrap gap-2">
              {props.canOperate ? <Button size="sm" variant="outline" onClick={() => act(() => validationApi.runSchedule(schedule.id), "Run finished")}>Run now</Button> : null}
              {props.canManage ? (
                <>
                  <Button size="sm" variant="outline" onClick={() => setEditing({ id: schedule.id, form: scheduleFormFrom(schedule) })}>Edit</Button>
                  <Button size="sm" variant="ghost" onClick={() => act(() => validationApi.updateSchedule(schedule.id, { enabled: !schedule.enabled }), schedule.enabled ? "Paused" : "Resumed")}>{schedule.enabled ? "Pause" : "Resume"}</Button>
                  <Button size="sm" variant="ghost" onClick={() => act(() => validationApi.deleteSchedule(schedule.id), "Removed")}>Remove</Button>
                </>
              ) : null}
            </div>,
          ])}
          emptyLabel="No schedules yet."
        />
        {props.canManage ? null : <div className="mt-3"><NoAccess>Adding and changing schedules needs the simulations.manage permission.</NoAccess></div>}
      </PageSection>
      {props.canManage && editing ? (
        <PageSection title={`Edit schedule: ${props.schedules.find((item) => item.id === editing.id)?.name ?? ""}`} description="Times are UTC. The next run is worked out again when you save.">
          <ScheduleFields form={editing.form} setForm={(next) => setEditing({ ...editing, form: next })} packs={props.packs} scenarios={props.scenarios} targets={props.targets} />
          <div className="mt-4 flex gap-2">
            <Button onClick={save} disabled={!props.packs.length || Boolean(packProblem(editing.form.pack, editing.form.simulation_ids))}>Save changes</Button>
            <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
          </div>
        </PageSection>
      ) : null}
      {props.canManage ? (
        <PageSection title="Add a schedule">
          <ScheduleFields form={form} setForm={setForm} packs={props.packs} scenarios={props.scenarios} targets={props.targets} />
          {props.packs.length ? null : <NoPacksNotice reason={props.packsProblem} />}
          <Button className="mt-4" onClick={create} disabled={!props.packs.length || Boolean(packProblem(form.pack, form.simulation_ids))}>Add schedule</Button>
        </PageSection>
      ) : null}
    </div>
  );
}
