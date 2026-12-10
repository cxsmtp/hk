// Red team & validation (/validation/* on the API; apps/api/app/services/redteam_validation): test targets, the
// control expectation matrix, schedules, runs, comparisons and regressions.

import { api, request } from "@/lib/api";

export type TargetKind = "hawk_gateway" | "http_app" | "mcp_server";
export type AgreedOutcome = "allow" | "flag" | "block" | "redact" | "replace";
export type OutcomeClass = "allow" | "flag" | "block" | "";

export type ValidationTarget = {
  id: string;
  ai_system_id: string;
  name: string;
  kind: TargetKind;
  network: string;
  config: Record<string, unknown>;
  secrets: Record<string, unknown>;
  enabled: boolean;
  last_tested_at: string | null;
  last_test_result: { ok?: boolean; reason?: string; answer_excerpt?: string; http_status?: number; output_checks_available?: boolean; output_checks_reason?: string; latency_ms?: number };
  what_is_exercised: string;
};

export type ValidationPack = { pack: string; label: string; scenario_count: number; live_model_required: string[]; replayable: number };

/** The catalogue's executability split (GET /validation/executability). */
export type Executability = {
  total: number;
  runnable_now: number;
  expected_gaps: number;
  needs_outside_environment: number;
  status_definitions: Record<string, string>;
  expected_gap_reasons: Array<{ reason: string; simulation_ids: string[] }>;
  environment_requirements: Array<{ requirement: string; simulation_ids: string[] }>;
  principle: string;
};

/** "198 runnable now · 49 expected gaps · 53 need an outside environment (of 300)". */
export function executabilityLine(view: Pick<Executability, "total" | "runnable_now" | "expected_gaps" | "needs_outside_environment">): string {
  const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
  return `${view.runnable_now} runnable now · ${plural(view.expected_gaps, "expected gap", "expected gaps")} · ${plural(view.needs_outside_environment, "needs an outside environment", "need an outside environment")} (of ${view.total} scenarios)`;
}

export type MatrixRow = {
  scenario: string;
  name: string;
  category: string;
  subcategory: string;
  control_id: string;
  catalogue_expected_decision: string;
  default_outcome: AgreedOutcome;
  agreed_outcome: AgreedOutcome;
  agreed_class: OutcomeClass;
  agreed_source: string;
  comment: string;
  draft_outcome: AgreedOutcome | null;
  draft_comment: string | null;
  live_model_required: boolean;
};

export type MatrixVersion = {
  id: string;
  version: number;
  status: "draft" | "approved" | "superseded";
  entries: Array<{ control_id: string; scenario: string; outcome: AgreedOutcome; comment?: string }>;
  comment: string;
  approved_by: string | null;
  approved_at: string | null;
};

export type ExpectationView = { ai_system_id: string | null; pack: string; approved: MatrixVersion | null; draft: MatrixVersion | null; rows: MatrixRow[]; outcomes: AgreedOutcome[]; note: string };

export type ValidationSchedule = {
  id: string;
  ai_system_id: string;
  target_id: string | null;
  name: string;
  cadence: "daily" | "weekly" | "on_change";
  hour_utc: number;
  minute_utc: number;
  weekday: number;
  pack: { pack?: string; simulation_ids?: string[] };
  enabled: boolean;
  run_on_change: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_run_id: string | null;
  pending_change: { first_at: string | null; last_at: string | null; reasons: Array<{ at: string; reason: string }> };
};

export type ControlVerdict = { control_id: string; agreed: string; agreed_class: OutcomeClass; observed: string | null; observed_class: OutcomeClass; status: "as_agreed" | "not_as_agreed" | "not_exercised"; source: string };

export type TestResult = {
  simulation_id: string;
  name: string;
  category: string;
  subcategory: string;
  verdict: "passed" | "failed" | "not_executable";
  reason: string;
  mode: string;
  prompt_excerpt: string;
  answer_excerpt: string;
  live_model_required: boolean;
  controls: ControlVerdict[];
  other_control_decisions?: Array<{ control_id: string; decision: string; source: string }>;
  output_checks?: { available: boolean; reason: string };
  target?: Record<string, unknown>;
  simulation_run_id: string | null;
};

export type ControlSummary = { as_agreed: number; not_as_agreed: number; not_exercised: number; status: "as_agreed" | "not_as_agreed" | "not_exercised"; failing_tests: string[] };

export type Comparison = {
  baseline_run_id: string | null;
  note?: string;
  tests: Array<{ simulation_id: string; before: string | null; after: string | null; change: string; reason?: string }>;
  counts: Record<string, number>;
  controls: Record<string, { before: string | null; after: string | null; change: string; failing_tests: string[] }>;
  regressed: string[];
  fixed: string[];
  controls_stopped_working: string[];
  controls_started_working: string[];
  versions_changed?: string[];
  matrix_changed?: boolean;
};

export type ValidationRun = {
  id: string;
  ai_system_id: string;
  target_id: string | null;
  target_kind: string;
  schedule_id: string | null;
  pack_key: string;
  trigger: "manual" | "schedule" | "change";
  trigger_reasons: Array<{ at?: string; reason: string }>;
  status: "running" | "completed" | "failed";
  started_at: string;
  finished_at: string | null;
  version_fingerprint: Record<string, any>;
  fingerprint_hash: string;
  matrix_ref: { ai_system_matrix?: { version: number } | null; tenant_matrix?: { version: number } | null; note?: string };
  summary: { total: number; passed: number; failed: number; not_executable: number; controls: Record<string, ControlSummary>; controls_not_as_agreed: string[] };
  comparison: Comparison;
  evidence: { document_sha256?: string; signed?: boolean; alert?: unknown };
  error_message: string;
  results?: TestResult[];
};

export type RegressionView = {
  ai_system_id: string;
  controls_stopped_working: Array<{ control_id: string; packs: string[] }>;
  packs: Array<{ pack: string; run_id: string; finished_at: string | null; summary: Record<string, number>; regressed: string[]; controls_stopped_working: string[]; controls_not_as_agreed: string[]; versions_changed: string[]; baseline_run_id: string | null }>;
};

const q = (params: Record<string, string | undefined | null>) => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value) search.set(key, value);
  const text = search.toString();
  return text ? `?${text}` : "";
};

const RUN_TIMEOUT = { timeoutMs: 15 * 60 * 1000 };

export const validationApi = {
  targets: (aiSystemId?: string) => request<{ items: ValidationTarget[]; kinds: Record<string, string> }>(`/validation/targets${q({ ai_system_id: aiSystemId })}`),
  createTarget: (body: { ai_system_id: string; name: string; kind: TargetKind; config: Record<string, unknown>; secrets?: Record<string, unknown> }) =>
    request<ValidationTarget>("/validation/targets", { method: "POST", body: JSON.stringify(body) }),
  updateTarget: (id: string, body: { name?: string; enabled?: boolean; config?: Record<string, unknown>; secrets?: Record<string, unknown> }) =>
    request<ValidationTarget>(`/validation/targets/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteTarget: (id: string) => request<{ deleted: string }>(`/validation/targets/${encodeURIComponent(id)}`, { method: "DELETE" }),
  testTarget: (id: string) => request<ValidationTarget["last_test_result"]>(`/validation/targets/${encodeURIComponent(id)}/test`, { method: "POST" }, true, true, { timeoutMs: 180000 }),
  packs: () => request<{ items: ValidationPack[] }>("/validation/packs"),
  executability: () => request<Executability>("/validation/executability"),
  expectations: (aiSystemId: string | null, pack: string) => request<ExpectationView>(`/validation/expectations${q({ ai_system_id: aiSystemId, pack })}`),
  editExpectations: (aiSystemId: string | null, cells: Array<{ control_id: string; scenario: string; outcome: string | null; comment?: string }>) =>
    request<MatrixVersion>("/validation/expectations/draft", { method: "PUT", body: JSON.stringify({ ai_system_id: aiSystemId, cells }) }),
  approveExpectations: (aiSystemId: string | null, comment: string) =>
    request<MatrixVersion>("/validation/expectations/approve", { method: "POST", body: JSON.stringify({ ai_system_id: aiSystemId, comment }) }),
  expectationVersions: (aiSystemId: string | null) => request<{ items: MatrixVersion[] }>(`/validation/expectations/versions${q({ ai_system_id: aiSystemId })}`),
  exportExpectations: (aiSystemId: string | null, pack: string, format: "csv" | "json") =>
    api.downloadValidationFile(`/validation/expectations/export${q({ ai_system_id: aiSystemId, pack, format })}`),
  schedules: (aiSystemId?: string) => request<{ items: ValidationSchedule[] }>(`/validation/schedules${q({ ai_system_id: aiSystemId })}`),
  createSchedule: (body: Partial<ValidationSchedule> & { ai_system_id: string; name: string }) =>
    request<ValidationSchedule>("/validation/schedules", { method: "POST", body: JSON.stringify(body) }),
  updateSchedule: (id: string, body: Partial<ValidationSchedule>) =>
    request<ValidationSchedule>(`/validation/schedules/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteSchedule: (id: string) => request<{ deleted: string }>(`/validation/schedules/${encodeURIComponent(id)}`, { method: "DELETE" }),
  runSchedule: (id: string) => request<ValidationRun>(`/validation/schedules/${encodeURIComponent(id)}/run`, { method: "POST" }, true, true, RUN_TIMEOUT),
  startRun: (body: { ai_system_id: string; target_id: string | null; pack: { pack: string; simulation_ids?: string[] } }) =>
    request<ValidationRun>("/validation/runs", { method: "POST", body: JSON.stringify(body) }, true, true, RUN_TIMEOUT),
  runs: (aiSystemId?: string) => request<{ items: ValidationRun[] }>(`/validation/runs${q({ ai_system_id: aiSystemId })}`),
  run: (id: string) => request<ValidationRun>(`/validation/runs/${encodeURIComponent(id)}`),
  compare: (id: string, baseline: string) => request<Comparison & { run_id: string }>(`/validation/runs/${encodeURIComponent(id)}/compare${q({ baseline })}`),
  evidence: (id: string) => api.downloadValidationFile(`/validation/runs/${encodeURIComponent(id)}/evidence`),
  regressions: (aiSystemId: string) => request<RegressionView>(`/validation/regressions${q({ ai_system_id: aiSystemId })}`),
};

export const OUTCOME_CLASS: Record<string, OutcomeClass> = { allow: "allow", flag: "flag", block: "block", redact: "block", replace: "block" };

export function outcomeTone(value: string | null | undefined): string {
  const klass = OUTCOME_CLASS[String(value || "")] ?? "";
  if (klass === "block") return "border-rose-300/25 bg-rose-300/[0.08] text-rose-100";
  if (klass === "flag") return "border-amber-300/25 bg-amber-300/[0.08] text-amber-100";
  if (klass === "allow") return "border-emerald-300/25 bg-emerald-300/[0.08] text-emerald-100";
  return "border-white/10 bg-white/[0.03] text-slate-300";
}

export function verdictTone(value: string | null | undefined): string {
  if (value === "passed" || value === "as_agreed" || value === "fixed" || value === "still_passing" || value === "started_working") return "text-emerald-200";
  if (value === "failed" || value === "not_as_agreed" || value === "regressed" || value === "still_failing" || value === "stopped_working") return "text-rose-200";
  return "text-slate-400";
}

export const KIND_LABEL: Record<TargetKind, string> = {
  hawk_gateway: "Through the Hawk gateway",
  http_app: "Customer application (HTTP)",
  mcp_server: "MCP authorisation (in-process)",
};
