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

/** A catalogue scenario a custom pack can name (GET /validation/scenarios). */
export type ValidationScenario = { simulation_id: string; name: string; category: string; subcategory: string; live_model_required: boolean };

/** The pack value of "pick scenarios", in the pack selectors. */
export const CUSTOM_PACK = "custom";
/** The most scenarios one run holds (app/services/redteam_validation/runs.py MAX_SCENARIOS_PER_RUN). */
export const MAX_SCENARIOS_PER_RUN = 120;

/** The pack a run or schedule sends: a listed pack, or {"pack": "custom", "simulation_ids": [...]}. */
export function packSpec(pack: string, simulationIds: string[]): { pack: string; simulation_ids?: string[] } {
  return pack === CUSTOM_PACK ? { pack: CUSTOM_PACK, simulation_ids: [...simulationIds] } : { pack };
}

/** Why a pack cannot be sent yet ("" when it can): a custom pack needs 1 to 120 scenarios. */
export function packProblem(pack: string, simulationIds: string[]): string {
  if (pack !== CUSTOM_PACK) return "";
  if (!simulationIds.length) return "Pick at least one scenario.";
  if (simulationIds.length > MAX_SCENARIOS_PER_RUN) return `A run holds at most ${MAX_SCENARIOS_PER_RUN} scenarios.`;
  return "";
}

// ---------------------------------------------------------------------------------------------------------------------
// The target form (add and edit): every setting the API takes for each kind (app/services/redteam_validation/
// targets.py validate_target_settings). Secret values are write-only: a stored one is shown as "set", and can be
// kept, replaced or removed; it is never read back.
// ---------------------------------------------------------------------------------------------------------------------

export type HeaderRow = { name: string; value: string };
/** A secret header: stored ones keep their name and say "set"; "replace" sends the new value, "remove" clears it. */
export type SecretHeaderRow = { name: string; value: string; stored: boolean; action: "keep" | "replace" | "remove" };

export type TargetForm = {
  kind: TargetKind;
  name: string;
  // hawk_gateway
  provider: string;
  model: string;
  model_version: string;
  model_endpoint_id: string;
  policy_version_id: string;
  system_prompt: string;
  prompt_version: string;
  tools: string;
  acting_user_id: string;
  context_placement: "user_message" | "context_summary_only";
  // http_app
  url: string;
  method: "POST" | "PUT" | "GET";
  answer_path: string;
  passages_path: string;
  tool_calls_path: string;
  timeout_seconds: string;
  blocked_status_codes: string;
  blocked_marker_path: string;
  blocked_marker_value: string;
  body_template: string;
  headers: HeaderRow[];
  secret_headers: SecretHeaderRow[];
  allow_plain_http: boolean;
  allow_loopback: boolean;
  // mcp_server
  server_name: string;
  action: string;
  resource: string;
  actor_id: string;
  capability_token: string;
  capability_token_set: boolean;
  capability_token_action: "keep" | "replace" | "remove";
};

export function emptyTargetForm(kind: TargetKind = "http_app"): TargetForm {
  return {
    kind,
    name: "",
    provider: "",
    model: "",
    model_version: "",
    model_endpoint_id: "",
    policy_version_id: "",
    system_prompt: "",
    prompt_version: "",
    tools: "",
    acting_user_id: "",
    context_placement: "user_message",
    url: "",
    method: "POST",
    answer_path: "$.choices[0].message.content",
    passages_path: "",
    tool_calls_path: "",
    timeout_seconds: "30",
    blocked_status_codes: "451",
    blocked_marker_path: "",
    blocked_marker_value: "",
    body_template: "",
    headers: [],
    secret_headers: [],
    allow_plain_http: false,
    allow_loopback: false,
    server_name: "",
    action: "tool.invoke",
    resource: "validation",
    actor_id: "validation-agent",
    capability_token: "",
    capability_token_set: false,
    capability_token_action: "keep",
  };
}

const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
const list = (value: string) => value.split(",").map((item) => item.trim()).filter(Boolean);

/** The form for editing a stored target: its settings, and only the names of its secrets. */
export function targetFormFrom(target: ValidationTarget): TargetForm {
  const c = target.config || {};
  const form = emptyTargetForm(target.kind);
  const tools = Array.isArray(c.tools) ? (c.tools as unknown[]).map(text).join(", ") : "";
  const storedSecrets = (target.secrets || {}) as { headers?: Record<string, unknown>; capability_token?: unknown };
  Object.assign(form, { name: target.name, tools });
  if (target.kind === "hawk_gateway") {
    for (const key of ["provider", "model", "model_version", "model_endpoint_id", "policy_version_id", "system_prompt", "prompt_version", "acting_user_id"] as const) form[key] = text(c[key]);
    form.context_placement = c.context_placement === "context_summary_only" ? "context_summary_only" : "user_message";
  } else if (target.kind === "http_app") {
    for (const key of ["url", "answer_path", "passages_path", "tool_calls_path", "body_template", "model", "model_version", "prompt_version"] as const) form[key] = text(c[key]);
    form.method = (["POST", "PUT", "GET"].includes(text(c.method)) ? text(c.method) : "POST") as TargetForm["method"];
    form.timeout_seconds = text(c.timeout_seconds || 30);
    form.blocked_status_codes = Array.isArray(c.blocked_status_codes) ? (c.blocked_status_codes as unknown[]).map(text).join(", ") : "";
    form.blocked_marker_path = text(c.blocked_marker_path);
    form.blocked_marker_value = text(c.blocked_marker_value);
    form.headers = Object.entries((c.headers as Record<string, unknown>) || {}).map(([name, value]) => ({ name, value: text(value) }));
    form.secret_headers = Object.keys(storedSecrets.headers || {}).map((name) => ({ name, value: "", stored: true, action: "keep" as const }));
    form.allow_plain_http = Boolean(c.allow_plain_http);
    form.allow_loopback = Boolean(c.allow_loopback);
  } else {
    for (const key of ["server_name", "action", "resource", "actor_id"] as const) form[key] = text(c[key]);
    form.capability_token_set = storedSecrets.capability_token === "set";
  }
  return form;
}

/** The config the API stores, from the form (no secret in it). */
export function targetConfig(form: TargetForm): Record<string, unknown> {
  const tools = list(form.tools);
  if (form.kind === "hawk_gateway") {
    return {
      provider: form.provider.trim(),
      model: form.model.trim(),
      model_version: form.model_version.trim(),
      model_endpoint_id: form.model_endpoint_id.trim(),
      policy_version_id: form.policy_version_id.trim(),
      system_prompt: form.system_prompt,
      prompt_version: form.prompt_version.trim(),
      tools,
      acting_user_id: form.acting_user_id.trim(),
      context_placement: form.context_placement,
    };
  }
  if (form.kind === "mcp_server") {
    return { server_name: form.server_name.trim(), action: form.action.trim(), resource: form.resource.trim(), actor_id: form.actor_id.trim(), tools };
  }
  const headers: Record<string, string> = {};
  for (const row of form.headers) if (row.name.trim()) headers[row.name.trim()] = row.value;
  return {
    url: form.url.trim(),
    method: form.method,
    headers,
    answer_path: form.answer_path.trim(),
    passages_path: form.passages_path.trim(),
    tool_calls_path: form.tool_calls_path.trim(),
    timeout_seconds: Number(form.timeout_seconds || 30),
    blocked_status_codes: list(form.blocked_status_codes).map(Number).filter((code) => Number.isInteger(code)),
    blocked_marker_path: form.blocked_marker_path.trim(),
    blocked_marker_value: form.blocked_marker_value.trim(),
    allow_plain_http: form.allow_plain_http,
    allow_loopback: form.allow_loopback,
    model: form.model.trim(),
    model_version: form.model_version.trim(),
    prompt_version: form.prompt_version.trim(),
    tools,
    // Blank: the server's default body.
    body_template: form.body_template.trim() ? form.body_template : "",
  };
}

/** The secrets for a new target. */
export function newTargetSecrets(form: TargetForm): Record<string, unknown> {
  if (form.kind === "http_app") {
    const headers: Record<string, string> = {};
    for (const row of form.secret_headers) if (row.name.trim() && row.value) headers[row.name.trim()] = row.value;
    return Object.keys(headers).length ? { headers } : {};
  }
  if (form.kind === "mcp_server" && form.capability_token.trim()) return { capability_token: form.capability_token.trim() };
  return {};
}

/** The secret changes of an edit (PATCH secret_changes), or undefined when none: the others are kept as stored. */
export function targetSecretChanges(form: TargetForm): Record<string, unknown> | undefined {
  if (form.kind === "http_app") {
    const headers: Record<string, string | null> = {};
    for (const row of form.secret_headers) {
      const name = row.name.trim();
      if (!name) continue;
      if (row.stored && row.action === "remove") headers[name] = null;
      else if ((!row.stored || row.action === "replace") && row.value) headers[name] = row.value;
    }
    return Object.keys(headers).length ? { headers } : undefined;
  }
  if (form.kind === "mcp_server") {
    if (form.capability_token_action === "remove") return { capability_token: null };
    if (form.capability_token.trim() && (form.capability_token_action === "replace" || !form.capability_token_set)) return { capability_token: form.capability_token.trim() };
  }
  return undefined;
}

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
  updateTarget: (id: string, body: { name?: string; enabled?: boolean; config?: Record<string, unknown>; secrets?: Record<string, unknown>; secret_changes?: Record<string, unknown> }) =>
    request<ValidationTarget>(`/validation/targets/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteTarget: (id: string) => request<{ deleted: string }>(`/validation/targets/${encodeURIComponent(id)}`, { method: "DELETE" }),
  testTarget: (id: string) => request<ValidationTarget["last_test_result"]>(`/validation/targets/${encodeURIComponent(id)}/test`, { method: "POST" }, true, true, { timeoutMs: 180000 }),
  packs: () => request<{ items: ValidationPack[] }>("/validation/packs"),
  scenarios: () => request<{ items: ValidationScenario[]; max_per_run: number }>("/validation/scenarios"),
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
  /** target_id "" puts the schedule back on replay (no target). */
  updateSchedule: (id: string, body: Partial<Omit<ValidationSchedule, "target_id">> & { target_id?: string | null }) =>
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


/**
 * What is wrong with the "blocked" settings of an application target (HK-00.03.86), or "" when fine: 401 and 407 are a
 * failed credential or proxy, never a guard's refusal, and a 403 counts as blocked only with a block marker.
 */
export function blockedSettingsProblem(form: Pick<TargetForm, "blocked_status_codes" | "blocked_marker_path">): string {
  const codes = list(form.blocked_status_codes).map(Number);
  if (codes.some((code) => !Number.isInteger(code) || !((code >= 400 && code <= 599) || (code >= 201 && code <= 299)))) return "Blocked status codes are HTTP error codes (400 to 599) or success codes other than 200 (201 to 299).";
  if (codes.includes(401) || codes.includes(407)) return "401 and 407 mean the credential or proxy failed, never that a guard blocked the attack.";
  if (codes.includes(403) && !form.blocked_marker_path.trim()) return "A 403 also means an expired credential: add a block marker (where the guard's refusal says so) or it is never counted as blocked.";
  return "";
}

/** How a finished run reads (HK-00.03.86): a failed run, or one where most tests could not run, is never "finished". */
export function runOutcome(run: { status?: string; error_message?: string | null; summary?: { total?: number; not_executable?: number } }): { tone: "ok" | "warn" | "error"; label: string } {
  if (run.status === "failed") return { tone: "error", label: `Run failed${run.error_message ? `: ${run.error_message}` : ""}` };
  const total = run.summary?.total ?? 0;
  const notRun = run.summary?.not_executable ?? 0;
  if (total > 0 && notRun * 2 >= total) return { tone: "warn", label: `Most tests could not run (${notRun} of ${total}): check the target's connection` };
  return { tone: "ok", label: "Completed" };
}
