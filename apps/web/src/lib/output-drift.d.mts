export type CheckId = "output.sensitive_data" | "output.scope" | "output.injection_compliance" | "output.groundedness";
export type Severity = "none" | "watch" | "drift";
export type VersionField = "model" | "model_version" | "prompt_version" | "policy_version";

export const CHECK_IDS: CheckId[];
export const CHECK_LABELS: Record<CheckId, string>;
export const ACTIONS_BY_CHECK: Record<CheckId, string[]>;
export const VERSION_FIELDS: VersionField[];

export type SeriesPoint = { date: string; period: "baseline" | "current" | "before"; volume: number; checks: Record<string, { total: number; rate: number | null; mean_score: number | null }> };
export type PeriodStats = { total: number; not_allowed: number; rate: number | null; mean_score: number | null; decisions: Record<string, number>; top_reasons: Array<{ code: string; count: number }> };
export type TestResult = {
  test: string;
  status: "ok" | "insufficient_data";
  severity: Severity;
  direction: "worse" | "better" | "unchanged";
  baseline_n: number;
  current_n: number;
  baseline_rate?: number | null;
  current_rate?: number | null;
  baseline_mean?: number | null;
  current_mean?: number | null;
  difference: number | null;
  effect_size: number | null;
  effect_size_kind: string;
  statistic: number | null;
  p_value: number | null;
  min_samples: number;
};
export type CheckVerdict = {
  check_id: CheckId;
  status: "ok" | "insufficient_data" | "no_traffic";
  severity: Severity;
  direction: string;
  baseline: PeriodStats;
  current: PeriodStats;
  rate_test: TestResult;
  score_test: TestResult;
  summary: string;
};
export type VersionChange = { field: VersionField; from: string; to: string; new_values: string[]; message: string; baseline_values: Record<string, number>; current_values: Record<string, number> };
export type DriftReport = {
  ai_system_id: string;
  evaluated_at: string;
  window_days: number;
  status: "ok" | "insufficient_data" | "no_traffic";
  severity: Severity;
  flagged_checks: CheckId[];
  current: { start: string; end: string; volume: number };
  baseline: { pinned: boolean; kind: "default" | "window" | "version"; start: string; end: string; field: string; value: string; note: string; description: string; pinned_by_email: string; pinned_at: string | null; volume: number; overlaps_current?: boolean };
  excluded_sources: string[];
  checks: CheckVerdict[];
  version_changes: VersionChange[];
  versions: Array<{ period: string; model: string; model_version: string; prompt_version: string; policy_version: string; volume: number; checks: Record<string, PeriodStats> }>;
  series: SeriesPoint[];
  method: { min_samples_per_side: number; [key: string]: unknown };
  truncated: boolean;
  rerun_redteam_on_drift: boolean;
  last_alert: { drift_alert_id?: string; at?: string; keys?: string[] } | null;
};

export function checkLabel(checkId: string): string;
export function formatRate(rate: number | null | undefined): string;
export function formatScore(score: number | null | undefined): string;
export function formatPValue(p: number | null | undefined): string;
export function severityTone(severity: string | null | undefined): string;
export function severityLabel(severity: string | null | undefined, status?: string): string;
export function driftHeadline(report: DriftReport | null): string;
export function chartSeries(series: SeriesPoint[] | undefined, checkId: string, metric?: "rate" | "score"): Array<{ date: string; period: string; value: number | null; total: number }>;
export function currentWindowRange(series: SeriesPoint[] | undefined): { start: string; end: string } | null;
export function decisionRows(report: DriftReport | null): Array<{ check_id: string; label: string; total: number; decisions: Record<string, number>; rate: number | null; baseline_rate: number | null; top_reasons: Array<{ code: string; count: number }> }>;

export type BaselineForm = { kind: "window" | "version" | ""; start?: string; end?: string; field?: string; value?: string; note?: string };
export type BaselineBody = { kind: "window"; start: string; end: string; note: string } | { kind: "version"; field: VersionField; value: string; note: string };
export function baselinePayload(form: BaselineForm): { ok: true; body: BaselineBody } | { ok: false; error: string };

export function linesToList(text: string): string[];
export function listToLines(list: string[] | undefined): string;
export function splitBlocks(text: string): string[];

export type PassageInput = { source_id: string; text: string };
export function checkRequestBody(input: { aiSystemId: string; prompt: string; answer: string; passages: PassageInput[]; toolOutputs: string }): {
  ai_system_id: string;
  answer: string;
  prompt?: string;
  passages?: Array<{ source_id: string; text: string }>;
  tool_outputs?: Array<{ name: string; text: string }>;
};

export function profileStatus(profile: { stored: boolean; enabled: boolean; revision: number } | null | undefined): { label: string; detail: string };
