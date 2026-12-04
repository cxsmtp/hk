// Output guardrails (/output-guardrails/* on the API; apps/api/app/services/output_guardrails): the application profile
// per AI system, the "check this answer" call, and drift against a baseline.

import { request } from "@/lib/api";
import type { BaselineBody, CheckId, DriftReport, Severity } from "@/lib/output-drift.mjs";

export type OutputAction = "off" | "flag" | "redact" | "block" | "replace";

export type JudgeSettings = { enabled: boolean; provider: string; model: string; checks: string[] };

export type OutputProfile = {
  ai_system_id: string;
  enabled: boolean;
  intended_purpose: string;
  allowed_topics: string[];
  excluded_topics: string[];
  approved_sources: string[];
  scope_message: string;
  insufficient_information_message: string;
  actions: Record<CheckId, OutputAction>;
  groundedness_threshold: number;
  require_sources: boolean;
  sensitive_allowlist: string[];
  judge: JudgeSettings;
  revision: number;
  stored: boolean;
};

export type CheckOutcome = {
  check_id: CheckId;
  decision: string;
  score: number;
  reasons: string[];
  evidence: Record<string, unknown>;
  method: string;
  applicable: boolean;
};

export type CheckResponse = {
  request_id: string;
  ai_system_id: string;
  decision: string;
  checks: CheckOutcome[];
  answer_changed: boolean;
  profile_revision: number;
  profile_configured: boolean;
  engine_version: string;
  notes?: string[];
  answer?: string;
  recorded: number;
};

export type DriftBaseline = {
  ai_system_id: string;
  pinned: boolean;
  kind: "default" | "window" | "version";
  default_days?: number;
  start?: string | null;
  end?: string | null;
  field?: string;
  value?: string;
  note?: string;
  pinned_by_email?: string;
  pinned_at?: string | null;
  rerun_redteam_on_drift: boolean;
};

export type DriftOverview = {
  window_days: number;
  evaluated_at: string;
  counts: Record<Severity, number>;
  items: Array<{
    ai_system_id: string;
    name: string;
    status: string;
    severity: Severity;
    flagged_checks: Array<{ check_id: CheckId; severity: Severity; summary: string }>;
    version_changes: string[];
    current_volume: number;
    baseline_volume: number;
    baseline_kind: string;
    last_evaluated_at: string | null;
  }>;
};

export type DriftEvaluation = { ai_system_id: string; severity: Severity; status: string; drifting: string[]; new_drift: string[]; alert: Record<string, unknown> | null; redteam_schedules_marked: number | null; version_changes: string[] };

const id = (value: string) => encodeURIComponent(value);

export const outputGuardrailsApi = {
  profile: (aiSystemId: string) => request<OutputProfile>(`/output-guardrails/profiles/${id(aiSystemId)}`),
  saveProfile: (aiSystemId: string, body: Partial<OutputProfile>) =>
    request<OutputProfile>(`/output-guardrails/profiles/${id(aiSystemId)}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteProfile: (aiSystemId: string) => request<{ deleted: boolean }>(`/output-guardrails/profiles/${id(aiSystemId)}`, { method: "DELETE" }),
  check: (body: Record<string, unknown>) =>
    request<CheckResponse>("/output-guardrails/check", { method: "POST", body: JSON.stringify(body) }, true, true, { timeoutMs: 120000 }),
  drift: (aiSystemId: string, windowDays: number) => request<DriftReport>(`/output-guardrails/drift/${id(aiSystemId)}?window_days=${windowDays}`),
  overview: (windowDays: number) => request<DriftOverview>(`/output-guardrails/drift?window_days=${windowDays}`),
  baseline: (aiSystemId: string) => request<DriftBaseline>(`/output-guardrails/drift/${id(aiSystemId)}/baseline`),
  pinBaseline: (aiSystemId: string, body: BaselineBody) =>
    request<DriftBaseline>(`/output-guardrails/drift/${id(aiSystemId)}/baseline`, { method: "PUT", body: JSON.stringify(body) }),
  unpinBaseline: (aiSystemId: string) => request<DriftBaseline & { unpinned: boolean }>(`/output-guardrails/drift/${id(aiSystemId)}/baseline`, { method: "DELETE" }),
  driftSettings: (aiSystemId: string, body: { rerun_redteam_on_drift: boolean }) =>
    request<DriftBaseline>(`/output-guardrails/drift/${id(aiSystemId)}/settings`, { method: "PATCH", body: JSON.stringify(body) }),
  evaluate: (aiSystemId: string, windowDays: number) =>
    request<DriftEvaluation>(`/output-guardrails/drift/${id(aiSystemId)}/evaluate?window_days=${windowDays}`, { method: "POST" }),
};
