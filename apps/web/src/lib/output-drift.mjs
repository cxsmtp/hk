// Answer checks and drift (/output-guardrails/* on the API): pure helpers for the Output guardrails page.

export const CHECK_IDS = ["output.sensitive_data", "output.scope", "output.injection_compliance", "output.groundedness"];

export const CHECK_LABELS = {
  "output.sensitive_data": "Sensitive data",
  "output.scope": "Scope",
  "output.injection_compliance": "Follows planted instructions",
  "output.groundedness": "Groundedness",
};

export const ACTIONS_BY_CHECK = {
  "output.sensitive_data": ["off", "flag", "redact", "block", "replace"],
  "output.scope": ["off", "flag", "block", "replace"],
  "output.injection_compliance": ["off", "flag", "block", "replace"],
  "output.groundedness": ["off", "flag", "block", "replace"],
};

export const VERSION_FIELDS = ["model", "model_version", "prompt_version", "policy_version"];

export function checkLabel(checkId) {
  return CHECK_LABELS[checkId] || checkId || "—";
}

export function formatRate(rate) {
  if (rate === null || rate === undefined || Number.isNaN(Number(rate))) return "—";
  return `${(Number(rate) * 100).toFixed(1)}%`;
}

export function formatScore(score) {
  if (score === null || score === undefined || Number.isNaN(Number(score))) return "—";
  return Number(score).toFixed(3);
}

export function formatPValue(p) {
  if (p === null || p === undefined) return "—";
  const value = Number(p);
  if (value < 0.0001) return "< 0.0001";
  return value.toPrecision(2);
}

export function severityTone(severity) {
  if (severity === "drift") return "border-rose-300/30 bg-rose-300/[0.08] text-rose-100";
  if (severity === "watch") return "border-amber-300/30 bg-amber-300/[0.08] text-amber-100";
  if (severity === "none") return "border-emerald-300/25 bg-emerald-300/[0.06] text-emerald-100";
  return "border-white/10 bg-white/[0.03] text-slate-300";
}

export function severityLabel(severity, status) {
  if (status === "no_traffic") return "no traffic";
  if (status === "insufficient_data") return "not enough data";
  if (severity === "drift") return "drift";
  if (severity === "watch") return "watch";
  return "stable";
}

// One plain sentence for the top of the drift panel.
export function driftHeadline(report) {
  if (!report) return "";
  if (report.status === "no_traffic") return "No checked answers yet in the current window or the baseline. Answers are checked when they go through the Hawk gateway with a profile, or when your application calls POST /output-guardrails/check.";
  if (report.status === "insufficient_data") return `Not enough checked answers to compare yet: each check needs at least ${report.method?.min_samples_per_side ?? 30} answers in the baseline and in the current window.`;
  const flagged = (report.checks || []).filter((item) => item.severity !== "none");
  if (!flagged.length) return `No check is significantly worse than the baseline over the last ${report.window_days} days.`;
  const names = flagged.map((item) => `${checkLabel(item.check_id)} (${item.severity})`).join(", ");
  return `Worse than the baseline over the last ${report.window_days} days: ${names}.`;
}

// Chart points for one check: the daily not-allowed rate or mean score (null on days without answers).
export function chartSeries(series, checkId, metric = "rate") {
  return (series || []).map((point) => {
    const value = point.checks?.[checkId]?.[metric === "score" ? "mean_score" : "rate"];
    return { date: point.date, period: point.period, value: value === undefined || value === null ? null : Number(value), total: point.checks?.[checkId]?.total ?? 0 };
  });
}

// The first and last day of the current window in a series (for shading it on a chart).
export function currentWindowRange(series) {
  const days = (series || []).filter((point) => point.period === "current").map((point) => point.date);
  return days.length ? { start: days[0], end: days[days.length - 1] } : null;
}

// Decision counts per check for the current window (and the baseline), as table rows.
export function decisionRows(report) {
  return (report?.checks || []).map((item) => ({
    check_id: item.check_id,
    label: checkLabel(item.check_id),
    total: item.current?.total ?? 0,
    decisions: item.current?.decisions || {},
    rate: item.current?.rate ?? null,
    baseline_rate: item.baseline?.rate ?? null,
    top_reasons: item.current?.top_reasons || [],
  }));
}

// The body for PUT /output-guardrails/drift/{id}/baseline from the page's form, or an error to show.
export function baselinePayload(form) {
  const kind = form?.kind;
  if (kind === "window") {
    if (!form.start || !form.end) return { ok: false, error: "Choose the first and last day of the baseline window." };
    const start = new Date(`${form.start}T00:00:00Z`);
    const end = new Date(`${form.end}T23:59:59Z`);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return { ok: false, error: "Those dates are not valid." };
    if (end <= start) return { ok: false, error: "The window must end after it starts." };
    return { ok: true, body: { kind, start: start.toISOString(), end: end.toISOString(), note: form.note || "" } };
  }
  if (kind === "version") {
    if (!VERSION_FIELDS.includes(form.field)) return { ok: false, error: "Choose which version to compare with." };
    const value = String(form.value || "").trim();
    if (!value) return { ok: false, error: "Enter the version value, e.g. the model version that behaved well." };
    return { ok: true, body: { kind, field: form.field, value, note: form.note || "" } };
  }
  return { ok: false, error: "Choose a time window or a version." };
}

// One topic or source per line; blank lines dropped.
export function linesToList(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

export function listToLines(list) {
  return (list || []).join("\n");
}

// Tool outputs typed in one box, separated by a line with only "---".
export function splitBlocks(text) {
  return String(text || "")
    .split(/^\s*---\s*$/m)
    .map((block) => block.trim())
    .filter(Boolean);
}

// The "Try an answer" request body. Passages with no text are dropped; no passages at all means "not a retrieval
// answer" (groundedness then does not apply unless the profile requires sources).
export function checkRequestBody({ aiSystemId, prompt, answer, passages, toolOutputs }) {
  const kept = (passages || []).filter((item) => String(item.text || "").trim());
  const body = { ai_system_id: aiSystemId, answer: String(answer || "") };
  if (String(prompt || "").trim()) body.prompt = String(prompt);
  if (kept.length) body.passages = kept.map((item, index) => ({ source_id: String(item.source_id || "").trim() || `passage-${index + 1}`, text: String(item.text) }));
  const tools = splitBlocks(toolOutputs);
  if (tools.length) body.tool_outputs = tools.map((text, index) => ({ name: `tool-${index + 1}`, text }));
  return body;
}

/** Which answer checks run for an AI system: its saved profile, the built-in defaults when none is saved, or none
 * when a saved profile is switched off. The gateway applies the same rule (HK-00.03.29). */
export function profileStatus(profile) {
  if (!profile) return { label: "", detail: "" };
  if (!profile.stored) {
    return {
      label: "Default checks",
      detail:
        "No profile saved: answers through the gateway get the default checks (sensitive data redacted, answers that follow a planted instruction blocked, groundedness flagged when passages are sent). Save a profile to change them and to check scope.",
    };
  }
  if (!profile.enabled) {
    return { label: "Answer checks off", detail: "The saved profile switches answer checking off for this AI system." };
  }
  return { label: `Saved profile (revision ${profile.revision})`, detail: "Answers through the gateway are checked against this AI system's saved profile." };
}
