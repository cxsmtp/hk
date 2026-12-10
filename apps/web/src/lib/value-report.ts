/**
 * The POV / value report (Reports → POV / value report, app/reports/value/page.tsx; the API's
 * app/services/pov_report_service.py and app/api/routers/value_reports.py): what Hawk AI observed, detected and did in
 * a period, what it is worth as an estimate from editable assumptions, the success criteria, and the exports. For a
 * POV licence the period is the POV's window, and the report stays open after the licence ends.
 *
 * Self-contained (no imports), so tests/value-report.test.mjs can load it on its own.
 */

export type ReportKpi = { key: string; label: string; value: number; display: string; sub: string };

export type ValueLine = {
  key: string;
  label: string;
  quantity: number;
  quantityLabel: string;
  formula: string;
  low: number;
  expected: number;
  hoursLow?: number;
  hoursExpected?: number;
};

export type Assumption = {
  key: string;
  label: string;
  value: number;
  default: number;
  custom: boolean;
  unit: string;
  min: number;
  max: number;
  source: string;
};

export type CriterionStatus = "met" | "not_met" | "in_progress";

/** A success criterion as the report evaluates it: measured (metric and target) or confirmed by the POV team. */
export type CriterionResult = {
  id: string;
  title: string;
  source: "builtin" | "custom" | string;
  metric?: string;
  target?: number;
  value?: number;
  evidence: string;
  status: CriterionStatus | string;
};

/** A success criterion as saved: the built-in ones, and those an admin adds. */
export type Criterion = {
  id?: string;
  title: string;
  source?: string;
  metric?: string;
  target?: number;
  status?: CriterionStatus | string;
  evidence?: string;
};

export type ToolRow = { key: string; name: string; interactions: number; people: number; blocked: number; masked: number; warned?: number; held?: number; status: string; sanctioned: boolean };
export type DiscoveredApp = { key: string; name: string; vendor?: string | null; status: string; sanctioned: boolean; riskTier: string; firstSeen?: string | null; lastSeen?: string | null; newInPeriod: boolean };
export type DailyRow = { day: string; interactions: number; protected: number; detections: number };
export type Recommendation = { priority: "high" | "medium" | "low" | string; title: string; detail: string };

export type ValueReport = {
  generatorVersion: string;
  generatedAt: string;
  title: string;
  kind: "pov" | "value";
  tenant: { id: string; name: string };
  customer: string;
  licence: { id: string; type: "pov" | "production" | string; org: string; povStart?: string | null; povEnd?: string | null; expires?: string | null; ended: boolean };
  period: { start: string; end: string; days: number; label: string };
  estimateLabel: string;
  headline: { sentence: string; kicker: string };
  kpis: ReportKpi[];
  narrative: string[];
  recommendations: Recommendation[];
  proven: string[];
  comesNext: string[];
  nextSteps: string[];
  sections: {
    adoption: {
      people: number;
      licensedPeople: number;
      devices: number;
      extensionDevices: number;
      agents: number;
      capabilityTokens: number;
      adminActions: number;
      admins: { admin: string; actions: number; areas: string }[];
      areas: { area: string; count: number }[];
      policies_changed: number;
      approvalsHandled: number;
      aiSystemsRegistered: number;
    };
    observed: {
      interactions: number;
      tools_seen: number;
      tools: ToolRow[];
      discovered: DiscoveredApp[];
      unsanctioned_count: number;
      newTools: number;
      highRisk: number;
      ai_systems: { total: number; new: number; [key: string]: unknown };
      departments: { name: string; interactions: number }[];
      teams: { name: string; people: number }[];
      mcpEvents: number;
      agentEvents: number;
      daily: DailyRow[];
      truncated: boolean;
    };
    detected: {
      sensitive_total: number;
      sensitiveByCategory: { category: string; count: number }[];
      injection_attempts: number;
      injectionStopped: number;
      outputChecked: number;
      outputFindings: number;
      policyViolations: number;
      findingsByCategory: { category: string; count: number }[];
      findingsBySeverity: Record<string, number>;
      riskyIntegrations: number;
      redteam: { runs: number; [key: string]: unknown };
    };
    actions: {
      blocked: number;
      masked: number;
      warned: number;
      held: number;
      allowed: number;
      protected: number;
      sensitiveProtected: number;
      decisions: number;
      approvals: { requested: number; decided: number; pending: number; approved: number; rejected: number; medianMinutes: number | null };
      findingsRaised: number;
      remediationActions: number;
      tickets: number;
    };
    value: {
      currency: string;
      label: string;
      lines: ValueLine[];
      total: { low: number; expected: number };
      hours: { low: number; expected: number };
      assumptions: Assumption[];
    };
    criteria: CriterionResult[];
  };
};

export type SnapshotKind = "final" | "interim" | "manual";

export type ValueReportSnapshot = {
  id: string;
  kind: SnapshotKind | string;
  licenceId: string;
  licenceType: string;
  periodStart: string;
  periodEnd: string;
  generatedAt: string;
  generatedBy: string;
  generatorVersion: string;
  headline: string;
  valueLow: number | null;
  valueExpected: number | null;
};

export type ValueReportSnapshotWithReport = ValueReportSnapshot & { report: ValueReport };

export type ValueReportSettings = {
  currency: string;
  assumptions: Assumption[];
  criteria: Criterion[];
  metrics: { key: string; label: string }[];
  updatedAt: string | null;
  updatedBy: string | null;
};

export type ValueReportExportFormat = "html" | "pptx" | "zip";

/** The export's path: the printable report, the editable deck, or the CSV datasheets, of a snapshot or a period. */
export function exportPath(format: ValueReportExportFormat, source: { snapshotId?: string | null; start?: string; end?: string }): string {
  const file = format === "html" ? "report.html" : format === "pptx" ? "deck.pptx" : "datasheets.zip";
  const query = new URLSearchParams();
  if (source.snapshotId) query.set("snapshot_id", source.snapshotId);
  else {
    if (source.start) query.set("start", source.start);
    if (source.end) query.set("end", source.end);
  }
  const text = query.toString();
  return `/reports/value/export/${file}${text ? `?${text}` : ""}`;
}

/** The report's period as the API takes it: ?start=YYYY-MM-DD&end=YYYY-MM-DD (end inclusive), '' for the default. */
export function periodQuery(start?: string, end?: string): string {
  const query = new URLSearchParams();
  if (start) query.set("start", start);
  if (end) query.set("end", end);
  const text = query.toString();
  return text ? `?${text}` : "";
}

/** The period's first and last day as date inputs show them (the end is exclusive in the report: its last day is the day before). */
export function periodInputs(period: { start: string; end: string } | null | undefined): { start: string; end: string } {
  if (!period) return { start: "", end: "" };
  const end = Date.parse(period.end);
  return { start: String(period.start).slice(0, 10), end: Number.isFinite(end) ? new Date(end - 1).toISOString().slice(0, 10) : "" };
}

/** A sum of money, whole units: "USD 12,400". */
export function moneyText(amount: number | null | undefined, currency = "USD"): string {
  const value = Number(amount);
  if (!Number.isFinite(value)) return "";
  return `${currency} ${Math.round(value).toLocaleString("en-US")}`;
}

/** A range of money: "USD 1,400 – USD 3,310". */
export function rangeText(low: number | null | undefined, expected: number | null | undefined, currency = "USD"): string {
  return `${moneyText(low, currency)} – ${moneyText(expected, currency)}`;
}

/** Why an assumption's new value cannot be saved ('' when it can). The API checks it again. */
export function assumptionProblem(assumption: Pick<Assumption, "label" | "min" | "max">, raw: string): string {
  const text = String(raw ?? "").trim();
  if (!text) return "";
  const value = Number(text);
  if (!Number.isFinite(value)) return `${assumption.label} must be a number.`;
  if (value < assumption.min || value > assumption.max) return `${assumption.label} must be between ${assumption.min} and ${assumption.max}.`;
  return "";
}

/** The assumptions to send: the changed ones as numbers, an emptied one as null (back to its default). */
export function assumptionChanges(assumptions: Assumption[], drafts: Record<string, string>): Record<string, number | null> {
  const out: Record<string, number | null> = {};
  for (const item of assumptions) {
    if (!(item.key in drafts)) continue;
    const text = String(drafts[item.key] ?? "").trim();
    if (!text) {
      if (item.custom) out[item.key] = null;
      continue;
    }
    const value = Number(text);
    if (Number.isFinite(value) && value !== item.value) out[item.key] = value;
  }
  return out;
}

/** The custom success criteria to save (the built-in ones are the product's, not saved). */
export function customCriteria(criteria: Criterion[]): Criterion[] {
  return criteria
    .filter((item) => item.source === "custom")
    .map((item) => {
      const base: Criterion = { title: String(item.title || "").trim() };
      if (item.id) base.id = item.id;
      if (item.metric) return { ...base, metric: item.metric, target: Number(item.target ?? 0) };
      return { ...base, status: item.status || "in_progress", evidence: item.evidence || "" };
    });
}

export function criterionStatusLabel(status: string): string {
  if (status === "met") return "Met";
  if (status === "not_met") return "Not met";
  return "In progress";
}

export function snapshotKindLabel(kind: string): string {
  if (kind === "final") return "Final (POV end)";
  if (kind === "interim") return "Daily interim";
  return "Made by an admin";
}

/** A snapshot's line in the list: "Final (POV end) · 4 Jan 2027 – 2 Feb 2027 · USD 1,400 – USD 3,310". */
export function snapshotLine(snapshot: ValueReportSnapshot): string {
  const day = (iso: string) => {
    const at = Date.parse(iso);
    return Number.isFinite(at) ? new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "";
  };
  const end = Date.parse(snapshot.periodEnd);
  const last = Number.isFinite(end) ? day(new Date(end - 1).toISOString()) : "";
  const parts = [snapshotKindLabel(snapshot.kind), `${day(snapshot.periodStart)} – ${last}`];
  if (snapshot.valueLow != null && snapshot.valueExpected != null) parts.push(rangeText(snapshot.valueLow, snapshot.valueExpected));
  return parts.join(" · ");
}
