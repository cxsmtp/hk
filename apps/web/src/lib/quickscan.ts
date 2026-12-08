/**
 * Console → QuickScan: the 15-minute AI Exposure QuickScan (apps/api/app/services/quickscan_service.py,
 * routes under /quickscan). Types and the page's pure helpers (tests/quickscan.test.mjs).
 */

export type CheckStatus = "pass" | "warn" | "fail" | "not_checked";
export type Severity = "critical" | "high" | "medium" | "low";
export type PillarId = "browser" | "shadow" | "agent";
export type RunStatus = "queued" | "running" | "completed" | "failed";
export type FixAction =
  | "approve_app"
  | "block_app"
  | "warn_app"
  | "enforce_dlp"
  | "enable_baseline_policy"
  | "show_deploy"
  | "open_revoke"
  | "route_via_gateway"
  | "rotate_key";

export type QuickScanFixOffer = { action: FixAction; target: string; label: string; modes?: string[] };

export type QuickScanCheck = {
  id: string;
  pillar: PillarId | null;
  title: string;
  weight: number;
  status: CheckStatus;
  severity: Severity;
  summary: string;
  source: { label: string; connected: boolean };
  evidence: Record<string, unknown>;
  items: Array<Record<string, unknown> & { key?: string }>;
  remediation: { text?: string; href?: string; label?: string };
  connect: { label: string; href: string } | null;
  fixes: QuickScanFixOffer[];
};

export type QuickScanPillar = { id: PillarId; label: string; weight: number; score: number | null; checked: number; total: number };

export type QuickScanRun = {
  id: string;
  status: RunStatus;
  dispatch: "worker" | "inline";
  score: number | null;
  grade: string | null;
  pillars: Partial<Record<PillarId, QuickScanPillar>>;
  summary: { counts?: Record<CheckStatus, number>; coverage?: number; checks?: number; windowDays?: number; grade?: string };
  error: string;
  requestedBy: string | null;
  previousRunId: string | null;
  createdAt: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  durationSeconds: number | null;
  checks?: QuickScanCheck[];
  mayRun?: boolean;
  fixes?: QuickScanFix[];
};

export type QuickScanRunList = { items: QuickScanRun[]; mayRun: boolean };

export type QuickScanFix = {
  id: string;
  runId: string;
  checkId: string;
  action: FixAction;
  target: string;
  params: Record<string, unknown>;
  outcome: Record<string, unknown>;
  appliedBy: string | null;
  appliedAt: string | null;
};

export type QuickScanFixPreview = {
  runId: string;
  checkId: string;
  action: FixAction;
  target: string;
  label: string;
  mutates: boolean;
  permission: string | null;
  confirmRequired: boolean;
  mayApply?: boolean;
  mode?: string;
  changes: string[];
  instructions: string[];
  affected: Array<Record<string, unknown>>;
  link: { href: string; label: string } | null;
  /** The dry run's id: applying a fix that changes something sends it with confirm (15 minutes, one use). */
  previewId: string | null;
  expiresAt: string | null;
};

export type QuickScanComparison = {
  run: string;
  against: string | null;
  scoreBefore: number | null;
  scoreAfter: number | null;
  delta: number | null;
  checks: Array<{ id: string; title: string; before: CheckStatus | null; after: CheckStatus; change: "improved" | "regressed" | "same" | "new" | "coverage" }>;
  fixesBetween: QuickScanFix[];
};

export const STATUS_LABELS: Record<CheckStatus, string> = { pass: "Pass", warn: "Warn", fail: "Fail", not_checked: "Not checked" };
/** The ftr-settings chip class of each status (ok / warn / bad; not checked is the plain chip). */
export const STATUS_CHIP: Record<CheckStatus, string> = { pass: "ok", warn: "warn", fail: "bad", not_checked: "" };
export const PILLAR_ORDER: PillarId[] = ["browser", "shadow", "agent"];
const STATUS_RANK: Record<CheckStatus, number> = { fail: 0, warn: 1, not_checked: 2, pass: 3 };
const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** Findings worst first: fail, warn, not checked, pass; then by severity, then by title. */
export function sortChecks(checks: QuickScanCheck[]): QuickScanCheck[] {
  return [...checks].sort(
    (a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.title.localeCompare(b.title),
  );
}

export function checksOfPillar(checks: QuickScanCheck[], pillar: PillarId | null): QuickScanCheck[] {
  return sortChecks(checks.filter((c) => c.pillar === pillar));
}

/** The score's colour band (the dial and the pillar cards). */
export function scoreBand(score: number | null | undefined): "none" | "good" | "fair" | "poor" | "critical" {
  if (score === null || score === undefined || Number.isNaN(score)) return "none";
  if (score >= 85) return "good";
  if (score >= 60) return "fair";
  if (score >= 35) return "poor";
  return "critical";
}

/** The score dial's arc: an SVG stroke-dasharray for a circle of radius r (0–100, clamped; none → empty). */
export function dialDash(score: number | null | undefined, r = 52): { dash: string; circumference: number } {
  const circumference = Math.round(2 * Math.PI * r * 100) / 100;
  const value = typeof score === "number" && Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
  const filled = Math.round(((circumference * value) / 100) * 100) / 100;
  return { dash: `${filled} ${circumference}`, circumference };
}

export function isRunning(run: Pick<QuickScanRun, "status"> | null | undefined): boolean {
  return run?.status === "queued" || run?.status === "running";
}

/** The progress line under the Run button. */
export function progressText(run: Pick<QuickScanRun, "status" | "dispatch" | "error" | "durationSeconds"> | null | undefined): string {
  if (!run) return "No scan yet. A scan reads what Hawk AI already holds and takes seconds to a few minutes.";
  if (run.status === "queued") return "Queued for the worker…";
  if (run.status === "running") return "Scanning your sources…";
  if (run.status === "failed") return run.error || "The scan could not finish.";
  const took = typeof run.durationSeconds === "number" ? ` in ${run.durationSeconds < 1 ? "under a second" : `${Math.round(run.durationSeconds)} s`}` : "";
  return `Completed${took}${run.dispatch === "inline" ? " (ran on the API server)" : ""}.`;
}

/** Fixes that change something (they need a preview and a confirmation) versus guidance only. */
export function mutatingFix(action: FixAction): boolean {
  return action === "approve_app" || action === "block_app" || action === "warn_app" || action === "enforce_dlp" || action === "enable_baseline_policy";
}

/** The button style of a fix: approving is the positive action, blocking the destructive one. */
export function fixTone(action: FixAction): "primary" | "danger" | "" | "ghost" {
  if (action === "approve_app") return "primary";
  if (action === "block_app") return "danger";
  return mutatingFix(action) ? "" : "ghost";
}

/** The fix offers of one finding's item (an app, a category, a key), or the finding's own when the item has none. */
export function fixesFor(check: QuickScanCheck, itemKey?: string): QuickScanFixOffer[] {
  return check.fixes.filter((f) => (itemKey === undefined ? true : f.target === itemKey));
}

/** The body of a fix preview call, or (with the preview's id) of the apply call that confirms it. */
export function fixBody(check: QuickScanCheck, offer: QuickScanFixOffer, mode?: string, confirm = false, previewId?: string | null): Record<string, unknown> {
  const body: Record<string, unknown> = { checkId: check.id, action: offer.action, target: offer.target };
  if (offer.action === "enforce_dlp") body.mode = mode && offer.modes?.includes(mode) ? mode : "block";
  if (confirm) body.confirm = true;
  if (confirm && previewId) body.previewId = previewId;
  return body;
}

/** "fail → pass" and its tone, for the before/after table. */
export function changeLine(row: QuickScanComparison["checks"][number]): { text: string; tone: string } {
  const before = row.before ? STATUS_LABELS[row.before] : "—";
  const text = `${before} → ${STATUS_LABELS[row.after]}`;
  const tone = row.change === "improved" ? "ok" : row.change === "regressed" ? "bad" : "";
  return { text, tone };
}

/** The report file's name. */
export function reportFileName(run: Pick<QuickScanRun, "id" | "finishedAt">, format: "html" | "json"): string {
  const stamp = (run.finishedAt || "").slice(0, 16).replace(/[:T]/g, "").replace(/-/g, "");
  return `hawk-quickscan-${stamp || run.id.slice(0, 8)}.${format}`;
}

/** A short line for an item of a finding (an app, a device, a category, a host, a key, a grant). */
export function itemLine(item: Record<string, unknown>): string {
  const s = (k: string) => (item[k] === undefined || item[k] === null ? "" : String(item[k]));
  if (item.kind === "api_key") return `${s("provider")} key ${s("fingerprint") ? `#${s("fingerprint")}` : ""} at ${s("location")}`.replace(/\s+/g, " ").trim();
  if (item.kind === "api_host") return `${s("host")} (${s("provider")}): ${s("calls")} calls, ${s("ungoverned")} outside the gateway`;
  if (item.category) return `${s("label") || s("category")}: ${s("hits")} detections, ${s("blocked")} blocked${item.controlled ? " · controlled by policy" : item.blockedWithoutPolicy ? " · by the extension's built-in check, no policy yet" : ""}`;
  if (item.device) return `${s("device")}: ${s("state")}${s("lastHeartbeat") ? `, last heartbeat ${s("lastHeartbeat").slice(0, 16).replace("T", " ")}` : ""}`;
  if (item.name) return `${s("label") || s("name")}${s("riskTier") ? ` · ${s("riskTier")}` : ""} · ${s("decision")}${item.accountType && item.accountType !== "unknown" ? ` · ${s("accountType")} account` : ""}${Number(item.users) ? ` · ${s("users")} users` : ""}`;
  if (item.server) return `${s("server")}: ${s("tools")} tools, ${s("changed")} changed, ${s("unreviewed")} unreviewed`;
  if (item.app) return `${s("app")}${item.ai ? " (AI)" : ""}: ${Array.isArray(item.broadScopes) && item.broadScopes.length ? `broad scopes ${(item.broadScopes as string[]).join(", ")}` : "no broad scopes"}`;
  if (item.repository) return `${s("repository")}: ${s("client")}${s("permission") ? ` (${s("permission")})` : ""}${Array.isArray(item.writeAllowed) && item.writeAllowed.length ? ` may ${(item.writeAllowed as string[]).join(", ").toLowerCase()}` : ""}`;
  if (item.framework) return `${s("framework")}: ${s("count")} requirement(s)`;
  if (item.aiApp && item.dataSource) return `${s("dataSource")} → ${s("aiApp")}: ${s("connected")} connected, ${Number(item.blocked || 0) + Number(item.warned || 0)} blocked or stopped at the warning${Number(item.users) ? ` · ${s("users")} users` : ""}`;
  return s("key");
}
