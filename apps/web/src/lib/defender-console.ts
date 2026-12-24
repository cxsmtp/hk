/** Microsoft Defender in the console (HK-00.03.72): enforcement (Hawk AI's blocks sent to Defender for Endpoint as
 * custom indicators) and coverage (Defender's devices without Hawk AI). The API is apps/api/app/api/routers/
 * monitoring.py (/monitoring/connectors/{id}/defender/indicators…, /defender/coverage); the services are
 * defender_indicator_service.py and defender_coverage_service.py. */

export type IndicatorAction = "Block" | "Warn" | "Audit";

export type IndicatorSettings = {
  enabled: boolean;
  block: boolean;
  warn: boolean;
  audit: boolean;
  expiry_days: number;
  device_groups: string[];
  generate_alert: boolean;
  preview_threshold: number;
};

export type IndicatorRow = {
  type: string;
  value: string;
  action: IndicatorAction | string;
  app: string;
  reason: string;
  state?: "active" | "failed" | string;
  failure_reason?: string;
  defender_id?: string | null;
  expires_at?: string | null;
  last_synced_at?: string | null;
};

export type IndicatorCounts = { add: number; change: number; remove: number; renew: number; unchanged: number };

export type IndicatorSyncResult = {
  status: "success" | "partial" | "failed" | "needs_preview" | "off" | string;
  at: string;
  message: string;
  plan_hash?: string;
  counts?: Partial<Record<"added" | "changed" | "renewed" | "removed" | "failed", number>> | Partial<IndicatorCounts>;
  failures?: Array<{ value: string; action: string; reason: string }>;
  notes?: string[];
  automatic?: boolean;
  synced_once?: boolean;
  last_sync?: { status: string; at: string; message: string; counts?: Record<string, number> } | null;
};

export type IndicatorOverview = {
  settings: IndicatorSettings;
  permission: string;
  active: Record<IndicatorAction, number>;
  failed: number;
  total: number;
  last_sync: IndicatorSyncResult | null;
  preview: { computed_at: string; plan_hash: string; counts: IndicatorCounts; needs_approval: boolean } | null;
  limit: number;
  indicators: IndicatorRow[];
};

export type IndicatorPreview = {
  computed_at: string;
  plan_hash: string;
  counts: IndicatorCounts;
  add: IndicatorRow[];
  change: Array<IndicatorRow & { from: string }>;
  remove: IndicatorRow[];
  notes: string[];
  needs_approval: boolean;
  threshold: number;
  enabled: boolean;
};

export type CoverageDevice = {
  name: string;
  platform: string;
  os_platform: string;
  os_version: string;
  last_seen: string | null;
  health: string;
  onboarding: string;
  entra_device_id: string | null;
  defender_id: string;
  device_group: string;
  server: boolean;
};

export type DefenderCoverage = {
  summary: string;
  active: number;
  covered: number;
  missing: number;
  percent: number | null;
  by_platform: Record<string, { active: number; covered: number }>;
  matched_by: { entra_device_id: number; hostname: number };
  defender_devices: number;
  hawk_devices: number;
  active_within_days: number;
  include_servers: boolean;
  devices: CoverageDevice[];
  listed: number;
  truncated: boolean;
  connector_id?: string;
  connector_name?: string;
};

export type CoverageFilters = { platform: "" | "windows" | "macos"; includeServers: boolean; search: string };

export const DEFENDER_TABS = [
  { key: "status", label: "Status" },
  { key: "coverage", label: "Coverage" },
  { key: "indicators", label: "Indicators" },
  { key: "ai_apps", label: "AI apps & extensions" },
  { key: "cves", label: "AI-app CVEs" },
  { key: "alerts", label: "Alerts" },
] as const;

export type DefenderTab = (typeof DEFENDER_TABS)[number]["key"];

/** The connector items each data tab lists (what the Defender pull stored). */
export const TAB_ITEM_TYPE: Partial<Record<DefenderTab, string>> = { ai_apps: "ai_app", cves: "vulnerability", alerts: "endpoint_alert" };

export function coverageQuery(filters: CoverageFilters, format?: "csv"): string {
  const params = new URLSearchParams();
  if (filters.platform) params.set("platform", filters.platform);
  if (filters.includeServers) params.set("include_servers", "true");
  if (filters.search.trim()) params.set("search", filters.search.trim().slice(0, 128));
  if (format) params.set("format", format);
  return params.toString();
}

/** The coverage line in a few words: "12 of 40 (30%)", or why there is nothing to show. */
export function coverageHeadline(coverage: DefenderCoverage | null | undefined): { text: string; tone: "ok" | "warn" | "bad" | "none" } {
  if (!coverage || !coverage.active) return { text: coverage?.summary || "No Defender devices yet.", tone: "none" };
  const percent = coverage.percent ?? 0;
  return { text: coverage.summary, tone: percent >= 95 ? "ok" : percent >= 70 ? "warn" : "bad" };
}

/** "Will add 3 · change 1 · remove 2", the plan of a preview in a line. */
export function previewLine(counts: Partial<IndicatorCounts> | undefined | null): string {
  if (!counts) return "Nothing computed yet.";
  const parts = [
    counts.add ? `add ${counts.add}` : "",
    counts.change ? `change ${counts.change}` : "",
    counts.remove ? `remove ${counts.remove}` : "",
  ].filter(Boolean);
  const renew = counts.renew ? ` (renew ${counts.renew} before they expire)` : "";
  return parts.length ? `Will ${parts.join(" · ")}${renew}.` : `Defender already matches Hawk AI's decisions${renew}.`;
}

export function syncTone(status: string | undefined): "ok" | "warn" | "bad" | "none" {
  if (status === "success") return "ok";
  if (status === "partial" || status === "needs_preview") return "warn";
  if (status === "failed") return "bad";
  return "none";
}

export const ACTION_CLASS: Record<string, string> = {
  Block: "border-rose-400/40 text-rose-200",
  Warn: "border-amber-400/40 text-amber-200",
  Audit: "border-slate-400/40 text-slate-300",
};

/** The settings form's values as the API takes them: device groups from a comma- or line-separated list. */
export function settingsPayload(form: Omit<IndicatorSettings, "device_groups"> & { device_groups: string }): Partial<IndicatorSettings> {
  return {
    enabled: form.enabled,
    block: form.block,
    warn: form.warn,
    audit: form.audit,
    generate_alert: form.generate_alert,
    expiry_days: Math.max(1, Math.min(365, Math.round(Number(form.expiry_days) || 30))),
    preview_threshold: Math.max(0, Math.round(Number(form.preview_threshold) || 0)),
    device_groups: form.device_groups
      .split(/[,\n]/)
      .map((group) => group.trim())
      .filter(Boolean)
      .slice(0, 50),
  };
}

export function shortDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toISOString().slice(0, 10);
}
