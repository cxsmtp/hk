/** CrowdStrike Falcon in the console (HK-00.03.76): coverage (Falcon hosts without Hawk AI), Hawk AI's blocks sent as
 * custom IOCs, and the alerts about AI. The API is apps/api/app/api/routers/monitoring.py
 * (/monitoring/connectors/{id}/crowdstrike/coverage, /crowdstrike/iocs…); the service is crowdstrike_service.py. */

export type CrowdStrikeIocSettings = {
  enabled: boolean;
  block: boolean;
  warn: boolean;
  block_action: "detect" | "prevent";
  expiry_days: number;
  preview_threshold: number;
};

export type CrowdStrikeIoc = {
  value: string;
  action: string;
  app: string;
  reason: string;
  state: string;
  failure_reason: string;
  ioc_id: string | null;
  expires_at: string | null;
};

export type CrowdStrikeIocOverview = {
  settings: CrowdStrikeIocSettings;
  cloud: string | null;
  scope: string;
  active: number;
  failed: number;
  total: number;
  last_sync: { status: string; at: string; message: string; last_sync?: { status: string; at: string; message: string } } | null;
  preview: { computed_at: string; plan_hash: string; needs_approval: boolean } | null;
  iocs: CrowdStrikeIoc[];
};

export type CrowdStrikeIocPreview = {
  plan_hash: string;
  counts: { add: number; change: number; remove: number; renew: number; unchanged: number };
  add: Array<{ value: string; action: string; app: string; reason: string }>;
  change: Array<{ value: string; action: string; app: string; reason: string; from: string }>;
  remove: Array<{ value: string; action: string; app: string }>;
  notes: string[];
  needs_approval: boolean;
};

export type CrowdStrikeCoverage = {
  summary: string;
  active: number;
  covered: number;
  missing: number;
  percent: number | null;
  falcon_hosts: number;
  hawk_devices: number;
  active_within_days: number;
  include_servers: boolean;
  hosts: Array<{ name: string; platform: string; os_version: string; last_seen: string | null; status: string; falcon_id: string; server: boolean }>;
  listed: number;
  truncated: boolean;
};

export const CROWDSTRIKE_TABS = [
  { key: "coverage", label: "Coverage" },
  { key: "iocs", label: "Custom IOCs" },
  { key: "ai_alerts", label: "AI alerts" },
] as const;

export type CrowdStrikeTab = (typeof CROWDSTRIKE_TABS)[number]["key"];

/** The connector items the AI alerts tab lists (the pull keeps the alerts about AI as "ai_risk_signal"). */
export const CROWDSTRIKE_AI_ALERT_ITEM_TYPE = "ai_risk_signal";

/** "12 of 40 (30%)" in the coverage tone used for Defender: 95% and more is fine, 70% a warning, less is bad. */
export function falconCoverageTone(coverage: CrowdStrikeCoverage | null | undefined): "ok" | "warn" | "bad" | "none" {
  if (!coverage || !coverage.active) return "none";
  const percent = coverage.percent ?? 0;
  return percent >= 95 ? "ok" : percent >= 70 ? "warn" : "bad";
}
