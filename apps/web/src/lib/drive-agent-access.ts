// Agent access & permission controls for Google Drive and Zoho WorkDrive (Pillar 3): types and the pure helpers the
// Integrations page uses (risk chips, scope labels, form checks, the revoke confirmation). The API calls are in
// drive-agent-access-api.ts; the backend is apps/api/app/api/routers/drive_agent_access.py.

export type DriveProviderSlug = "google-drive" | "zoho-workdrive";
export type RiskLevel = "critical" | "high" | "medium" | "low";

export interface RiskReason {
  code: string;
  label: string;
  points: number;
}

export interface AgentAccessGrantView {
  id: string;
  provider: string;
  principal_id: string;
  principal_name: string;
  principal_type: string;
  is_ai: boolean;
  ai_app_id: string | null;
  scopes: string[];
  scope_breadth: string;
  consent_type: string;
  consented_by: Array<{ user_id?: string; email?: string; created_by?: string; scopes?: string[] }>;
  user_count: number;
  risk_score: number;
  risk_level: RiskLevel;
  risk_reasons: RiskReason[];
  last_used_at: string | null;
  status: string;
  last_seen_at: string | null;
  revoked_at: string | null;
  available_actions: string[];
  details: Record<string, unknown>;
}

export interface ManualReview {
  api_supported: boolean;
  why: string;
  steps: string[];
  notes?: string[];
}

export interface GrantList {
  items: AgentAccessGrantView[];
  total: number;
  app_grants_available?: boolean;
  manual_review?: ManualReview;
}

export interface DriveConnectionView {
  provider: string;
  connected: boolean;
  enabled?: boolean;
  has_credentials?: boolean;
  sync_interval_minutes?: number;
  last_test_at?: string | null;
  last_test_status?: string;
  last_test_detail?: string;
  last_sync_at?: string | null;
  last_sync_status?: string;
  last_sync_error?: string;
  inventory?: Record<string, unknown>;
  settings?: Record<string, string>;
}

/**
 * The state chip of a drive connection. Saved settings are not a working connection: "Connected" only once the
 * connection test passed; until then "Saved, not tested", and "Test failed" when it did not pass.
 */
export function connectionState(view: Pick<DriveConnectionView, "connected" | "last_test_status"> | null | undefined): {
  label: string;
  tone: "ok" | "warn" | "bad" | "none";
} {
  if (!view?.connected) return { label: "Not connected", tone: "none" };
  const status = String(view.last_test_status || "never").toLowerCase();
  if (status === "ok") return { label: "Connected", tone: "ok" };
  if (status === "failed") return { label: "Test failed", tone: "bad" };
  return { label: "Saved, not tested", tone: "warn" };
}

export interface SetupGuide {
  provider: string;
  scopes: string[];
  scope_reasons?: Record<string, string>;
  steps: string[];
  least_privilege_note?: string;
  limitations?: string;
  data_centres?: Array<{ code: string; label: string; accounts: string }>;
}

export interface ConnectionTestResult {
  ok: boolean;
  checks: Array<{ check: string; ok: boolean; detail: string }>;
}

// A dry-run preview (POST .../revoke/preview) or its execution (POST .../revoke/execute with that preview_id and
// confirm: true, once, within 15 minutes).
export interface RevokeResult {
  preview_id: string;
  grant_id: string;
  app_name: string;
  scope: "selected_users" | "all_users";
  targets: Array<{ user_id: string; email: string }>;
  dry_run: boolean;
  executed: boolean;
  client_id?: string;
  unknown_users?: string[];
  operations?: Array<{ method: string; path: string }>;
  notes?: string[];
  expires_at?: string;
  action_id?: string;
  status?: "succeeded" | "failed";
  results?: Array<{ user_id: string; email: string; outcome: "revoked" | "already_gone" | "failed"; error?: string }>;
  remaining_users?: number;
}

export interface BlockSteps {
  api_supported: boolean;
  why: string;
  client_id: string;
  app_name: string;
  steps: string[];
  docs: string;
}

export const REVOKE_CONFIRM_TEXT = "REVOKE";

export const DRIVE_PROVIDERS: Record<DriveProviderSlug, { title: string; subtitle: string; canRevoke: boolean }> = {
  "google-drive": {
    title: "Google Drive",
    subtitle: "Third-party apps and AI agents with Drive access across your Google Workspace domain.",
    canRevoke: true,
  },
  "zoho-workdrive": {
    title: "Zoho WorkDrive",
    subtitle: "Team members, team folders and external share links. Zoho has no API for app grants: review those by hand.",
    canRevoke: false,
  },
};

// Every class here is already in src/styles/light-theme.generated.css (the light look is the default).
const RISK_TONES: Record<RiskLevel, string> = {
  critical: "border-rose-300/30 bg-rose-950/40 text-rose-200",
  high: "border-orange-300/30 bg-orange-950/35 text-orange-200",
  medium: "border-amber-300/30 bg-amber-950/30 text-amber-200",
  low: "border-emerald-300/30 bg-emerald-950/30 text-emerald-200",
};
export const AI_TONE = "border-cyan-300/30 bg-cyan-950/20 text-cyan-200";
export const NEUTRAL_TONE = "border-slate-600 bg-slate-900/70 text-slate-300";

export function riskLevel(score: number): RiskLevel {
  if (score >= 70) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  return "low";
}

export function riskTone(level: string): string {
  return RISK_TONES[(level as RiskLevel)] ?? NEUTRAL_TONE;
}

export function riskLabel(level: string, score: number): string {
  const name = level ? level[0].toUpperCase() + level.slice(1) : "Unknown";
  return `${name} · ${score}`;
}

const BREADTH_LABELS: Record<string, string> = {
  full: "Full Drive",
  read_all: "Read all files",
  scripts: "Apps Script",
  editor_all: "All Docs/Sheets/Slides",
  read_editor: "Read Docs/Sheets/Slides",
  read_some: "Some content",
  metadata: "Metadata only",
  activity: "Activity",
  app_files: "App's own files",
  app_data: "App data folder",
  low: "Limited",
  other: "Other Drive scope",
  external_link: "External link",
};

export function breadthLabel(breadth: string): string {
  return BREADTH_LABELS[breadth] ?? (breadth || "—");
}

export function scopeLabel(scope: string): string {
  return scope.replace("https://www.googleapis.com/auth/", "").replace("https://docs.google.com/", "docs.google.com/");
}

export function canExecuteRevoke(confirmText: string): boolean {
  return confirmText.trim() === REVOKE_CONFIRM_TEXT;
}

export function previewPayload(userIds: string[] | null): { user_ids?: string[] } {
  return userIds && userIds.length ? { user_ids: userIds } : {};
}

/** The execute request: confirm is true only when the person typed the confirmation word. */
export function executePayload(previewId: string, confirmText: string): { preview_id: string; confirm: boolean } {
  return { preview_id: previewId, confirm: canExecuteRevoke(confirmText) };
}

export const PREVIEW_VALID_MINUTES = 15;

export function previewExpired(expiresAt: string | undefined, now: Date = new Date()): boolean {
  if (!expiresAt) return true;
  const end = new Date(expiresAt).getTime();
  return Number.isNaN(end) || now.getTime() >= end;
}

export function revokeSummary(result: RevokeResult): string {
  const who = result.scope === "all_users" ? "every user" : `${result.targets.length} selected user${result.targets.length === 1 ? "" : "s"}`;
  if (result.dry_run) {
    return `Preview: ${result.targets.length} token${result.targets.length === 1 ? "" : "s"} of ${result.app_name} would be revoked for ${who}. Nothing has changed yet.`;
  }
  const results = result.results ?? [];
  const revoked = results.filter((r) => r.outcome === "revoked").length;
  const gone = results.filter((r) => r.outcome === "already_gone").length;
  const failed = results.filter((r) => r.outcome === "failed").length;
  const parts = [`${revoked} revoked`];
  if (gone) parts.push(`${gone} already gone`);
  if (failed) parts.push(`${failed} failed`);
  return `${result.app_name}: ${parts.join(", ")}.`;
}

export function formatWhen(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const moment = new Date(iso);
  if (Number.isNaN(moment.getTime())) return "Unknown";
  return moment.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/** The Google form's problem, or "" when it can be sent. Never quotes the key. */
export function googleFormProblem(form: { adminEmail: string; serviceAccountJson: string; hasStoredKey: boolean }): string {
  if (!EMAIL.test(form.adminEmail.trim())) return "Enter the email of the Workspace admin Hawk AI acts as.";
  const raw = form.serviceAccountJson.trim();
  if (!raw) return form.hasStoredKey ? "" : "Paste the service account JSON key.";
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return "The service account key is not valid JSON.";
  }
  const key = parsed as Record<string, unknown>;
  if (!key || key.type !== "service_account") return 'This is not a service account key ("type" must be "service_account").';
  if (!key.client_email || !key.private_key || !key.client_id) return "The key is missing client_email, client_id or private_key.";
  return "";
}

/** The Zoho form's problem, or "" when it can be sent. */
export function zohoFormProblem(form: { dataCentre: string; clientId: string; clientSecret: string; grantCode: string; connected: boolean }): string {
  if (!form.dataCentre) return "Choose the Zoho data centre of your account.";
  if (!form.connected) {
    if (!form.clientId.trim() || !form.clientSecret.trim()) return "Enter the Self Client's Client ID and Client Secret.";
    if (!form.grantCode.trim()) return "Paste the code generated for the Self Client.";
  }
  return "";
}

export const ZOHO_DATA_CENTRES: Array<{ code: string; label: string }> = [
  { code: "us", label: "United States (zoho.com)" },
  { code: "eu", label: "Europe (zoho.eu)" },
  { code: "in", label: "India (zoho.in)" },
  { code: "au", label: "Australia (zoho.com.au)" },
  { code: "jp", label: "Japan (zoho.jp)" },
  { code: "ca", label: "Canada (zohocloud.ca)" },
  { code: "sa", label: "Saudi Arabia (zoho.sa)" },
  { code: "uk", label: "United Kingdom (zoho.uk)" },
  { code: "ae", label: "United Arab Emirates (zoho.ae)" },
  { code: "cn", label: "China (zoho.com.cn)" },
];

export function grantPrincipalLabel(grant: AgentAccessGrantView): string {
  if (grant.principal_type === "external_share_link") return "External share link";
  return grant.is_ai ? "AI app" : "OAuth app";
}
