/**
 * Deployments → Browser devices and Silent rollout (apps/api/app/api/routers/extension_devices.py): the browser
 * extension installs IT pushed silently, the machine and person each reports, and the per-OS rollout scripts.
 * Pure helpers here (tests/extension-devices.test.mjs); the pages are app/deploy/devices and app/deploy/silent-rollout.
 */

export type DeviceStatus = "online" | "stale" | "not_seen" | "revoked";
export type IdentitySource = "endpoint_agent" | "browser_profile" | "managed_os_user" | "signed_in" | "none";

export type DeviceAccount = {
  app: string;
  app_label: string;
  workspace_type: string;
  classification: string;
  account_email_domain: string;
  account_ref: string;
  last_seen: string | null;
};

export type ExtensionDevice = {
  device_id: string;
  hostname: string | null;
  serial_number: string | null;
  asset_tag: string | null;
  device_type: string | null;
  os_type: string | null;
  os_version: string | null;
  browser_type: string | null;
  browser_version: string | null;
  extension_version: string | null;
  managed: boolean;
  enrolled_at: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  last_heartbeat_at: string | null;
  last_policy_version: string | null;
  status: DeviceStatus;
  hardware_source: string | null;
  person: {
    email: string | null;
    name: string | null;
    user_id: string | null;
    os_user: string | null;
    source: IdentitySource | string;
    mapped: boolean;
  };
  ai_apps: string[];
  accounts: DeviceAccount[];
};

export type DeviceSummary = {
  installed: number;
  active: number;
  stale: number;
  not_seen: number;
  revoked: number;
  managed: number;
  identified: number;
};

export type DeviceListing = {
  summary: DeviceSummary;
  thresholds: { online_within_minutes: number; not_seen_after_days: number };
  devices: ExtensionDevice[];
};

export type RolloutScript = { fileName: string; contentType: string; text: string };

export type RolloutScripts = {
  windows: RolloutScript;
  macos: RolloutScript;
  linux: RolloutScript;
  googleAdmin: RolloutScript;
  hasToken: boolean;
  tokenPlaceholder: string;
};

export type RolloutGuide = { id: string; os: string; tool: string; script: "windows" | "macos" | "linux" | "google-admin"; steps: string[] };

export type EnrollmentToken = {
  id: string;
  label: string;
  prefix: string;
  state: "active" | "revoked" | "expired";
  created_at: string | null;
  created_by_user_id: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  use_count: number;
  devices_enrolled: number;
};

export type RolloutInfo = {
  tenantId: string;
  apiBaseUrl: string;
  extensionId: string | null;
  version: string | null;
  signed: boolean;
  updateUrl: string;
  scripts: RolloutScripts;
  guides: RolloutGuide[];
  tokens: { active: number; total: number; newest: EnrollmentToken | null; state: "ready" | "none" | "all_revoked_or_expired" };
  managedKeys: string[];
  notes: string[];
};

export type CreatedToken = {
  token: string;
  shownOnce: boolean;
  enrollmentToken: EnrollmentToken;
  revokedPrefixes: string[];
  scripts: RolloutScripts;
};

export const STATUS_LABELS: Record<DeviceStatus, string> = {
  online: "Online",
  stale: "Stale",
  not_seen: "Not seen 7 days",
  revoked: "Removed",
};

export const STATUS_TONES: Record<DeviceStatus, "success" | "warning" | "critical" | "default"> = {
  online: "success",
  stale: "warning",
  not_seen: "critical",
  revoked: "default",
};

export const IDENTITY_SOURCE_LABELS: Record<string, string> = {
  endpoint_agent: "Endpoint agent",
  browser_profile: "Browser profile",
  managed_os_user: "OS user (policy)",
  signed_in: "Signed in",
  none: "Unknown",
};

const OS_LABELS: Record<string, string> = { windows: "Windows", macos: "macOS", linux: "Linux", chromeos: "ChromeOS" };
const BROWSER_LABELS: Record<string, string> = { chrome: "Chrome", edge: "Edge", brave: "Brave" };

export function statusLabel(status: string): string {
  return STATUS_LABELS[status as DeviceStatus] || status || "Unknown";
}

export function identitySourceLabel(source: string | null | undefined): string {
  return IDENTITY_SOURCE_LABELS[String(source || "none")] || String(source);
}

export function osLabel(device: Pick<ExtensionDevice, "os_type" | "os_version">): string {
  const name = OS_LABELS[String(device.os_type || "").toLowerCase()] || device.os_type || "";
  const version = String(device.os_version || "").trim();
  if (!name) return version || "Unknown";
  if (!version) return name;
  return version.toLowerCase().includes(name.toLowerCase()) ? version : `${name} ${version}`;
}

export function browserLabel(device: Pick<ExtensionDevice, "browser_type" | "browser_version">): string {
  const name = BROWSER_LABELS[String(device.browser_type || "").toLowerCase()] || device.browser_type || "Browser";
  return device.browser_version ? `${name} ${device.browser_version}` : name;
}

/** The person on the device: their email (or OS user), and where it came from. */
export function personLabel(device: Pick<ExtensionDevice, "person">): { primary: string; secondary: string } {
  const person = device.person;
  const primary = person.email || person.os_user || "Unknown";
  const parts = [identitySourceLabel(person.source)];
  if (person.email && person.os_user) parts.push(person.os_user);
  if (person.mapped && person.name) parts.unshift(person.name);
  return { primary, secondary: parts.join(" · ") };
}

/** "3 min ago", "5 h ago", "2 days ago", or "Never"; now is passed in for tests. */
export function lastSeenLabel(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "Never";
  const at = Date.parse(iso);
  if (!Number.isFinite(at)) return "Never";
  const minutes = Math.max(0, Math.round((now - at) / 60_000));
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

/** The account types seen on a device, grouped by app: "Claude: personal, corporate". */
export function accountSummary(device: Pick<ExtensionDevice, "accounts">): string[] {
  const byApp = new Map<string, Set<string>>();
  for (const account of device.accounts || []) {
    const set = byApp.get(account.app_label) || new Set<string>();
    set.add(account.classification || "unknown");
    byApp.set(account.app_label, set);
  }
  return [...byApp.entries()].map(([app, kinds]) => `${app}: ${[...kinds].sort().join(", ")}`);
}

export type DeviceFilters = { status: string; os: string; browser: string; query: string; personal: boolean };

export const EMPTY_FILTERS: DeviceFilters = { status: "", os: "", browser: "", query: "", personal: false };

/** The same filters the API applies (status, OS, browser, text), plus "personal AI account seen". */
export function filterDevices(devices: ExtensionDevice[], filters: DeviceFilters): ExtensionDevice[] {
  const needle = filters.query.trim().toLowerCase();
  return devices.filter((device) => {
    if (filters.status && device.status !== filters.status) return false;
    if (filters.os && String(device.os_type || "").toLowerCase() !== filters.os) return false;
    if (filters.browser && String(device.browser_type || "").toLowerCase() !== filters.browser) return false;
    if (filters.personal && !(device.accounts || []).some((a) => a.classification === "personal")) return false;
    if (needle) {
      const haystack = [device.hostname, device.serial_number, device.asset_tag, device.person.email, device.person.os_user, device.device_id, ...device.ai_apps]
        .map((value) => String(value || "").toLowerCase())
        .join(" ");
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
}

/** The query string for GET /extension/devices and its CSV export. */
export function deviceQuery(filters: Pick<DeviceFilters, "status" | "os" | "browser" | "query">): string {
  const params = new URLSearchParams();
  if (filters.status) params.set("status", filters.status);
  if (filters.os) params.set("os", filters.os);
  if (filters.browser) params.set("browser", filters.browser);
  if (filters.query.trim()) params.set("q", filters.query.trim());
  return params.toString();
}

/** Deployment health: installed vs active vs stale, as shares of the installed devices. */
export function deploymentHealth(summary: DeviceSummary): {
  installed: number;
  activePercent: number;
  stalePercent: number;
  notSeenPercent: number;
  managedPercent: number;
  identifiedPercent: number;
  verdict: "healthy" | "attention" | "empty";
} {
  const installed = Math.max(0, summary.installed || 0);
  const pct = (n: number) => (installed ? Math.round((Math.max(0, n) / installed) * 100) : 0);
  const activePercent = pct(summary.active);
  return {
    installed,
    activePercent,
    stalePercent: pct(summary.stale),
    notSeenPercent: pct(summary.not_seen),
    managedPercent: pct(summary.managed),
    identifiedPercent: pct(summary.identified),
    verdict: installed === 0 ? "empty" : activePercent >= 80 ? "healthy" : "attention",
  };
}

/** The state of the tenant's enrolment tokens, in words for the rollout page. */
export function tokenStateText(tokens: RolloutInfo["tokens"] | null | undefined): string {
  if (!tokens || tokens.state === "none") return "No enrolment token yet: make one to roll out silently.";
  if (tokens.state === "all_revoked_or_expired") return "Every enrolment token is revoked or expired: new devices cannot enrol. Make a new one.";
  const newest = tokens.newest;
  const plural = tokens.active === 1 ? "token is" : "tokens are";
  return `${tokens.active} enrolment ${plural} active${newest ? ` (newest ${newest.prefix}…, ${newest.devices_enrolled} device${newest.devices_enrolled === 1 ? "" : "s"} enrolled)` : ""}.`;
}

/** The script a guide uses, from a set of scripts (with or without a token). */
export function scriptForGuide(scripts: RolloutScripts, guide: Pick<RolloutGuide, "script">): RolloutScript {
  if (guide.script === "windows") return scripts.windows;
  if (guide.script === "macos") return scripts.macos;
  if (guide.script === "linux") return scripts.linux;
  return scripts.googleAdmin;
}

export const ROLLOUT_OS_ORDER = ["windows", "macos", "linux", "chromeos"] as const;
export const ROLLOUT_OS_LABELS: Record<string, string> = { windows: "Windows", macos: "macOS", linux: "Linux", chromeos: "Google Admin" };

export function guidesByOs(guides: RolloutGuide[]): Array<{ os: string; label: string; guides: RolloutGuide[] }> {
  return ROLLOUT_OS_ORDER
    .map((os) => ({ os, label: ROLLOUT_OS_LABELS[os], guides: guides.filter((guide) => guide.os === os) }))
    .filter((group) => group.guides.length > 0);
}
