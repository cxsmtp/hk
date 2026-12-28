/**
 * The product licence in the console (https://docs.cyquake.com/t/licence): nothing works until a `.hawkai` licence file made
 * for the installation's ID is uploaded; there is no trial (apps/api/app/services/activation_service.py).
 * Used by the deactivation page (components/licence-gate.tsx), the admins' banner (components/licence-banner.tsx)
 * and Settings → Licence (app/settings/activation/page.tsx).
 */

/** Sent on the window when the API answers that Hawk AI has been deactivated (503 with deactivated: true). */
export const LICENCE_DEACTIVATED_EVENT = "hawk-licence-deactivated";

/** Sent on the window, with the product licence as its detail, when an imported licence moves its end. */
export const LICENCE_CHANGED_EVENT = "hawk-licence-changed";

export const DEACTIVATED_MESSAGE = "The product has been deactivated. Please contact us at cyquake.com.";

/** Why nothing works: no licence uploaded yet, or the licence has ended ("" while licensed). */
export type LicenceReason = "" | "no_licence" | "expired";

/** The licence file: its extension and the largest one the API takes. */
export const LICENCE_FILE_EXTENSION = ".hawkai";
export const MAX_LICENCE_FILE_BYTES = 16 * 1024;

/** GET /licence: open to everyone, also on the deactivation page. */
export type LicenceStatus = { active: boolean; reason?: LicenceReason; until: string; installationId?: string; message: string };

/** A proof-of-value licence or a production one (the signed "licenceType"; a licence without one is production). */
export type LicenceType = "pov" | "production";

/** A POV licence's window: its first day, its end (the licence's end), the days left, and whether it has ended. */
export type PovWindow = { start: string; end: string; daysLeft: number; ended: boolean };

export type LicenceActivation = {
  org: string;
  expires: string;
  at?: string | null;
  id?: string;
  scopes?: string[];
  version?: number;
  licenceType?: LicenceType;
  povStart?: string | null;
  povEnd?: string | null;
};

/** The product licence's end, as /auth/me gives it to owners and admins. */
export type AdminLicence = {
  until: string;
  daysLeft: number;
  hoursLeft?: number;
  warn: boolean;
  installationId?: string;
  activation: LicenceActivation | null;
  /** The modules in force (with a v2 licence, every one but Deceive, which came later; none without a licence in force). */
  modules?: LicenceModules | null;
  /** The licensed users the licence allows (null: no cap). */
  licensedUsers?: number | null;
  /** The licensed users, when they need attention (/auth/me): 90% or more used, in the grace period, or over. */
  usage?: LicenceUsage | null;
  /** "pov" or "production"; null without a licence. */
  licenceType?: LicenceType | null;
  /** A POV licence's window, kept after it ends (the POV report stays open); null otherwise. */
  pov?: PovWindow | null;
};

export type ProductLicence = AdminLicence & { active: boolean; reason?: LicenceReason; message: string };

export type InstalledLicence = {
  version?: number;
  id: string;
  org: string;
  installationId: string;
  scopes: string[];
  maxTenants: number | null;
  maxUsers: number | null;
  licensedUsers?: number | null;
  modules?: LicenceModules;
  issued: string;
  expires: string;
  at?: string | null;
  by?: string | null;
  daysLeft: number;
  valid: boolean;
  warn: boolean;
  licenceType?: LicenceType;
  povStart?: string | null;
  povEnd?: string | null;
};

export type TenantsActivation = {
  org: string;
  maxTenants: number;
  maxUsers: number | null;
  expires: string;
  at?: string | null;
  by?: string | null;
  daysLeft: number;
  valid: boolean;
  warn: boolean;
};

export type LicenceHistoryEntry = {
  outcome: "imported" | "refused" | "identity" | string;
  id?: string;
  org?: string;
  installationId?: string;
  scopes?: string[];
  expires?: string;
  reason?: string;
  at: string;
  by: string;
};

/** GET /licence/status: Settings → Licence, and the deactivation page once an administrator has signed in. */
export type LicenceView = {
  canManage: boolean;
  keyConfigured: boolean;
  installationId: string;
  licence: InstalledLicence | null;
  tenants: TenantsActivation | null;
  product: ProductLicence;
  history: LicenceHistoryEntry[];
  maxFileBytes?: number;
  modules?: LicenceModules | null;
  licensedUsers?: number | null;
  usage?: LicenceUsage | null;
};

export type LicenceImported = LicenceView & { imported: string };

/** Whether an API answer says Hawk AI has been deactivated (the licence gate's 503). */
export function isDeactivatedAnswer(status: number, body: unknown): boolean {
  return status === 503 && Boolean(body && typeof body === "object" && (body as { deactivated?: unknown }).deactivated === true);
}

/** The message in an API error's text: its "error" (the licence routes) or "detail", or the text itself. */
export function errorMessageFrom(text: string, fallback = "This licence could not be imported."): string {
  const raw = String(text || "").trim();
  if (!raw) return fallback;
  try {
    const body = JSON.parse(raw) as { error?: unknown; detail?: unknown };
    if (typeof body.error === "string" && body.error) return body.error;
    if (typeof body.detail === "string" && body.detail) return body.detail;
    return fallback;
  } catch {
    return raw.startsWith("<") ? fallback : raw;
  }
}

/** Why a chosen file cannot be a licence, before it is sent ('' when it may be one). The API checks it again. */
export function licenceFileProblem(file: { name: string; size: number } | null | undefined): string {
  if (!file) return "Choose a .hawkai licence file.";
  if (!String(file.name || "").toLowerCase().endsWith(LICENCE_FILE_EXTENSION)) return "Choose a .hawkai licence file: this file does not end in .hawkai.";
  if (file.size > MAX_LICENCE_FILE_BYTES) return "This file is too large to be a Hawk AI licence (at most 16 KB).";
  if (file.size === 0) return "This file is empty.";
  return "";
}

/** The last day a licence works, in UTC: the day before its end moment (which is the start of the next day). */
export function lastDayOf(until: string, month: "long" | "short" = "long"): string {
  const end = Date.parse(until);
  if (!Number.isFinite(end)) return "";
  return new Date(end - 1).toLocaleDateString("en-GB", { day: "numeric", month, year: "numeric", timeZone: "UTC" });
}

/** A day as Settings → Licence shows it. */
export function shortDate(iso: string | null | undefined): string {
  const at = Date.parse(String(iso || ""));
  if (!Number.isFinite(at)) return "";
  return new Date(at).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

/** A moment to the minute, in UTC: "28 Nov 2026, 12:00 UTC". */
export function shortMoment(iso: string | null | undefined): string {
  const at = Date.parse(String(iso || ""));
  if (!Number.isFinite(at)) return "";
  const day = shortDate(iso);
  const time = new Date(at).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" });
  return `${day}, ${time} UTC`;
}

const plural = (count: number, word: string) => (count === 1 ? `1 ${word}` : `${count} ${word}s`);

/** The time left, in days and hours below 3 days: "2 days 5 hours", "5 hours", "1 day". */
export function timeLeftText(hoursLeft: number | null | undefined, daysLeft: number): string {
  const hours = Number(hoursLeft);
  if (!Number.isFinite(hours) || hours <= 0) return plural(Math.max(0, daysLeft), "day");
  if (hours >= 72) return plural(Math.ceil(hours / 24), "day");
  const days = Math.floor(hours / 24);
  const rest = hours - days * 24;
  if (!days) return plural(rest, "hour");
  return rest ? `${plural(days, "day")} ${plural(rest, "hour")}` : plural(days, "day");
}

/**
 * The admins' banner: in a licence's last 30 days, with the end and the time left; '' when there is none.
 */
export function licenceBannerText(licence: Pick<AdminLicence, "until" | "daysLeft" | "warn" | "hoursLeft"> | null | undefined): string {
  if (!licence?.warn) return "";
  const left = timeLeftText(licence.hoursLeft, licence.daysLeft);
  return `Hawk AI's licence ends at the end of ${lastDayOf(licence.until)} (UTC): ${left} left. Please contact us at cyquake.com for a new .hawkai licence, then upload it under Settings → Licence.`;
}

/** The product's line on Settings → Licence: "Hawk AI · Licensed · Until the end of 28 Nov 2026 (UTC) · Org", or
 * "Hawk AI · Not licensed" before any licence is uploaded. */
export function productStatusLine(product: Pick<ProductLicence, "active" | "until" | "activation"> & { reason?: LicenceReason }): string {
  if (!product.activation || !product.until) return product.active ? "Hawk AI · Licensed" : "Hawk AI · Not licensed";
  const state = product.active ? "Licensed" : "Deactivated";
  const parts = ["Hawk AI", state, `Until the end of ${lastDayOf(product.until, "short")} (UTC)`];
  if (product.activation?.org) parts.push(product.activation.org);
  return parts.join(" · ");
}

/** The licence's tenants scope: who it is for, how many tenants and users, until when. */
export function tenantsStatusLine(tenants: TenantsActivation): string {
  const parts = [
    "Several tenants",
    tenants.valid ? "Unlocked" : "Expired",
    tenants.org,
    `Up to ${plural(tenants.maxTenants, "tenant")}`,
    tenants.maxUsers ? `Up to ${plural(tenants.maxUsers, "active user")} in each` : "No cap on users",
    `Until ${shortDate(tenants.expires)}`,
  ];
  return parts.join(" · ");
}

/** What a history row says: the licence imported or refused, for whom, until when, who and when. */
export function historyLine(entry: LicenceHistoryEntry): string {
  const by = entry.by ? ` by ${entry.by}` : "";
  if (entry.outcome === "refused") return `Refused ${shortDate(entry.at)}${by}: ${entry.reason || "not a valid licence"}`;
  if (entry.outcome === "identity") return `${shortDate(entry.at)}: ${entry.reason || "a new installation ID"}`;
  const tenants = entry.scopes?.includes("tenants") ? " (several tenants)" : "";
  return `Licence for ${entry.org || "?"}${tenants}, until ${shortDate(entry.expires)} · imported ${shortDate(entry.at)}${by}`;
}

/** What the deactivation page says once a licence is imported. */
export function activatedText(until: string): string {
  return `Licensed until ${String(until).slice(0, 10)}. Opening Hawk AI…`;
}

// ---- Licence v3: the modules and the licensed users ----------------------------------------------------------

/** The modules a licence turns on or off (apps/api/app/core/module_gate.py), in the order the console lists them. */
export const LICENCE_MODULES = [
  { id: "discover", label: "Discover", description: "Shadow AI discovery and inventory, QuickScan, AI tools usage" },
  { id: "browser", label: "Browser protection", description: "The browser extension: monitor, mask and block, account policies, connector blocking, topic policies" },
  { id: "govern", label: "Govern", description: "Policies, compliance packs, evidence export and reports" },
  { id: "gateway", label: "AI gateway", description: "LLM gateway, output guardrails, MCP proxy and agent controls, application keys" },
  { id: "redteam", label: "Red team & assurance", description: "Red team, simulations and continuous assurance" },
  { id: "deceive", label: "Deceive", description: "Decoy MCP tools and decoy AI credentials that reveal agents exploring where they should not" },
] as const;

export type LicenceModuleId = (typeof LICENCE_MODULES)[number]["id"];
export type LicenceModules = Record<LicenceModuleId, boolean>;

/** The console's pages of each module (the longest prefix wins); any other page is open whatever the licence. */
export const CONSOLE_MODULE_ROUTES: ReadonlyArray<readonly [string, LicenceModuleId]> = [
  ["/protect/output-guardrails", "gateway"],
  ["/ai-iam", "gateway"],
  ["/agui", "gateway"],
  ["/discovery", "discover"],
  ["/quickscan", "discover"],
  ["/ai-tools-usage", "discover"],
  ["/ai-ecosystem", "discover"],
  ["/ai-footprint", "discover"],
  ["/shadow-ai", "discover"],
  ["/users", "discover"],
  ["/interaction-security", "browser"],
  ["/protect", "govern"],
  ["/maturity", "govern"],
  ["/governance", "govern"],
  ["/policies", "govern"],
  // "/evidence" is core: the notifications and the Overview (core) link to the evidence they announce.
  ["/auditor", "govern"],
  ["/settings/compliance", "govern"],
  ["/settings/approvals", "govern"],
  ["/simulations", "redteam"],
  ["/deception", "deceive"],
  ["/validation", "redteam"],
];

/** The module a console page belongs to, or null for a page that is always open. */
export function moduleForConsolePath(pathname: string | null | undefined): LicenceModuleId | null {
  const path = String(pathname || "").split("?")[0].replace(/\/+$/, "") || "/";
  let found: LicenceModuleId | null = null;
  let length = -1;
  for (const [prefix, module] of CONSOLE_MODULE_ROUTES) {
    if ((path === prefix || path.startsWith(`${prefix}/`)) && prefix.length > length) {
      found = module;
      length = prefix.length;
    }
  }
  return found;
}

/** Whether a module is licensed: unknown (no answer yet, or an older server) counts as on; the API decides anyway. */
export function moduleLicensed(modules: Partial<LicenceModules> | null | undefined, module: LicenceModuleId | null): boolean {
  if (!module || !modules) return true;
  return modules[module] !== false;
}

export function moduleLabel(module: LicenceModuleId): string {
  return LICENCE_MODULES.find((item) => item.id === module)?.label ?? module;
}

/** What a page of a module the licence leaves out says. */
export function moduleNotLicensedText(module: LicenceModuleId): string {
  return `${moduleLabel(module)} is not included in this installation's Hawk AI licence. Nothing has been deleted: once a licence that includes it is uploaded under Settings → Licence, this page works again. Ask your administrator.`;
}

/** The licensed users in use (GET /licence/status and GET /licence/usage; apps/api/app/services/licence_usage_service.py). */
export type LicenceUsage = {
  cap: number | null;
  used: number;
  available?: number | null;
  percent: number | null;
  extra?: number;
  over: number;
  level: "ok" | "near" | "grace" | "over" | string;
  grace: { active: boolean; since: string | null; ends: string | null; ended: boolean; refused: number };
  windowDays?: number;
  graceDays?: number;
};

export type LicensedPerson = {
  email: string;
  firstSeen: string | null;
  activeSince: string | null;
  lastSeen: string | null;
  source: string;
  team: string;
  counted: boolean;
  licensed: boolean;
  seatFreesOn: string | null;
};

/** GET /licence/usage: Settings → Licence's licensed users. */
export type LicenceUsageView = {
  usage: LicenceUsage;
  trend: { day: string; used: number; cap: number | null; inGrace: boolean }[];
  inactive: LicensedPerson[];
  quiet: LicensedPerson[];
  topTeams: { team: string; users: number }[];
};

/** The admins' banner about licensed users: at 90% or more, in the grace period, or over; '' otherwise. */
export function usageBannerText(usage: Pick<LicenceUsage, "cap" | "used" | "percent" | "over" | "level" | "grace"> | null | undefined): string {
  if (!usage || usage.cap == null) return "";
  const counted = `${usage.used} of ${usage.cap} licensed users`;
  if (usage.level === "over") {
    return `Hawk AI's licence is full: ${counted} are in use and the 7-day grace period has ended, so people beyond ${usage.cap} are refused. Contact us at cyquake.com for a licence with more users (Settings → Licence).`;
  }
  if (usage.level === "grace") {
    const ends = usage.grace?.ends ? ` until ${shortMoment(usage.grace.ends)}` : "";
    return `More people are using AI than Hawk AI's licence covers: ${counted} (${usage.over} over). Up to 10% more are admitted${ends}; after that, people beyond ${usage.cap} are refused. See Settings → Licence.`;
  }
  if (usage.level === "near") {
    return `Hawk AI's licence is nearly full: ${counted} are in use (${usage.percent ?? 0}%). See Settings → Licence.`;
  }
  return "";
}

/** "42 of 50 licensed users · 8 available to deploy", or the people counted when there is no cap. */
export function usageLine(usage: LicenceUsage): string {
  if (usage.cap == null) {
    const people = usage.used === 1 ? "1 person" : `${usage.used} people`;
    return `${people} used AI through Hawk AI in the last 30 days · no cap on licensed users`;
  }
  const available = usage.available ?? Math.max(0, usage.cap - usage.used);
  return `${usage.used} of ${usage.cap} licensed users · ${available} available to deploy`;
}

/** The grace period, in a sentence ('' when there is none). */
export function graceLine(usage: LicenceUsage): string {
  const grace = usage.grace;
  if (!grace?.since) return "";
  if (grace.ended) {
    const refused = grace.refused ? ` (${plural(grace.refused, "refusal")} so far)` : "";
    return `Grace period from ${shortMoment(grace.since)} ended ${shortMoment(grace.ends)}: ${usage.over} over the licence, and people beyond ${usage.cap} are refused${refused}.`;
  }
  return `In the grace period since ${shortMoment(grace.since)}, until ${shortMoment(grace.ends)}: ${usage.over} over the licence (up to ${usage.extra ?? 0} more admitted until then).`;
}

/** The modules in a sentence: "Discover, Govern on · Browser protection off". */
export function modulesLine(modules: Partial<LicenceModules> | null | undefined): string {
  if (!modules) return "";
  const on = LICENCE_MODULES.filter((m) => modules[m.id] !== false).map((m) => m.label);
  const off = LICENCE_MODULES.filter((m) => modules[m.id] === false).map((m) => m.label);
  const parts: string[] = [];
  if (on.length) parts.push(`${on.join(", ")} on`);
  if (off.length) parts.push(`${off.join(", ")} off`);
  return parts.join(" · ");
}

// ---- Proof of value (POV): the licence type, its window and its report --------------------------------------------

/** The POV / value report (app/reports/value/page.tsx): open also once the licence has ended. */
export const VALUE_REPORT_HREF = "/reports/value";

/** Whether a console page stays open after the licence ends: the POV / value report (the API's licence gate agrees). */
export function isOpenAfterLicenceEnds(pathname: string | null | undefined): boolean {
  const path = String(pathname || "").split("?")[0].replace(/\/+$/, "");
  return path === VALUE_REPORT_HREF || path.startsWith(`${VALUE_REPORT_HREF}/`);
}

/** The licence's kind, in words: "Production", or "POV (proof of value), 4 Jan 2027 to 2 Feb 2027". */
export function licenceTypeText(type: LicenceType | null | undefined, pov?: Pick<PovWindow, "start" | "end"> | null): string {
  if (type !== "pov") return type === "production" ? "Production" : "";
  if (!pov) return "POV (proof of value)";
  return `POV (proof of value), ${shortDate(pov.start)} to ${lastDayOf(pov.end, "short")}`;
}

/** The POV's line at the top of every page for owners and admins: the days left, or that it has ended. */
export function povBannerText(pov: PovWindow | null | undefined): string {
  if (!pov) return "";
  if (pov.ended) return `POV ended on ${lastDayOf(pov.end)}: its report is available under Reports → POV / value report.`;
  const days = pov.daysLeft === 1 ? "1 day" : `${pov.daysLeft} days`;
  return `Proof of value: ${days} left (until the end of ${lastDayOf(pov.end)}, UTC). The POV report is under Reports → POV / value report.`;
}

/** The short badge beside it: "POV · 12 days left", or "POV ended". */
export function povBadgeText(pov: PovWindow | null | undefined): string {
  if (!pov) return "";
  if (pov.ended) return "POV ended";
  return `POV · ${pov.daysLeft === 1 ? "1 day" : `${pov.daysLeft} days`} left`;
}
