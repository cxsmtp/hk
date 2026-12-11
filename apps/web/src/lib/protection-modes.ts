// Protection modes (API: /protection/*, /system/platform-mode; extension: policy-sync.ts protection_mode).
//
// Monitor: record only, never interferes (the default when the plugin is installed).
// Mask:    confidential data is replaced with placeholders and the prompt goes; data that cannot be masked is a warning.
//          Prompt injection, jailbreaks, blocked topics and keywords, answer checks and denied agent / MCP tools still
//          block. A file cannot be masked: an upload a rule blocks stays blocked (and a justification rule still asks).
// Block:   full enforcement.
// Explicit admin blocks (blocked sites, an app set to "Block entirely", the kill switch) apply in every mode.

import type { PlatformMode } from "@/lib/types";

export type ProtectionMode = "monitor" | "mask" | "block";
export type AppProtectionMode = ProtectionMode | "inherit";
export type AppAccess = "any" | "company_only" | "blocked";

export const PROTECTION_MODES: Array<{ id: ProtectionMode; label: string; summary: string }> = [
  {
    id: "monitor",
    label: "Monitor",
    summary: "Record only. Nothing is blocked, masked or warned, and file uploads are not blocked; each event shows what the rules would have done. The default when the extension is installed.",
  },
  {
    id: "mask",
    label: "Mask",
    summary: "Confidential data is replaced with placeholders and the prompt goes; data that can't be masked is a warning the person can continue past. Prompt injection, jailbreaks, blocked topics and denied agent tools are still blocked. A file can't be masked, so a file upload a rule blocks is still blocked.",
  },
  {
    id: "block",
    label: "Block",
    summary: "Full enforcement: prompts, uploads and sites are stopped where a rule says block; redact rules mask; warn rules warn.",
  },
];

export const ALWAYS_ENFORCED_NOTE =
  "In every mode, sites you blocked, apps set to Block entirely and the emergency kill switch still block.";

export const APP_ACCESS_OPTIONS: Array<{ id: AppAccess; label: string }> = [
  { id: "company_only", label: "Company accounts only" },
  { id: "any", label: "Any account" },
  { id: "blocked", label: "Block entirely" },
];

export function normalizeProtectionMode(value: unknown, fallback: ProtectionMode = "monitor"): ProtectionMode {
  const mode = String(value || "").trim().toLowerCase();
  if (mode === "monitor" || mode === "mask" || mode === "block") return mode;
  if (mode === "discovery") return "monitor";
  if (mode === "enforce") return "block";
  return fallback;
}

/** The two-value mode older code and extensions read: Block is "enforce", Monitor and Mask are "discovery". */
export function legacyPlatformMode(mode: ProtectionMode): PlatformMode {
  return mode === "block" ? "enforce" : "discovery";
}

export function protectionModeLabel(mode: AppProtectionMode | null | undefined): string {
  if (mode === "inherit") return "Company-wide";
  return PROTECTION_MODES.find((item) => item.id === mode)?.label || "Unknown";
}

export function appAccessLabel(access: AppAccess | null | undefined): string {
  return APP_ACCESS_OPTIONS.find((item) => item.id === access)?.label || "Any account";
}

/** The mode a response confirms: the new field when present, else the legacy one mapped. */
export function confirmedProtectionMode(response: { platform_mode?: string | null; protection_mode?: string | null }): ProtectionMode {
  return normalizeProtectionMode(response.protection_mode || response.platform_mode);
}

export type ObservedAppSummary = {
  app: string;
  label: string;
  accounts: { corporate: number; personal: number; unknown: number };
  workspace_types: Record<string, number>;
  people: number;
  machines: number;
  people_with_personal_accounts: number;
  machines_with_personal_accounts: number;
  account_detection: "account" | "host" | "none";
};

export type AppProtectionRow = {
  app: string;
  label: string;
  domains: string[];
  mode: AppProtectionMode;
  effective_mode: ProtectionMode;
  access: AppAccess;
  personal_account_action: "allow" | "warn" | "block";
  account_readable: boolean;
  account_detection: "account" | "host" | "none";
  observed: ObservedAppSummary;
};

export type AppProtectionList = { company_mode: ProtectionMode; apps: AppProtectionRow[] };

export type AppPolicy = {
  app: string;
  label: string;
  domains: string[];
  mode: AppProtectionMode;
  access: AppAccess;
  personal_account_action: string;
  source: string;
  updated_by_email: string;
  updated_at: string | null;
};

export type AppPolicySuggestion = {
  app: string;
  label: string;
  domains: string[];
  observed: ObservedAppSummary;
  summary: string;
  company_mode: ProtectionMode;
  current: AppPolicy | null;
  corporate_domains_configured: boolean;
  suggested: { mode: AppProtectionMode; access: AppAccess };
  reasons: string[];
};

export type ProtectionModeResponse = {
  tenant_id: string;
  mode: ProtectionMode;
  platform_mode: PlatformMode;
  default_mode: ProtectionMode;
  modes: Array<{ id: ProtectionMode; label: string; summary: string }>;
};

/** What to send as {app} for a discovered application: a host it was seen on, else its tool key. */
export function appKeyForDiscoveryApp(app: { tool_key?: string; hosts?: string[] }): string {
  return String(app.hosts?.[0] || app.tool_key || "").trim().toLowerCase();
}

/** Short note for an app whose signed-in account cannot be read. */
export function accountDetectionNote(row: Pick<AppProtectionRow, "account_readable" | "account_detection">): string {
  if (row.account_readable) return "Account read from the app's session";
  return "Classified by site only: the signed-in account is not visible";
}
