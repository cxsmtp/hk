/**
 * The Hawk AI licence as the extension sees it (the policy sync's `licence`, apps/api/app/core/licensed_person.py):
 *
 * - `inert`: the organisation's licence does not include browser protection. The extension stops monitoring: no
 *   blocked or warned sites, no prompt checks, no telemetry. It keeps syncing, so it comes back once licensed.
 * - `licensed: false`: the organisation's licence is full and this person is beyond it. Every AI site is blocked
 *   through the usual blocked-site rules and page, which says the licence is full. There is no way around it here:
 *   the server refuses this person's AI activity as well.
 *
 * A policy without a `licence` (an older server) is licensed and not inert.
 */

export const LICENCE_FULL_MESSAGE = "Your organisation's Hawk AI licence is full — contact your administrator.";

export type ExtensionLicence = {
  licensed: boolean;
  inert: boolean;
  reason: string;
  message: string;
};

export function normalizeExtensionLicence(value: unknown): ExtensionLicence {
  const raw = (value && typeof value === "object" ? value : {}) as Record<string, unknown>;
  const licensed = raw.licensed !== false;
  return {
    licensed,
    inert: raw.inert === true,
    reason: licensed ? "" : String(raw.reason || "licence_full"),
    message: licensed ? "" : String(raw.message || "").trim() || LICENCE_FULL_MESSAGE,
  };
}

type LicensablePolicy = {
  platform_mode: string;
  blocked_domains: string[];
  warn_domains: string[];
  critical_domains: string[];
  unknown_domain_behavior: string;
  ai_domains?: string[];
  interaction_rules: { input_checks_enabled: boolean; output_checks_enabled: boolean; hold_for_backend_on_ambiguous: boolean };
  ai_use_notice?: { enabled: boolean; text: string };
  licence?: ExtensionLicence;
};

/** The policy as the licence allows it (idempotent: a cached policy normalised again comes out the same). */
export function applyExtensionLicence<T extends LicensablePolicy>(policy: T, supportedAiDomains: readonly string[] = []): T {
  const licence = normalizeExtensionLicence((policy as { licence?: unknown }).licence);
  if (licence.inert) {
    return {
      ...policy,
      licence,
      platform_mode: "discovery",
      blocked_domains: [],
      warn_domains: [],
      critical_domains: [],
      unknown_domain_behavior: "discover",
      interaction_rules: { ...policy.interaction_rules, input_checks_enabled: false, output_checks_enabled: false, hold_for_backend_on_ambiguous: false },
      ai_use_notice: policy.ai_use_notice ? { ...policy.ai_use_notice, enabled: false } : policy.ai_use_notice,
    };
  }
  if (!licence.licensed) {
    const blocked = Array.from(new Set([...(policy.blocked_domains || []), ...(policy.ai_domains || []), ...supportedAiDomains].filter(Boolean)));
    return { ...policy, licence, blocked_domains: blocked };
  }
  return { ...policy, licence };
}

/** Whether the extension reports activity at all (not when the licence leaves out browser protection). */
export function telemetryEnabled(policy: object | null | undefined): boolean {
  return !normalizeExtensionLicence((policy as { licence?: unknown } | null | undefined)?.licence).inert;
}

/** The message the blocked page shows when the licence is full ('' when the person is licensed). */
export function licenceBlockedMessage(policy: object | null | undefined): string {
  const licence = normalizeExtensionLicence((policy as { licence?: unknown } | null | undefined)?.licence);
  return licence.licensed ? "" : licence.message;
}
