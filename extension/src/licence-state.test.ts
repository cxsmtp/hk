import { describe, expect, it } from "vitest";

import { applyExtensionLicence, LICENCE_FULL_MESSAGE, licenceBlockedMessage, normalizeExtensionLicence, telemetryEnabled } from "./licence-state";

const policy = () => ({
  platform_mode: "enforce",
  blocked_domains: ["deepseek.com"],
  warn_domains: ["gemini.google.com"],
  critical_domains: [],
  unknown_domain_behavior: "warn",
  ai_domains: ["chatgpt.com", "claude.ai"],
  interaction_rules: { input_checks_enabled: true, output_checks_enabled: true, hold_for_backend_on_ambiguous: true },
  ai_use_notice: { enabled: true, text: "Notice" },
});

describe("licence state", () => {
  it("a policy without a licence (an older server) is licensed and monitoring", () => {
    expect(normalizeExtensionLicence(undefined)).toEqual({ licensed: true, inert: false, reason: "", message: "" });
    const applied = applyExtensionLicence(policy(), ["perplexity.ai"]);
    expect(applied.blocked_domains).toEqual(["deepseek.com"]);
    expect(applied.platform_mode).toBe("enforce");
    expect(telemetryEnabled(applied)).toBe(true);
    expect(licenceBlockedMessage(applied)).toBe("");
  });

  it("goes inert when the licence leaves out browser protection", () => {
    const applied = applyExtensionLicence({ ...policy(), licence: { licensed: true, inert: true } as never });
    expect(applied.blocked_domains).toEqual([]);
    expect(applied.warn_domains).toEqual([]);
    expect(applied.platform_mode).toBe("discovery");
    expect(applied.interaction_rules.input_checks_enabled).toBe(false);
    expect(applied.ai_use_notice?.enabled).toBe(false);
    expect(telemetryEnabled(applied)).toBe(false);
    // Normalised again (the cached copy): the same.
    expect(applyExtensionLicence(applied)).toEqual(applied);
  });

  it("blocks every AI site with the licence-full message when the person is not licensed", () => {
    const applied = applyExtensionLicence({ ...policy(), licence: { licensed: false, reason: "licence_full" } as never }, ["perplexity.ai", "claude.ai"]);
    expect(applied.blocked_domains.sort()).toEqual(["chatgpt.com", "claude.ai", "deepseek.com", "perplexity.ai"]);
    expect(licenceBlockedMessage(applied)).toBe(LICENCE_FULL_MESSAGE);
    expect(LICENCE_FULL_MESSAGE).toBe("Your organisation's Hawk AI licence is full — contact your administrator.");
    // Still reporting (the server refuses this person's AI activity itself).
    expect(telemetryEnabled(applied)).toBe(true);
    expect(applyExtensionLicence(applied, ["perplexity.ai", "claude.ai"]).blocked_domains.sort()).toEqual(applied.blocked_domains.sort());
  });
});
