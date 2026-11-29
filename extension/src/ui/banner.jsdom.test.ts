// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";

import { displayPolicyVersion, showBlockActionBanner } from "./banner";
import { showBlockInterstitial } from "./interstitial";

afterEach(() => {
  document.body.innerHTML = "";
});

describe("policy version in notices shown to employees", () => {
  it("names a real policy version and hides the API's placeholders", () => {
    expect(displayPolicyVersion("pv-2026-11-29")).toBe("pv-2026-11-29");
    expect(displayPolicyVersion("none")).toBe("");
    expect(displayPolicyVersion("unknown")).toBe("");
    expect(displayPolicyVersion(" None ")).toBe("");
    expect(displayPolicyVersion(undefined)).toBe("");
    expect(displayPolicyVersion("bd81faf8-b71b-4cb1-978f-c10b118554b9")).toBe("bd81faf8");
  });

  it("the block notice does not say (Policy: none) before a policy is active", () => {
    showBlockActionBanner({ domain: "claude.ai", reason: "This content appears sensitive.", policyVersion: "none" });
    const text = document.getElementById("ai-control-plane-block-action-banner")?.textContent || "";
    expect(text).toContain("This content appears sensitive.");
    expect(text).not.toContain("Policy: none");
  });

  it("the block notice still names an active policy version", () => {
    showBlockActionBanner({ domain: "claude.ai", reason: "Blocked.", policyVersion: "pv-7" });
    expect(document.getElementById("ai-control-plane-block-action-banner")?.textContent || "").toContain("(Policy: pv-7)");
  });

  it("the blocked-site page explains that no policy is active instead of 'Policy version: none'", () => {
    showBlockInterstitial({ domain: "chat.deepseek.com", reason: "Blocked by policy.", policyVersion: "none" });
    const text = document.getElementById("ai-control-plane-block-interstitial")?.textContent || "";
    expect(text).not.toContain("Policy version: none");
    expect(text).not.toContain("Policy version: unknown");
    expect(text).toContain("built-in protections");
  });
});
