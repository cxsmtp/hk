import { describe, expect, it } from "vitest";

import {
  blockedDomainsFromRules,
  blockedHostForUrl,
  blockedPageUrl,
  buildBlockedSiteRules,
  cleanDomain,
  MANAGED_RULE_ID_BASE,
  MANAGED_RULE_ID_COUNT,
  managedRuleIds,
  MAX_BLOCKED_DOMAINS,
} from "./blocked-site-rules";

describe("blocked AI site rules", () => {
  it("blocks the main frame and embedded frames of each blocked domain", () => {
    const rules = buildBlockedSiteRules(["chat.deepseek.com", "poe.com"]);
    expect(rules).toEqual([
      { id: 10000, priority: 1, action: { type: "block" }, condition: { urlFilter: "||chat.deepseek.com^", resourceTypes: ["main_frame"] } },
      { id: 10001, priority: 1, action: { type: "block" }, condition: { urlFilter: "||chat.deepseek.com^", resourceTypes: ["sub_frame"] } },
      { id: 10002, priority: 1, action: { type: "block" }, condition: { urlFilter: "||poe.com^", resourceTypes: ["main_frame"] } },
      { id: 10003, priority: 1, action: { type: "block" }, condition: { urlFilter: "||poe.com^", resourceTypes: ["sub_frame"] } },
    ]);
  });

  it("never uses a redirect, which Chrome drops (letting the site load) without host access", () => {
    const rules = buildBlockedSiteRules(["chat.deepseek.com"]);
    expect(rules.every((rule) => rule.action.type === "block")).toBe(true);
  });

  it("drops values that are not host names and de-duplicates", () => {
    const rules = buildBlockedSiteRules(["DeepSeek.com", "www.deepseek.com", "", "evil.com^$third-party", "a b.com", "*.x.ai"]);
    expect(rules.map((rule) => rule.condition.urlFilter)).toEqual(["||deepseek.com^", "||deepseek.com^"]);
  });

  it("keeps every rule id inside the managed range that each sync clears", () => {
    const domains = Array.from({ length: MAX_BLOCKED_DOMAINS + 5 }, (_v, i) => `site${i}.example.ai`);
    const rules = buildBlockedSiteRules(domains);
    const ids = new Set(managedRuleIds());
    expect(rules).toHaveLength(MANAGED_RULE_ID_COUNT);
    expect(rules.every((rule) => ids.has(rule.id))).toBe(true);
    expect(new Set(rules.map((rule) => rule.id)).size).toBe(rules.length);
  });

  it("reads the blocked domains back from the installed main-frame rules only", () => {
    const rules = [
      ...buildBlockedSiteRules(["chat.deepseek.com", "poe.com"]),
      { id: 5, priority: 1, action: { type: "block" }, condition: { urlFilter: "||other.ai^", resourceTypes: ["main_frame"] } },
    ] as chrome.declarativeNetRequest.Rule[];
    expect(blockedDomainsFromRules(rules)).toEqual(["chat.deepseek.com", "poe.com"]);
    expect(blockedDomainsFromRules([])).toEqual([]);
  });

  it("matches a navigation to a blocked domain or its subdomains and keeps the host asked for", () => {
    const blocked = ["deepseek.com"];
    expect(blockedHostForUrl("https://chat.deepseek.com/a/chat?x=1", blocked)).toBe("chat.deepseek.com");
    expect(blockedHostForUrl("https://www.deepseek.com/", blocked)).toBe("deepseek.com");
    expect(blockedHostForUrl("https://notdeepseek.com/", blocked)).toBe("");
    expect(blockedHostForUrl("chrome-extension://abc/blocked.html?domain=deepseek.com", blocked)).toBe("");
    expect(blockedHostForUrl("not a url", blocked)).toBe("");
  });

  it("points the tab at the extension page with only the host in the query", () => {
    expect(blockedPageUrl("chat.deepseek.com")).toBe("blocked.html?domain=chat.deepseek.com");
    expect(blockedPageUrl("<script>")).toBe("blocked.html");
    expect(MANAGED_RULE_ID_BASE).toBe(10000);
  });

  it("accepts only plain host names", () => {
    expect(cleanDomain("Chat.DeepSeek.com.")).toBe("chat.deepseek.com");
    expect(cleanDomain("xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
    for (const bad of ["<img src=x onerror=alert(1)>", "a\"b.com", "https://x.com", "x.com/path", "-x.com", "x..com", ""]) {
      expect(cleanDomain(bad)).toBe("");
    }
  });
});
