// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";

import { detectAppProfile, getAllAppProfiles } from "../app-profiles";
import builtinJson from "./site-profiles.default.json";
import {
  activeSiteCatalogue,
  applySiteCatalogue,
  BUILTIN_SITE_PROFILES_VERSION,
  domainOfHostPattern,
  isCatalogueAiHost,
  isValidHostPattern,
  isValidSelector,
  MAX_PROFILES,
  MAX_SELECTORS_PER_LIST,
  resetSiteCatalogueForTests,
  resolveSiteCatalogue,
  validateSiteProfile,
} from "./site-catalogue";

const builtin = () => JSON.parse(JSON.stringify(builtinJson.profiles)) as Array<Record<string, unknown>>;
const byId = <T extends { app_id: string }>(catalogue: { profiles: T[] }, id: string): T | undefined =>
  catalogue.profiles.find((profile) => profile.app_id === id);

const NEW_SITE = {
  app_id: "newchat",
  name: "NewChat",
  host_patterns: ["https://chat.newai.example/*"],
  known_input_selectors: ["textarea#chat-input"],
  submit_selectors: ["div[role='button'][aria-disabled='false']"],
  upload_selectors: ["input[type='file']"],
  assistant_message_selectors: [".ds-markdown"],
  streaming_selectors: [".ds-loading"],
  contenteditable_support: false,
  risk_level: "high",
  fallback_strategy: "selectors_first",
};

afterEach(() => resetSiteCatalogueForTests());

describe("the built-in site catalogue", () => {
  it("keeps the profiles that used to be hard-coded", () => {
    const catalogue = resolveSiteCatalogue(undefined);
    expect(catalogue.source).toBe("builtin");
    expect(catalogue.version).toBe(BUILTIN_SITE_PROFILES_VERSION);
    expect(catalogue.profiles.map((profile) => profile.app_id)).toEqual([
      "chatgpt", "claude", "gemini", "google_ai_studio", "perplexity", "copilot", "deepseek", "mistral", "meta_ai",
      "character_ai", "huggingchat", "qwen", "kimi", "cursor_web", "phind", "pi", "groq", "openrouter", "poe", "grok",
      "generic_ai_app",
    ]);
    const chatgpt = byId(catalogue, "chatgpt")!;
    expect(chatgpt).toMatchObject({
      name: "ChatGPT",
      domains: ["chatgpt.com", "chat.openai.com", "platform.openai.com"],
      submit_selectors: ["button[data-testid='send-button']", "button#composer-submit-button", "button[aria-label*='send' i]", "button[type='submit']"],
      assistant_message_selectors: ["[data-message-author-role='assistant']"],
    });
    expect(byId(catalogue, "claude")).toMatchObject({ streaming_selectors: ["[data-is-streaming='true']"] });
    // Every built-in profile passes its own validation (nothing dropped at load).
    expect(catalogue.profiles).toHaveLength(builtinJson.profiles.length);
  });

  it("detects the built-in sites as before", () => {
    expect(detectAppProfile({ domain: "chatgpt.com" }).profile.app_id).toBe("chatgpt");
    expect(detectAppProfile({ domain: "claude.ai" }).profile.app_id).toBe("claude");
    expect(detectAppProfile({ domain: "example.org", title: "Docs" }).profile.app_id).toBe("generic_ai_app");
  });

  it("has a profile of its own for each AI site of 0.3.39", () => {
    for (const [domain, appId] of [
      ["chat.deepseek.com", "deepseek"],
      ["chat.mistral.ai", "mistral"],
      ["www.meta.ai", "meta_ai"],
      ["character.ai", "character_ai"],
      ["huggingface.co", "huggingchat"],
      ["copilot.microsoft.com", "copilot"],
      ["www.bing.com", "copilot"],
      ["chat.qwen.ai", "qwen"],
      ["www.kimi.com", "kimi"],
      ["kimi.moonshot.cn", "kimi"],
      ["cursor.com", "cursor_web"],
      ["www.phind.com", "phind"],
      ["pi.ai", "pi"],
      ["console.groq.com", "groq"],
      ["openrouter.ai", "openrouter"],
      ["aistudio.google.com", "google_ai_studio"],
      ["chat.openai.com", "chatgpt"],
    ]) {
      expect(detectAppProfile({ domain }).profile.app_id, domain).toBe(appId);
      expect(isCatalogueAiHost(domain), domain).toBe(true);
    }
    // A site under one path of a larger site keeps its path: the content script runs there only.
    expect(byId(resolveSiteCatalogue(null), "huggingchat")?.host_patterns).toEqual(["https://huggingface.co/chat*"]);
  });
});

describe("validation", () => {
  it("checks selector syntax on a detached document", () => {
    expect(isValidSelector("button[aria-label*='send' i]")).toBe(true);
    expect(isValidSelector("div[")).toBe(false);
    expect(isValidSelector("a:has(")).toBe(false);
    expect(isValidSelector("x { color: red }")).toBe(false);
    expect(isValidSelector("<script>")).toBe(false);
    expect(isValidSelector(" textarea")).toBe(false);
    expect(isValidSelector("a".repeat(301))).toBe(false);
    expect(isValidSelector(42)).toBe(false);
  });

  it("accepts https host patterns only", () => {
    expect(isValidHostPattern("https://chat.newai.example/*")).toBe(true);
    expect(isValidHostPattern("https://*.example.ai/*")).toBe(true);
    expect(isValidHostPattern("http://chat.newai.example/*")).toBe(false);
    expect(isValidHostPattern("https://*/*")).toBe(false);
    expect(isValidHostPattern("https://*.com/*")).toBe(false);
    expect(isValidHostPattern("<all_urls>")).toBe(false);
    // A path prefix, for an AI app under one path of a larger site; segments separated by single slashes only.
    expect(isValidHostPattern("https://chat.newai.example/c/*")).toBe(true);
    expect(isValidHostPattern("https://huggingface.co/chat*")).toBe(true);
    expect(isValidHostPattern("https://huggingface.co/chat//x*")).toBe(false);
    expect(isValidHostPattern("https://huggingface.co/chat")).toBe(false);
    expect(isValidHostPattern("https://huggingface.co/ch at*")).toBe(false);
    expect(domainOfHostPattern("https://*.example.ai/*")).toBe("example.ai");
    expect(domainOfHostPattern("https://huggingface.co/chat*")).toBe("huggingface.co");
  });

  it("refuses a profile with any wrong field", () => {
    expect(validateSiteProfile(NEW_SITE)).not.toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, app_id: "New Chat" })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, name: "" })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, host_patterns: [] })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, known_input_selectors: [] })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, submit_selectors: "button" })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, streaming_selectors: ["div["] })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, upload_selectors: Array.from({ length: MAX_SELECTORS_PER_LIST + 1 }, (_, i) => `#u${i}`) })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, risk_level: "extreme" })).toBeNull();
    expect(validateSiteProfile({ ...NEW_SITE, contenteditable_support: "yes" })).toBeNull();
    expect(validateSiteProfile(null)).toBeNull();
  });
});

describe("a synced catalogue", () => {
  it("adds a new site, detected by its host and counted as an AI site", () => {
    const catalogue = applySiteCatalogue({ site_profiles_version: "2027.01.1", site_profiles: [...builtin(), NEW_SITE] });
    expect(catalogue.source).toBe("server");
    expect(catalogue.version).toBe("2027.01.1");
    expect(catalogue.fallbacks).toEqual([]);
    expect(isCatalogueAiHost("chat.newai.example")).toBe(true);
    expect(isCatalogueAiHost("example.org")).toBe(false);
    expect(detectAppProfile({ domain: "chat.newai.example" }).profile.app_id).toBe("newchat");
    expect(getAllAppProfiles().at(-1)?.app_id).toBe("generic_ai_app");
  });

  it("replaces a site's built-in profile with the synced one", () => {
    const profiles = builtin();
    profiles[0] = { ...profiles[0], submit_selectors: ["button#composer-submit-button"] };
    const catalogue = resolveSiteCatalogue({ site_profiles_version: "2027.01.2", site_profiles: profiles });
    expect(byId(catalogue, "chatgpt")?.submit_selectors).toEqual(["button#composer-submit-button"]);
  });

  it("falls back per site to the built-in profile when the synced one is invalid", () => {
    const profiles = builtin();
    profiles[1] = { ...profiles[1], known_input_selectors: ["div[[contenteditable]"] };
    const broken = { ...NEW_SITE, app_id: "brokensite", host_patterns: ["ftp://x.example/*"] };
    const catalogue = resolveSiteCatalogue({ site_profiles_version: "2027.01.3", site_profiles: [...profiles, NEW_SITE, broken] });
    expect(catalogue.source).toBe("server");
    expect(catalogue.fallbacks).toEqual(["claude", "brokensite"]);
    // Claude keeps its built-in profile; the broken unknown site is dropped; the valid new site is in.
    expect(byId(catalogue, "claude")?.known_input_selectors).toEqual(byId(resolveSiteCatalogue(null), "claude")?.known_input_selectors);
    expect(byId(catalogue, "brokensite")).toBeUndefined();
    expect(byId(catalogue, "newchat")).toBeDefined();
  });

  it("keeps built-in sites the server does not mention", () => {
    const catalogue = resolveSiteCatalogue({ site_profiles_version: "2027.01.4", site_profiles: [NEW_SITE] });
    const ids = catalogue.profiles.map((profile) => profile.app_id);
    expect(ids.slice(0, 4)).toEqual(["newchat", "chatgpt", "claude", "gemini"]);
    expect(ids).toHaveLength(builtinJson.profiles.length + 1);
    expect(ids.at(-1)).toBe("generic_ai_app");
  });

  it("uses the built-in catalogue when the whole answer is malformed", () => {
    for (const raw of [
      null,
      "catalogue",
      { site_profiles_version: "v1" },
      { site_profiles_version: "v1", site_profiles: {} },
      { site_profiles_version: "v1", site_profiles: [] },
      { site_profiles_version: "has spaces", site_profiles: [NEW_SITE] },
      { site_profiles_version: 3, site_profiles: [NEW_SITE] },
    ]) {
      const catalogue = resolveSiteCatalogue(raw);
      expect(catalogue.source).toBe("builtin");
      expect(byId(catalogue, "newchat")).toBeUndefined();
    }
  });

  it("reads at most MAX_PROFILES profiles", () => {
    const many = Array.from({ length: MAX_PROFILES + 5 }, (_, i) => ({ ...NEW_SITE, app_id: `site_${i}`, host_patterns: [`https://ai${i}.example.com/*`] }));
    const catalogue = resolveSiteCatalogue({ site_profiles_version: "big", site_profiles: many });
    expect(catalogue.profiles.filter((profile) => profile.app_id.startsWith("site_"))).toHaveLength(MAX_PROFILES);
    expect(catalogue.fallbacks).toContain("__truncated__");
  });

  it("leaves out the sites the administrator turned off, never the generic profile", () => {
    const catalogue = resolveSiteCatalogue({
      site_profiles_version: "2027.01.6",
      site_profiles: [NEW_SITE],
      site_profiles_disabled: ["deepseek", "newchat", "generic_ai_app", "Bad Id", 7],
    });
    expect(catalogue.disabled).toEqual(["deepseek", "newchat"]);
    expect(byId(catalogue, "deepseek")).toBeUndefined();
    expect(byId(catalogue, "newchat")).toBeUndefined();
    expect(byId(catalogue, "generic_ai_app")).toBeDefined();
    applySiteCatalogue({ site_profiles_version: "2027.01.6", site_profiles: [NEW_SITE], site_profiles_disabled: ["deepseek"] });
    expect(detectAppProfile({ domain: "chat.deepseek.com", title: "DeepSeek - Into the Unknown" }).profile.app_id).toBe("generic_ai_app");
  });

  it("is the catalogue in use until reset", () => {
    applySiteCatalogue({ site_profiles_version: "2027.01.5", site_profiles: [NEW_SITE] });
    expect(activeSiteCatalogue().version).toBe("2027.01.5");
    resetSiteCatalogueForTests();
    expect(activeSiteCatalogue().version).toBe(BUILTIN_SITE_PROFILES_VERSION);
  });
});
