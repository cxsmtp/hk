// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  isUnprotectedBlockSearch,
  shouldBlockUnprotectedTab,
  UNPROTECTED_BLOCK_MESSAGE,
  unprotectedBlockedPageUrl,
} from "./unprotected-block";
import { blockedDomainFromSearch, renderBlockedPage } from "./ui/blocked-page-view";

const base = {
  enabled: true,
  active: false,
  aiSite: true,
  frameId: 0,
  tabId: 7,
  tabUrl: "https://chatgpt.com/c/1",
};

afterEach(() => {
  document.body.innerHTML = "";
});

describe("block_ai_sites_when_unprotected", () => {
  it("is declared in the managed schema as a boolean that defaults to false", () => {
    const schema = JSON.parse(readFileSync(join(__dirname, "..", "managed_schema.json"), "utf8"));
    const option = schema.properties.block_ai_sites_when_unprotected;
    expect(option.type).toBe("boolean");
    expect(option.default).toBe(false);
  });

  it("blocks the top frame of a known AI site only while protection is not active and the option is on", () => {
    expect(shouldBlockUnprotectedTab(base)).toBe(true);
    expect(shouldBlockUnprotectedTab({ ...base, enabled: false })).toBe(false);
    expect(shouldBlockUnprotectedTab({ ...base, active: true })).toBe(false);
    expect(shouldBlockUnprotectedTab({ ...base, aiSite: false })).toBe(false);
    expect(shouldBlockUnprotectedTab({ ...base, frameId: 3 })).toBe(false);
    expect(shouldBlockUnprotectedTab({ ...base, tabId: undefined })).toBe(false);
    expect(shouldBlockUnprotectedTab({ ...base, tabUrl: "chrome-extension://abc/blocked.html" })).toBe(false);
  });

  it("points the tab at the Hawk AI page with the unprotected reason", () => {
    const url = unprotectedBlockedPageUrl("chatgpt.com");
    expect(url).toBe("blocked.html?reason=unprotected&domain=chatgpt.com");
    const search = url.slice(url.indexOf("?"));
    expect(isUnprotectedBlockSearch(search)).toBe(true);
    expect(blockedDomainFromSearch(search)).toBe("chatgpt.com");
    expect(isUnprotectedBlockSearch("?domain=chatgpt.com")).toBe(false);
    expect(unprotectedBlockedPageUrl("<script>")).toBe("blocked.html?reason=unprotected");
  });

  it("shows a clear page that says protection is not active, with sign in and try again", () => {
    const root = document.createElement("div");
    document.body.appendChild(root);
    const onSignIn = vi.fn();
    renderBlockedPage(root, { domain: "chatgpt.com", unprotected: true, onSignIn });
    const text = root.textContent || "";
    expect(text).toContain(UNPROTECTED_BLOCK_MESSAGE);
    expect(UNPROTECTED_BLOCK_MESSAGE).toBe("Hawk AI protection isn't active on this browser yet — sign in or contact IT.");
    expect(text).not.toContain("blocked by your company's AI usage policy");
    (root.querySelector("[data-testid=hawk-unprotected-sign-in]") as HTMLButtonElement).click();
    expect(onSignIn).toHaveBeenCalledTimes(1);
    expect((root.querySelector("[data-testid=hawk-unprotected-retry]") as HTMLAnchorElement).href).toBe("https://chatgpt.com/");
  });
});
