// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";

import {
  approvedAlternatives,
  BLOCKED_PAGE_ROOT_ID,
  blockedDomainFromSearch,
  renderBlockedPage,
} from "./blocked-page-view";

function mount(): HTMLElement {
  const root = document.createElement("div");
  root.id = "app";
  document.body.appendChild(root);
  return root;
}

afterEach(() => {
  document.body.innerHTML = "";
  document.title = "";
});

describe("Hawk AI blocked-site page", () => {
  it("names the blocked site and the company policy, without Chrome's 'disable extensions' advice", () => {
    const root = mount();
    renderBlockedPage(root, { domain: "chat.deepseek.com", policyVersion: "pv-7" });
    const text = root.textContent || "";
    expect(root.id).toBe(BLOCKED_PAGE_ROOT_ID);
    expect(text).toContain("Hawk AI");
    expect(text).toContain("chat.deepseek.com is blocked by your company's AI usage policy.");
    expect(text).toContain("Policy version: pv-7");
    expect(text.toLowerCase()).not.toContain("disabl");
    expect(text).not.toContain("ERR_BLOCKED_BY_CLIENT");
    expect(document.title).toBe("chat.deepseek.com is blocked | Hawk AI");
  });

  it("reads the domain from the URL and refuses anything that is not a host name", () => {
    expect(blockedDomainFromSearch("?domain=chat.deepseek.com")).toBe("chat.deepseek.com");
    expect(blockedDomainFromSearch("?domain=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E")).toBe("");
    expect(blockedDomainFromSearch("?domain=evil.com%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E")).toBe("");
    expect(blockedDomainFromSearch("")).toBe("");
  });

  it("never turns the URL parameter into markup", () => {
    const root = mount();
    const payload = "<img src=x onerror=\"window.__pwned=1\"><script>window.__pwned=1</script>";
    renderBlockedPage(root, { domain: payload });
    expect(root.querySelector("img")).toBeNull();
    expect(root.querySelector("script")).toBeNull();
    expect(root.innerHTML).not.toContain("onerror");
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(root.textContent).toContain("This site is blocked by your company's AI usage policy.");

    const fromSearch = blockedDomainFromSearch(`?domain=${encodeURIComponent(payload)}`);
    renderBlockedPage(root, { domain: fromSearch });
    expect(root.querySelector("img, script")).toBeNull();
  });

  it("sets alternatives as text and plain https links", () => {
    const root = mount();
    renderBlockedPage(root, {
      domain: "chat.deepseek.com",
      alternatives: ["chatgpt.com", "javascript:alert(1)", "<b>x</b>.com"],
    });
    const links = Array.from(root.querySelectorAll("a"));
    expect(links.map((link) => link.getAttribute("href"))).toEqual(["https://chatgpt.com/"]);
    expect(root.querySelector("b")).toBeNull();
    expect(root.querySelector("[data-testid='hawk-blocked-alternatives']")?.textContent).toContain("Approved AI tools");
  });

  it("leaves the alternatives out when the policy approves none", () => {
    const root = mount();
    renderBlockedPage(root, { domain: "chat.deepseek.com", alternatives: [] });
    expect(root.querySelector("[data-testid='hawk-blocked-alternatives']")).toBeNull();
    expect(root.textContent).toContain("Enforced by Hawk AI on behalf of your company.");
  });

  it("offers only approved AI tools, not the blocked site, mail or local hosts", () => {
    expect(approvedAlternatives({
      blockedDomain: "chat.deepseek.com",
      approvedDomains: ["chatgpt.com", "mail.google.com", "localhost", "deepseek.com", "claude.ai", "chatgpt.com", "127.0.0.1"],
      aiDomains: ["chatgpt.com", "claude.ai", "deepseek.com", "gemini.google.com"],
    })).toEqual(["chatgpt.com", "claude.ai"]);
  });
});
