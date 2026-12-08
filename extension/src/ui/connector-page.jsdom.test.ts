// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";

import { connectorAppForHost, installConnectorUiSignal, isConnectorUiTarget } from "../ai-connector-ui-signal";
import { BUILTIN_CONNECTOR_CATALOGUE } from "../catalogue/connector-catalogue";
import { CONNECTOR_PAGE_ROOT_ID, connectorParamsFromSearch, renderConnectorPage } from "./connector-page-view";

// A one-time warn-page token: 32 hex characters, made up for the test.
const TOKEN = "0123456789abcdef".repeat(2);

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

describe("Hawk AI's page in place of an AI connector consent", () => {
  it("says which connection the company's AI policy blocks", () => {
    const root = mount();
    renderConnectorPage(root, { ...connectorParamsFromSearch("?reason=ai_connector&source=google_drive&app=chatgpt")!, policyVersion: "pv-3" });
    expect(root.id).toBe(CONNECTOR_PAGE_ROOT_ID);
    expect(root.querySelector("[data-testid='hawk-connector-message']")?.textContent).toBe(
      "Connecting Google Drive to ChatGPT is not allowed by your company's AI policy.",
    );
    expect(root.querySelector("[data-testid='hawk-connector-continue']")).toBeNull();
    expect(root.textContent).toContain("Policy version: pv-3");
    expect(document.title).toBe("Connection blocked | Hawk AI");
  });

  it("warns with Cancel and Continue, wired to the callbacks", () => {
    const root = mount();
    const onContinue = vi.fn();
    const onCancel = vi.fn();
    const params = connectorParamsFromSearch(`?reason=ai_connector&source=onedrive_sharepoint&app=claude&mode=warn&token=${TOKEN}`)!;
    expect(params).toEqual({ source: "onedrive_sharepoint", appId: "claude", mode: "warn", token: TOKEN });
    renderConnectorPage(root, { ...params, onContinue, onCancel });
    expect(root.querySelector("h1")?.textContent).toMatch(/^Connect .+ to Claude\?$/);
    (root.querySelector("[data-testid='hawk-connector-continue']") as HTMLButtonElement).click();
    (root.querySelector("[data-testid='hawk-connector-cancel']") as HTMLButtonElement).click();
    expect(onContinue).toHaveBeenCalledTimes(1);
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("falls back to a block page and generic names for anything odd in the URL, and never renders markup", () => {
    expect(connectorParamsFromSearch("?domain=chat.deepseek.com")).toBeNull();
    expect(connectorParamsFromSearch("?reason=ai_connector&source=evil&app=%3Cscript%3E&mode=warn&token=short")).toEqual({
      source: "other",
      appId: "",
      mode: "block",
      token: "",
    });
    const root = mount();
    renderConnectorPage(root, { source: "other", appId: "<img src=x onerror=alert(1)>", mode: "block", token: "" });
    expect(root.querySelector("img, script")).toBeNull();
    expect(root.textContent).toContain("to an AI assistant is not allowed by your company's AI policy.");
  });
});

describe("connector UI signal on an AI site", () => {
  it("knows the AI app of a site and sends its id, throttled, on a click in its connector UI only", () => {
    expect(connectorAppForHost("chatgpt.com", BUILTIN_CONNECTOR_CATALOGUE)?.id).toBe("chatgpt");
    expect(connectorAppForHost("example.com", BUILTIN_CONNECTOR_CATALOGUE)).toBeNull();
    expect(installConnectorUiSignal(document, "example.com", BUILTIN_CONNECTOR_CATALOGUE, vi.fn())).toBe(false);

    document.body.innerHTML = `<a id="conn" href="/#settings/Connectors"><span id="inner">Connectors</span></a><button id="other">Send</button>`;
    const send = vi.fn();
    expect(installConnectorUiSignal(document, "chatgpt.com", BUILTIN_CONNECTOR_CATALOGUE, send)).toBe(true);
    document.getElementById("other")!.click();
    expect(send).not.toHaveBeenCalled();
    document.getElementById("inner")!.click();
    document.getElementById("inner")!.click();
    expect(send).toHaveBeenCalledTimes(1);
    expect(send).toHaveBeenCalledWith("chatgpt");
    expect(isConnectorUiTarget(document.getElementById("inner"), ["::bogus(", "a[href*='Connectors']"])).toBe(true);
  });
});
