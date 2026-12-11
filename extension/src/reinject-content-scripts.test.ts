import { afterEach, describe, expect, it, vi } from "vitest";

import { reinjectContentScriptsIntoOpenTabs } from "./reinject-content-scripts";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("after an update, open AI tabs get the new content script", () => {
  it("injects the isolated-world scripts into the open tabs they cover, never the page-world hook", async () => {
    const executeScript = vi.fn(async () => []);
    const query = vi.fn(async ({ url }: { url: string[] }) =>
      url.includes("https://chatgpt.com/*") ? [{ id: 7 }, { id: 8, discarded: true }] : url.includes("https://chat.mistral.ai/*") ? [{ id: 9 }] : []);
    vi.stubGlobal("chrome", {
      runtime: {
        getManifest: () => ({
          content_scripts: [
            { matches: ["https://chatgpt.com/*"], js: ["dist/content-script.js"], run_at: "document_idle" },
            { matches: ["https://chatgpt.com/*"], js: ["dist/file-picker-hook.js"], world: "MAIN" },
          ],
        }),
      },
      tabs: { query },
      scripting: {
        executeScript,
        getRegisteredContentScripts: async () => [
          { id: "dyn", matches: ["https://chat.mistral.ai/*"], js: ["dist/content-script.js"], allFrames: true },
          { id: "dyn-hook", matches: ["https://chat.mistral.ai/*"], js: ["dist/file-picker-hook.js"], world: "MAIN" },
        ],
      },
    });
    expect(await reinjectContentScriptsIntoOpenTabs()).toBe(2);
    expect(executeScript).toHaveBeenCalledWith({ target: { tabId: 7, allFrames: false }, files: ["dist/content-script.js"] });
    expect(executeScript).toHaveBeenCalledWith({ target: { tabId: 9, allFrames: true }, files: ["dist/content-script.js"] });
    expect(JSON.stringify(executeScript.mock.calls)).not.toContain("file-picker-hook");
  });

  it("carries on past a tab it cannot script", async () => {
    const executeScript = vi.fn(async ({ target }: { target: { tabId: number } }) => {
      if (target.tabId === 1) throw new Error("Cannot access contents of the page");
      return [];
    });
    vi.stubGlobal("chrome", {
      runtime: { getManifest: () => ({ content_scripts: [{ matches: ["https://claude.ai/*"], js: ["dist/content-script.js"] }] }) },
      tabs: { query: async () => [{ id: 1 }, { id: 2 }] },
      scripting: { executeScript, getRegisteredContentScripts: async () => { throw new Error("unavailable"); } },
    });
    expect(await reinjectContentScriptsIntoOpenTabs()).toBe(1);
  });
});
