import { afterEach, describe, expect, it, vi } from "vitest";

import { resolveSiteCatalogue } from "./catalogue/site-catalogue";
import {
  CONTENT_SCRIPT_FILE,
  DYNAMIC_PAGE_HOOK_ID,
  DYNAMIC_SCRIPT_ID,
  PAGE_HOOK_FILE,
  patternCovers,
  requestMissingHostPermissions,
  syncDynamicContentScripts,
  uncoveredHostPatterns,
} from "./dynamic-sites";
import manifestJson from "../manifest.json";

const manifest = manifestJson as unknown as chrome.runtime.Manifest;
const MANIFEST_MATCHES = (manifestJson.content_scripts as Array<{ matches: string[] }>).flatMap((script) => script.matches);

function site(appId: string, hosts: string[]) {
  return {
    app_id: appId,
    name: appId,
    host_patterns: hosts,
    known_input_selectors: ["textarea"],
    submit_selectors: ["button[type='submit']"],
  };
}

const catalogue = resolveSiteCatalogue({
  site_profiles_version: "2027.03.1",
  site_profiles: [
    site("newchat", ["https://chat.newai.example/*"]),
    site("otherchat", ["https://chat.otherai.example/*"]),
    // Already in the manifest: never registered a second time.
    site("slackai", ["https://acme.slack.com/*"]),
  ],
});

type Registered = chrome.scripting.RegisteredContentScript;

function stubChrome(granted: string[], existing: Registered[] = []) {
  const registered = [...existing];
  const api = {
    permissions: {
      contains: vi.fn(async ({ origins }: { origins: string[] }) => origins.every((origin) => granted.includes(origin))),
      request: vi.fn(async () => true),
    },
    scripting: {
      getRegisteredContentScripts: vi.fn(async ({ ids }: { ids: string[] }) => registered.filter((script) => ids.includes(script.id))),
      registerContentScripts: vi.fn(async (scripts: Registered[]) => {
        registered.push(...scripts);
      }),
      updateContentScripts: vi.fn(async (scripts: Registered[]) => {
        for (const script of scripts) registered.splice(registered.findIndex((item) => item.id === script.id), 1, script);
      }),
      unregisterContentScripts: vi.fn(async ({ ids }: { ids: string[] }) => {
        for (const id of ids) registered.splice(registered.findIndex((item) => item.id === id), 1);
      }),
    },
    runtime: { getManifest: () => manifest },
  };
  vi.stubGlobal("chrome", api);
  return { api, registered };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("which hosts need a runtime registration", () => {
  it("knows what the manifest covers", () => {
    expect(patternCovers("https://*.slack.com/*", "https://acme.slack.com/*")).toBe(true);
    expect(patternCovers("https://*.slack.com/*", "https://slack.com/*")).toBe(true);
    expect(patternCovers("https://chatgpt.com/*", "https://chatgpt.com/*")).toBe(true);
    expect(patternCovers("https://chatgpt.com/*", "https://chat.newai.example/*")).toBe(false);
    expect(patternCovers("http://localhost/*", "https://localhost/*")).toBe(false);
  });

  it("leaves the manifest's sites to the manifest", () => {
    expect(uncoveredHostPatterns(catalogue, MANIFEST_MATCHES)).toEqual(["https://chat.newai.example/*", "https://chat.otherai.example/*"]);
    // The built-in catalogue is all in the manifest: nothing to register.
    expect(uncoveredHostPatterns(resolveSiteCatalogue(null), MANIFEST_MATCHES)).toEqual([]);
  });

  it("puts every built-in AI site in the manifest, scoped by path where the app lives under one", () => {
    for (const pattern of resolveSiteCatalogue(null).profiles.flatMap((profile) => profile.host_patterns)) {
      expect(MANIFEST_MATCHES.some((covering) => patternCovers(covering, pattern)), pattern).toBe(true);
    }
    expect(MANIFEST_MATCHES).toContain("https://huggingface.co/chat*");
    expect(MANIFEST_MATCHES).not.toContain("https://huggingface.co/*");
    expect(MANIFEST_MATCHES).not.toContain("https://www.bing.com/*");
  });

  it("asks for optional https host permissions only", () => {
    expect((manifestJson as Record<string, unknown>).optional_host_permissions).toEqual(["https://*/*"]);
    expect(manifestJson.permissions).toContain("scripting");
  });
});

describe("registering the content script for new AI sites", () => {
  it("registers the same content script for the hosts the extension may run on", async () => {
    const { api, registered } = stubChrome(["https://chat.newai.example/*"]);
    const state = await syncDynamicContentScripts(catalogue, manifest);
    expect(state).toEqual({
      wanted: ["https://chat.newai.example/*", "https://chat.otherai.example/*"],
      registered: ["https://chat.newai.example/*"],
      missing: ["https://chat.otherai.example/*"],
    });
    expect(api.scripting.registerContentScripts).toHaveBeenCalledTimes(1);
    expect(registered).toEqual([{
      id: DYNAMIC_SCRIPT_ID,
      matches: ["https://chat.newai.example/*"],
      js: [CONTENT_SCRIPT_FILE],
      allFrames: true,
      runAt: "document_idle",
      persistAcrossSessions: true,
    }, {
      // The page-world file picker hook goes with it on the same hosts.
      id: DYNAMIC_PAGE_HOOK_ID,
      matches: ["https://chat.newai.example/*"],
      js: [PAGE_HOOK_FILE],
      allFrames: true,
      runAt: "document_start",
      world: "MAIN",
      persistAcrossSessions: true,
    }]);
  });

  it("updates the registration when a host is granted, and leaves it alone when nothing changed", async () => {
    const { api, registered } = stubChrome(
      ["https://chat.newai.example/*", "https://chat.otherai.example/*"],
      [{ id: DYNAMIC_SCRIPT_ID, matches: ["https://chat.newai.example/*"], js: [CONTENT_SCRIPT_FILE] }],
    );
    await syncDynamicContentScripts(catalogue, manifest);
    expect(api.scripting.updateContentScripts).toHaveBeenCalledTimes(1);
    expect(registered[0].matches).toEqual(["https://chat.newai.example/*", "https://chat.otherai.example/*"]);
    // A registration from before the page-world hook existed gets the hook added.
    expect(api.scripting.registerContentScripts).toHaveBeenCalledTimes(1);
    expect(registered.map((script) => script.id)).toEqual([DYNAMIC_SCRIPT_ID, DYNAMIC_PAGE_HOOK_ID]);
    await syncDynamicContentScripts(catalogue, manifest);
    expect(api.scripting.updateContentScripts).toHaveBeenCalledTimes(1);
    expect(api.scripting.registerContentScripts).toHaveBeenCalledTimes(1);
  });

  it("removes the registration when no granted host is left", async () => {
    const { api, registered } = stubChrome([], [{ id: DYNAMIC_SCRIPT_ID, matches: ["https://chat.newai.example/*"], js: [CONTENT_SCRIPT_FILE] }]);
    const state = await syncDynamicContentScripts(catalogue, manifest);
    expect(state.registered).toEqual([]);
    expect(api.scripting.unregisterContentScripts).toHaveBeenCalledWith({ ids: [DYNAMIC_SCRIPT_ID] });
    expect(registered).toEqual([]);
  });

  it("registers nothing for the built-in catalogue", async () => {
    const { api } = stubChrome(["https://chatgpt.com/*"]);
    const state = await syncDynamicContentScripts(resolveSiteCatalogue(null), manifest);
    expect(state.wanted).toEqual([]);
    expect(api.scripting.registerContentScripts).not.toHaveBeenCalled();
    expect(api.permissions.contains).not.toHaveBeenCalled();
  });

  it("reports a failed registration instead of throwing", async () => {
    const { api } = stubChrome(["https://chat.newai.example/*"]);
    api.scripting.registerContentScripts.mockRejectedValueOnce(new Error("Duplicate script ID"));
    const state = await syncDynamicContentScripts(catalogue, manifest);
    expect(state.registered).toEqual([]);
    expect(state.error).toContain("Duplicate script ID");
  });

  it("registers a custom site the server added under a path, never the built-in sites of 0.3.39", async () => {
    const custom = resolveSiteCatalogue({
      site_profiles_version: "2026.12.2_t1-3",
      site_profiles: [
        site("corp_assistant", ["https://intranet.corp.example/assistant*"]),
        site("lab_chat", ["https://chat.lab.example/*"]),
      ],
      // Turned off on Deployments → AI sites: its profile goes, and nothing is registered for it.
      site_profiles_disabled: ["lab_chat"],
    });
    expect(patternCovers("https://huggingface.co/chat*", "https://huggingface.co/chat*")).toBe(true);
    expect(patternCovers("https://huggingface.co/chat*", "https://huggingface.co/models/*")).toBe(false);
    const { registered } = stubChrome(["https://intranet.corp.example/assistant*"]);
    const state = await syncDynamicContentScripts(custom, manifest);
    // DeepSeek, Mistral, Meta AI… are in the built-in catalogue and the manifest: nothing to register for them.
    expect(state.wanted).toEqual(["https://intranet.corp.example/assistant*"]);
    expect(state.registered).toEqual(["https://intranet.corp.example/assistant*"]);
    expect(registered.map((script) => [script.id, script.matches])).toEqual([
      [DYNAMIC_SCRIPT_ID, ["https://intranet.corp.example/assistant*"]],
      [DYNAMIC_PAGE_HOOK_ID, ["https://intranet.corp.example/assistant*"]],
    ]);
  });

  it("asks the person for the missing hosts from the Options page", async () => {
    const { api } = stubChrome([]);
    expect(await requestMissingHostPermissions(["https://chat.otherai.example/*"])).toBe(true);
    expect(api.permissions.request).toHaveBeenCalledWith({ origins: ["https://chat.otherai.example/*"] });
    expect(await requestMissingHostPermissions([])).toBe(true);
    expect(api.permissions.request).toHaveBeenCalledTimes(1);
  });
});
