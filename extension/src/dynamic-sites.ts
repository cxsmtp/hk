// New AI sites without an extension update. The manifest's content_scripts cover a fixed list of hosts; a site the
// synced catalogue adds later gets the same content script (dist/content-script.js, the same code, never anything
// fetched) registered at runtime with chrome.scripting.registerContentScripts, for the hosts the extension holds
// permission for. The manifest declares optional_host_permissions ["https://*/*"]: nothing is granted at install, and
// each new host needs a grant:
//
// - by the person, once, with the Options page button "Allow Hawk AI on new AI sites" (chrome.permissions.request, which
//   Chrome only shows after a click);
// - on a managed browser, Chrome has no policy that grants an extension's optional host permissions without that
//   prompt. What the administrator's policy must make sure of is that the hosts are not withheld: when the
//   organisation uses ExtensionSettings runtime_blocked_hosts, the extension's entry needs runtime_allowed_hosts with the
//   AI hosts (for example "*://chat.deepseek.com"), as in the snippets of GET /downloads/chrome-policy
//   (apps/api/app/services/extension_downloads.py). A host a policy blocks never reports as granted here.
//
// The static content_scripts in the manifest stay as they are; hosts they already cover are never registered twice.

import { catalogueHostPatterns, type SiteCatalogue } from "./catalogue/site-catalogue";

export const DYNAMIC_SCRIPT_ID = "hawk-ai-catalogue-sites";
export const CONTENT_SCRIPT_FILE = "dist/content-script.js";
/** The page-world file picker hook (manifest "world": "MAIN"), registered with the content script on the same hosts. */
export const DYNAMIC_PAGE_HOOK_ID = "hawk-ai-catalogue-sites-file-picker";
export const PAGE_HOOK_FILE = "dist/file-picker-hook.js";

export type DynamicSiteState = {
  /** Catalogue host patterns the manifest does not cover. */
  wanted: string[];
  /** Of those, the ones the content script is registered for (permission held). */
  registered: string[];
  /** Of those, the ones still waiting for a permission grant. */
  missing: string[];
  error?: string;
};

type MatchPattern = { scheme: string; host: string; path: string };

function parseMatchPattern(pattern: string): MatchPattern | null {
  const match = /^(\*|https?):\/\/([^/]+)(\/.*)$/.exec(String(pattern || ""));
  if (!match) return null;
  return { scheme: match[1], host: match[2].toLowerCase(), path: match[3] };
}

/** Whether the manifest pattern already injects on every URL of the catalogue pattern. */
export function patternCovers(covering: string, pattern: string): boolean {
  const outer = parseMatchPattern(covering);
  const inner = parseMatchPattern(pattern);
  if (!outer || !inner) return false;
  if (outer.scheme !== "*" && outer.scheme !== inner.scheme) return false;
  if (outer.path !== "/*" && outer.path !== inner.path) return false;
  if (outer.host === "*") return true;
  if (outer.host === inner.host) return true;
  if (outer.host.startsWith("*.")) {
    const base = outer.host.slice(2);
    const innerHost = inner.host.startsWith("*.") ? inner.host.slice(2) : inner.host;
    return innerHost === base || innerHost.endsWith(`.${base}`);
  }
  return false;
}

/** The content_scripts match patterns of the manifest. */
export function manifestContentScriptMatches(manifest: chrome.runtime.Manifest | undefined | null): string[] {
  const scripts = (manifest as { content_scripts?: Array<{ matches?: string[] }> } | null)?.content_scripts || [];
  return scripts.flatMap((script) => script.matches || []);
}

/** The catalogue's host patterns that the manifest's content scripts do not already cover. */
export function uncoveredHostPatterns(catalogue: SiteCatalogue, manifestMatches: string[]): string[] {
  return catalogueHostPatterns(catalogue).filter((pattern) => !manifestMatches.some((covering) => patternCovers(covering, pattern)));
}

async function hasHostPermission(pattern: string): Promise<boolean> {
  try {
    return Boolean(await chrome.permissions.contains({ origins: [pattern] }));
  } catch {
    return false;
  }
}

/**
 * Register (or update, or remove) the content script for the catalogue's new hosts the extension may run on. Safe to
 * call often: it only changes the registration when the set of hosts changed.
 */
export async function syncDynamicContentScripts(
  catalogue: SiteCatalogue,
  manifest: chrome.runtime.Manifest | null = typeof chrome !== "undefined" ? chrome.runtime?.getManifest?.() ?? null : null,
): Promise<DynamicSiteState> {
  const wanted = uncoveredHostPatterns(catalogue, manifestContentScriptMatches(manifest));
  if (typeof chrome === "undefined" || !chrome.scripting?.registerContentScripts || !chrome.permissions?.contains) {
    return { wanted, registered: [], missing: wanted, error: "scripting_unavailable" };
  }
  const registered: string[] = [];
  const missing: string[] = [];
  for (const pattern of wanted) {
    if (await hasHostPermission(pattern)) registered.push(pattern);
    else missing.push(pattern);
  }
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [DYNAMIC_SCRIPT_ID, DYNAMIC_PAGE_HOOK_ID] });
    const current = existing.find((item) => item.id === DYNAMIC_SCRIPT_ID);
    const currentHook = existing.find((item) => item.id === DYNAMIC_PAGE_HOOK_ID);
    if (!registered.length) {
      const ids = existing.map((item) => item.id);
      if (ids.length) await chrome.scripting.unregisterContentScripts({ ids });
      return { wanted, registered, missing };
    }
    const sameHosts = (item: chrome.scripting.RegisteredContentScript | undefined): boolean => Boolean(item)
      && (item!.matches || []).length === registered.length
      && registered.every((pattern) => (item!.matches || []).includes(pattern));
    const hook: chrome.scripting.RegisteredContentScript = {
      id: DYNAMIC_PAGE_HOOK_ID,
      matches: registered,
      js: [PAGE_HOOK_FILE],
      allFrames: true,
      runAt: "document_start",
      world: "MAIN",
      persistAcrossSessions: true,
    };
    if (sameHosts(current)) {
      if (!sameHosts(currentHook)) {
        if (currentHook) await chrome.scripting.updateContentScripts([hook]);
        else await chrome.scripting.registerContentScripts([hook]);
      }
      return { wanted, registered, missing };
    }
    const script: chrome.scripting.RegisteredContentScript = {
      id: DYNAMIC_SCRIPT_ID,
      matches: registered,
      js: [CONTENT_SCRIPT_FILE],
      allFrames: true,
      runAt: "document_idle",
      persistAcrossSessions: true,
    };
    const toUpdate = [current ? script : null, currentHook ? hook : null].filter(Boolean) as chrome.scripting.RegisteredContentScript[];
    const toRegister = [current ? null : script, currentHook ? null : hook].filter(Boolean) as chrome.scripting.RegisteredContentScript[];
    if (toUpdate.length) await chrome.scripting.updateContentScripts(toUpdate);
    if (toRegister.length) await chrome.scripting.registerContentScripts(toRegister);
    return { wanted, registered, missing };
  } catch (error) {
    return { wanted, registered: [], missing: wanted, error: String(error).slice(0, 200) };
  }
}

/**
 * Ask for the hosts still missing (Options page; must run straight from the click, before any other await, or Chrome
 * refuses the prompt). Returns whether the person granted them.
 */
export async function requestMissingHostPermissions(missing: string[]): Promise<boolean> {
  if (!missing.length) return true;
  try {
    return Boolean(await chrome.permissions.request({ origins: missing }));
  } catch {
    return false;
  }
}
