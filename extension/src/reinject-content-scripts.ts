/**
 * After an update, the tabs already open on AI sites still run the old content script, which has lost its extension
 * (see instance-guard.ts). Chrome does not inject the new one until the page is loaded again, so until then nothing
 * checked the prompts there, and the old script held every Send. This injects the new content script into every open
 * tab its manifest entries (and the sites registered at run time, dynamic-sites.ts) cover; the old one then stands down.
 *
 * Only the isolated-world scripts are injected. The page-world file picker hook (world MAIN) stays from the first load:
 * it is not tied to the extension, guards against a second install, and talks to whichever content script listens.
 */

type ScriptEntry = { matches: string[]; excludeMatches: string[]; js: string[]; allFrames: boolean };

function isolatedEntries(): ScriptEntry[] {
  type ManifestEntry = { matches?: string[]; exclude_matches?: string[]; js?: string[]; all_frames?: boolean; world?: string };
  const manifest = chrome.runtime.getManifest() as unknown as { content_scripts?: ManifestEntry[] };
  return (manifest.content_scripts || [])
    .filter((entry) => entry.world !== "MAIN" && (entry.js || []).length && (entry.matches || []).length)
    .map((entry) => ({
      matches: entry.matches || [],
      excludeMatches: entry.exclude_matches || [],
      js: entry.js || [],
      allFrames: Boolean(entry.all_frames),
    }));
}

async function registeredEntries(): Promise<ScriptEntry[]> {
  try {
    const scripts = await chrome.scripting.getRegisteredContentScripts();
    return scripts
      .filter((script) => script.world !== "MAIN" && (script.js || []).length && (script.matches || []).length)
      .map((script) => ({
        matches: script.matches || [],
        excludeMatches: script.excludeMatches || [],
        js: script.js || [],
        allFrames: Boolean(script.allFrames),
      }));
  } catch {
    return [];
  }
}

/** Injects into each open tab once per script file set; returns how many tabs were given a fresh content script. */
export async function reinjectContentScriptsIntoOpenTabs(): Promise<number> {
  const entries = [...isolatedEntries(), ...(await registeredEntries())];
  const done = new Set<string>();
  let injected = 0;
  for (const entry of entries) {
    let tabs: chrome.tabs.Tab[] = [];
    try {
      tabs = await chrome.tabs.query({ url: entry.matches });
    } catch {
      continue;
    }
    let excluded: Set<number> = new Set();
    if (entry.excludeMatches.length) {
      try {
        excluded = new Set((await chrome.tabs.query({ url: entry.excludeMatches })).map((tab) => tab.id || -1));
      } catch {
        excluded = new Set();
      }
    }
    for (const tab of tabs) {
      if (!tab.id || excluded.has(tab.id) || tab.discarded) continue;
      const key = `${tab.id}:${entry.js.join(",")}`;
      if (done.has(key)) continue;
      done.add(key);
      try {
        await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: entry.allFrames }, files: entry.js });
        injected += 1;
      } catch {
        // A tab that closed, navigated to an error page or is not ours to script: it loads the new script itself.
      }
    }
  }
  return injected;
}
