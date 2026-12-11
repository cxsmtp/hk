/**
 * Chrome checks a force-installed extension's update feed every few hours. Policy sync runs every few minutes and says
 * which version this server's feed offers (extension_version); when that is newer than the one running, the extension
 * asks Chrome to check now (chrome.runtime.requestUpdateCheck). Chrome downloads it, onUpdateAvailable reloads the
 * extension, and the open AI tabs get the new content script (service-worker.ts). A security fix released on the
 * server reaches the browsers in minutes. At most one request an hour: Chrome throttles them itself as well.
 */

export const LAST_UPDATE_REQUEST_KEY = "hawkLastUpdateCheckRequestAt";
export const UPDATE_REQUEST_INTERVAL_MS = 60 * 60 * 1000;

const VERSION = /^\d{1,5}(\.\d{1,5}){0,3}$/;

export function isNewerVersion(offered: string, installed: string): boolean {
  if (!VERSION.test(offered) || !VERSION.test(installed)) return false;
  const a = offered.split(".").map(Number);
  const b = installed.split(".").map(Number);
  for (let i = 0; i < 4; i += 1) {
    const left = a[i] ?? 0;
    const right = b[i] ?? 0;
    if (left !== right) return left > right;
  }
  return false;
}

export type UpdateNudgeResult = "none" | "current" | "throttled" | "requested" | "failed";

export async function maybeRequestExtensionUpdate(offered: unknown, now: number = Date.now()): Promise<UpdateNudgeResult> {
  const version = String(offered ?? "").trim();
  if (!version) return "none";
  let installed = "";
  try {
    installed = chrome.runtime.getManifest().version;
  } catch {
    return "none";
  }
  if (!isNewerVersion(version, installed)) return "current";
  try {
    const stored = await chrome.storage.local.get(LAST_UPDATE_REQUEST_KEY);
    const last = Number(stored?.[LAST_UPDATE_REQUEST_KEY] || 0);
    if (last && now - last < UPDATE_REQUEST_INTERVAL_MS && last <= now) return "throttled";
    await chrome.storage.local.set({ [LAST_UPDATE_REQUEST_KEY]: now });
    await chrome.runtime.requestUpdateCheck();
    return "requested";
  } catch {
    return "failed";
  }
}
