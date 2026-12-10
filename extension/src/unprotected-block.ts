import { BLOCKED_PAGE_PATH, cleanDomain } from "./blocked-site-rules";

/**
 * Managed option `block_ai_sites_when_unprotected` (managed_schema.json). When an administrator turns it on, a known
 * AI site is replaced by the Hawk AI page until protection is active in this browser (signed in or enrolled, with a
 * policy loaded). Off by default: without it, an unprotected browser only shows the "protection is not active" banner.
 */

export const UNPROTECTED_REASON = "unprotected";
export const UNPROTECTED_BLOCK_TITLE = "Hawk AI protection isn't active on this browser yet";
export const UNPROTECTED_BLOCK_MESSAGE = "Hawk AI protection isn't active on this browser yet — sign in or contact IT.";

export function unprotectedBlockedPageUrl(domain: string): string {
  const params = new URLSearchParams({ reason: UNPROTECTED_REASON });
  const clean = cleanDomain(domain);
  if (clean) params.set("domain", clean);
  return `${BLOCKED_PAGE_PATH}?${params.toString()}`;
}

export function isUnprotectedBlockSearch(search: string): boolean {
  try {
    return new URLSearchParams(search).get("reason") === UNPROTECTED_REASON;
  } catch {
    return false;
  }
}

/**
 * Whether a tab that reported "protection not active" is moved to the block page: only with the managed option on,
 * only for the top frame of a known AI site, and only for an http(s) page (never the extension's own pages).
 */
export function shouldBlockUnprotectedTab(input: {
  enabled: boolean;
  active: boolean;
  aiSite: boolean;
  frameId: number | undefined;
  tabId: number | undefined;
  tabUrl: string | undefined;
}): boolean {
  if (!input.enabled || input.active || !input.aiSite) return false;
  if (input.frameId !== 0 || typeof input.tabId !== "number" || input.tabId < 0) return false;
  const url = String(input.tabUrl || "");
  return url.startsWith("https://") || url.startsWith("http://");
}
