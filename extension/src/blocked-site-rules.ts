/**
 * Declarative Net Request rules for the AI sites a company policy blocks, and the Hawk AI page shown in their place.
 *
 * Each blocked domain gets two rules in the managed id range:
 *  - main_frame: `block`. A `redirect` to an extension page is applied only when Chrome grants the extension host
 *    access to the site; without it Chrome drops the redirect and lets the request through, even when a
 *    lower-priority `block` rule matches as well (verified in Chromium). The extension holds no host access to
 *    arbitrary AI sites, so `block` keeps the site blocked and the service worker then moves the tab to the
 *    Hawk AI blocked page (see blockedPageUrl / blockedHostForUrl).
 *  - sub_frame: `block`, so a blocked AI site embedded in another page does not load either.
 */

export const MANAGED_RULE_ID_BASE = 10000;
/** Ids of the managed range, cleared on every sync so no stale rule survives. Two rules per domain. */
export const MANAGED_RULE_ID_COUNT = 2000;
export const MAX_BLOCKED_DOMAINS = MANAGED_RULE_ID_COUNT / 2;
export const BLOCKED_PAGE_PATH = "blocked.html";

type Rule = chrome.declarativeNetRequest.Rule;

// String values of chrome.declarativeNetRequest.RuleActionType / ResourceType, so the builder runs outside Chrome.
const BLOCK = "block" as chrome.declarativeNetRequest.RuleActionType;
const MAIN_FRAME = "main_frame" as chrome.declarativeNetRequest.ResourceType;
const SUB_FRAME = "sub_frame" as chrome.declarativeNetRequest.ResourceType;

const DOMAIN_PATTERN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*$/;

/** A bare host name (lower case, no scheme, port, path or wildcard), or "" when the value is not one. */
export function cleanDomain(value: unknown): string {
  const text = String(value ?? "").trim().toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
  return DOMAIN_PATTERN.test(text) ? text : "";
}

export function managedRuleIds(): number[] {
  return Array.from({ length: MANAGED_RULE_ID_COUNT }, (_value, idx) => MANAGED_RULE_ID_BASE + idx);
}

export function buildBlockedSiteRules(domains: string[]): Rule[] {
  const unique = Array.from(new Set(domains.map(cleanDomain).filter(Boolean))).slice(0, MAX_BLOCKED_DOMAINS);
  return unique.flatMap((domain, index) => {
    const urlFilter = `||${domain}^`;
    return [
      {
        id: MANAGED_RULE_ID_BASE + index * 2,
        priority: 1,
        action: { type: BLOCK },
        condition: { urlFilter, resourceTypes: [MAIN_FRAME] },
      },
      {
        id: MANAGED_RULE_ID_BASE + index * 2 + 1,
        priority: 1,
        action: { type: BLOCK },
        condition: { urlFilter, resourceTypes: [SUB_FRAME] },
      },
    ];
  });
}

/** The domains whose main-frame navigations the installed rules block (only Hawk AI's managed rules count). */
export function blockedDomainsFromRules(rules: Rule[]): string[] {
  const domains: string[] = [];
  for (const rule of rules || []) {
    if (rule.id < MANAGED_RULE_ID_BASE || rule.id >= MANAGED_RULE_ID_BASE + MANAGED_RULE_ID_COUNT) continue;
    if (String(rule.action?.type) !== "block") continue;
    if (!(rule.condition?.resourceTypes || []).map(String).includes("main_frame")) continue;
    const match = /^\|\|([^^]+)\^$/.exec(String(rule.condition?.urlFilter || ""));
    const domain = cleanDomain(match?.[1]);
    if (domain && !domains.includes(domain)) domains.push(domain);
  }
  return domains;
}

/** The host of an http(s) URL when it falls under a blocked domain (www. dropped), or "" when it is not blocked. */
export function blockedHostForUrl(url: string | undefined, blockedDomains: string[]): string {
  let host = "";
  try {
    const parsed = new URL(String(url || ""));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    host = cleanDomain(parsed.hostname);
  } catch {
    return "";
  }
  if (!host) return "";
  return blockedDomains.some((domain) => host === domain || host.endsWith(`.${domain}`)) ? host : "";
}

/** Path of the Hawk AI blocked page for a domain, relative to the extension root (no leading slash). */
export function blockedPageUrl(domain: string): string {
  const clean = cleanDomain(domain);
  return clean ? `${BLOCKED_PAGE_PATH}?domain=${encodeURIComponent(clean)}` : BLOCKED_PAGE_PATH;
}
