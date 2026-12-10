// The AI site catalogue: for each supported AI site, where it lives (host match patterns) and how its page is read
// (composer, send button, upload, assistant reply and streaming-marker selectors). It changes far more often than the
// extension is released, so the Hawk AI server sends it as data in the policy sync (site_profiles_version,
// site_profiles; apps/api/app/services/extension_catalogue.py), and also from the public
// GET /downloads/extension-catalogue so a browser that is not signed in yet still has it.
//
// Data only: every field is checked here (type, length, count, selector syntax, host pattern shape) and a profile that
// fails falls back to the built-in profile of the same site (site-profiles.default.json, shipped in the bundle), or is
// dropped when the site has no built-in profile. A catalogue that is missing or malformed as a whole leaves the
// built-in one in use. Selectors are only ever handed to querySelector/matches/closest, inside try/catch.

import builtinCatalogue from "./site-profiles.default.json";

export type AppRiskLevel = "low" | "medium" | "high";
export type FallbackStrategy = "selectors_first" | "contenteditable_only" | "keyword_and_dom";

export type SiteProfile = {
  app_id: string;
  name: string;
  /** https match patterns ("https://chatgpt.com/*", "https://*.example.ai/*"). */
  host_patterns: string[];
  /** Host names the site answers on (from host_patterns; suffix-matched). */
  domains: string[];
  known_input_selectors: string[];
  submit_selectors: string[];
  upload_selectors: string[];
  /** Containers of one assistant reply (response inspection); the generic set is used when empty. */
  assistant_message_selectors: string[];
  /** Present while a reply is still being written (the inspector waits for it to go). */
  streaming_selectors: string[];
  /** Generic profile only: page structure that hints at a chat UI. */
  page_hint_selectors: string[];
  contenteditable_support: boolean;
  risk_level: AppRiskLevel;
  fallback_strategy: FallbackStrategy;
};

export type SiteCatalogue = {
  version: string;
  /** app_ids the administrator turned off (Deployments → AI sites): their profile is not used, the generic one is. */
  disabled: string[];
  /** "server" when a synced catalogue is in use (possibly with some sites on their built-in profile), else "builtin". */
  source: "server" | "builtin";
  profiles: SiteProfile[];
  /** app_ids whose synced profile was invalid and replaced by the built-in one (or dropped). */
  fallbacks: string[];
};

export const GENERIC_APP_ID = "generic_ai_app";
export const MAX_PROFILES = 50;
export const MAX_SELECTORS_PER_LIST = 20;
export const MAX_SELECTOR_LENGTH = 300;
export const MAX_HOST_PATTERNS = 20;
const APP_ID_PATTERN = /^[a-z0-9][a-z0-9_]{1,39}$/;
const VERSION_PATTERN = /^[A-Za-z0-9._-]{1,40}$/;
// https only, a host of at least two labels, an optional leading "*.", and the whole path ("/*") or a path prefix
// ("/chat*", "/playground/*") for an AI app that lives under one path of a larger site (huggingface.co/chat).
const HOST_PATTERN = /^https:\/\/(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\/(?:[a-z0-9._~-]{1,40}\/){0,5}(?:[a-z0-9._~-]{1,40})?\*$/;
const RISK_LEVELS: AppRiskLevel[] = ["low", "medium", "high"];
const FALLBACK_STRATEGIES: FallbackStrategy[] = ["selectors_first", "contenteditable_only", "keyword_and_dom"];
const SELECTOR_LISTS = [
  "known_input_selectors",
  "submit_selectors",
  "upload_selectors",
  "assistant_message_selectors",
  "streaming_selectors",
  "page_hint_selectors",
] as const;

let probeDocument: Document | null | undefined;

function selectorProbe(): Document | null {
  if (probeDocument !== undefined) return probeDocument;
  try {
    probeDocument = typeof document !== "undefined" && document.implementation
      ? document.implementation.createHTMLDocument("hawk-selector-probe")
      : null;
  } catch {
    probeDocument = null;
  }
  return probeDocument;
}

/**
 * A selector given as data: a short string with no markup or style syntax that, where a DOM is available, the browser
 * parses (querySelector on a detached document, so nothing on the page is touched). The service worker has no DOM: it
 * checks the shape only, and the content script checks the syntax again before it uses the catalogue.
 */
export function isValidSelector(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const selector = value.trim();
  if (!selector || selector.length > MAX_SELECTOR_LENGTH || selector !== value) return false;
  if (/[{};<\n\r\u0000]/.test(selector)) return false;
  const probe = selectorProbe();
  if (!probe) return true;
  try {
    probe.querySelector(selector);
    return true;
  } catch {
    return false;
  }
}

export function isValidHostPattern(value: unknown): value is string {
  return typeof value === "string" && value.length <= 200 && HOST_PATTERN.test(value);
}

/**
 * "https://*.example.ai/*" -> "example.ai"; "https://www.perplexity.ai/*" -> "www.perplexity.ai";
 * "https://huggingface.co/chat*" -> "huggingface.co" (the path is where the content script runs, not part of the host).
 */
export function domainOfHostPattern(pattern: string): string {
  return pattern.replace(/^https:\/\//, "").replace(/\/.*$/, "").replace(/^\*\./, "").toLowerCase();
}

function selectorList(value: unknown, required: boolean): string[] | null {
  if (value === undefined || value === null) return required ? null : [];
  if (!Array.isArray(value) || value.length > MAX_SELECTORS_PER_LIST) return null;
  if (!value.every(isValidSelector)) return null;
  return Array.from(new Set(value as string[]));
}

/** One profile as sent by the server, checked field by field; null when any field is wrong. */
export function validateSiteProfile(raw: unknown): SiteProfile | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const item = raw as Record<string, unknown>;
  const appId = item.app_id;
  if (typeof appId !== "string" || !APP_ID_PATTERN.test(appId)) return null;
  const name = item.name;
  if (typeof name !== "string" || !name.trim() || name.length > 60) return null;
  const hosts = item.host_patterns;
  if (!Array.isArray(hosts) || hosts.length > MAX_HOST_PATTERNS || !hosts.every(isValidHostPattern)) return null;
  // Every site but the generic fallback names where it lives.
  if (appId !== GENERIC_APP_ID && hosts.length === 0) return null;
  const lists: Partial<Record<(typeof SELECTOR_LISTS)[number], string[]>> = {};
  for (const key of SELECTOR_LISTS) {
    const list = selectorList(item[key], key === "known_input_selectors" || key === "submit_selectors");
    if (!list) return null;
    lists[key] = list;
  }
  if (!lists.known_input_selectors!.length) return null;
  const risk = item.risk_level ?? "medium";
  const fallback = item.fallback_strategy ?? "selectors_first";
  if (!RISK_LEVELS.includes(risk as AppRiskLevel) || !FALLBACK_STRATEGIES.includes(fallback as FallbackStrategy)) return null;
  if (item.contenteditable_support !== undefined && typeof item.contenteditable_support !== "boolean") return null;
  const hostPatterns = Array.from(new Set(hosts as string[]));
  return {
    app_id: appId,
    name: name.trim(),
    host_patterns: hostPatterns,
    domains: Array.from(new Set(hostPatterns.map(domainOfHostPattern))),
    known_input_selectors: lists.known_input_selectors!,
    submit_selectors: lists.submit_selectors!,
    upload_selectors: lists.upload_selectors!,
    assistant_message_selectors: lists.assistant_message_selectors!,
    streaming_selectors: lists.streaming_selectors!,
    page_hint_selectors: lists.page_hint_selectors!,
    contenteditable_support: item.contenteditable_support !== false,
    risk_level: risk as AppRiskLevel,
    fallback_strategy: fallback as FallbackStrategy,
  };
}

function loadBuiltin(): SiteCatalogue {
  const profiles = (builtinCatalogue.profiles as unknown[])
    .map((item) => validateSiteProfile(item))
    .filter((item): item is SiteProfile => item !== null);
  return { version: String(builtinCatalogue.version), source: "builtin", disabled: [], profiles, fallbacks: [] };
}

const BUILTIN = loadBuiltin();

export function builtinSiteCatalogue(): SiteCatalogue {
  return { ...BUILTIN, disabled: [], profiles: [...BUILTIN.profiles], fallbacks: [] };
}

export const BUILTIN_SITE_PROFILES_VERSION = BUILTIN.version;

/** The app_ids the server says are turned off (never the generic profile), checked as data. */
function disabledIds(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return Array.from(new Set(value.slice(0, MAX_PROFILES)
    .filter((item): item is string => typeof item === "string" && APP_ID_PATTERN.test(item) && item !== GENERIC_APP_ID)));
}

/**
 * The catalogue to use from what the server sent ({site_profiles_version, site_profiles, site_profiles_disabled}):
 * synced profiles replace the built-in profile of the same site; an invalid one keeps the built-in profile (or is
 * dropped for a site the extension does not know); built-in sites the server does not mention stay; a site the
 * administrator turned off is left out, so its pages fall back to the generic profile (the content script still runs
 * where the manifest puts it). Anything malformed as a whole gives the built-in.
 */
export function resolveSiteCatalogue(raw: unknown): SiteCatalogue {
  const builtin = builtinSiteCatalogue();
  if (!raw || typeof raw !== "object") return builtin;
  const data = raw as Record<string, unknown>;
  const version = data.site_profiles_version;
  const profiles = data.site_profiles;
  if (typeof version !== "string" || !VERSION_PATTERN.test(version) || !Array.isArray(profiles) || !profiles.length) {
    return builtin;
  }
  const byId = new Map<string, SiteProfile>(builtin.profiles.map((profile) => [profile.app_id, profile]));
  const builtinIds = new Set(byId.keys());
  const fallbacks: string[] = [];
  const order: string[] = [];
  for (const item of profiles.slice(0, MAX_PROFILES)) {
    const valid = validateSiteProfile(item);
    const appId = item && typeof item === "object" ? String((item as Record<string, unknown>).app_id || "").slice(0, 40) : "";
    if (valid) {
      byId.set(valid.app_id, valid);
      if (!order.includes(valid.app_id)) order.push(valid.app_id);
    } else if (appId) {
      fallbacks.push(appId);
      if (builtinIds.has(appId) && !order.includes(appId)) order.push(appId);
    }
  }
  if (profiles.length > MAX_PROFILES) fallbacks.push("__truncated__");
  // Synced order first, then the built-in sites the server did not mention; the generic profile always last.
  for (const profile of builtin.profiles) if (!order.includes(profile.app_id)) order.push(profile.app_id);
  const disabled = disabledIds(data.site_profiles_disabled);
  const ordered = order
    .filter((id) => id !== GENERIC_APP_ID && byId.has(id) && !disabled.includes(id))
    .map((id) => byId.get(id)!);
  ordered.push(byId.get(GENERIC_APP_ID) || builtin.profiles.find((profile) => profile.app_id === GENERIC_APP_ID)!);
  return { version, source: "server", disabled, profiles: ordered, fallbacks };
}

// ---- The catalogue in use in this context (content script, service worker) --------------------------------------------

let active: SiteCatalogue = builtinSiteCatalogue();

export function activeSiteCatalogue(): SiteCatalogue {
  return active;
}

/** Use what the server sent (validated here, with the DOM check where there is a DOM). Returns the catalogue now in use. */
export function applySiteCatalogue(raw: unknown): SiteCatalogue {
  active = resolveSiteCatalogue(raw);
  return active;
}

export function resetSiteCatalogueForTests(): void {
  active = builtinSiteCatalogue();
  probeDocument = undefined;
}

export function genericSiteProfile(catalogue: SiteCatalogue = active): SiteProfile {
  return catalogue.profiles.find((profile) => profile.app_id === GENERIC_APP_ID)
    || BUILTIN.profiles.find((profile) => profile.app_id === GENERIC_APP_ID)!;
}

function hostMatches(host: string, domain: string): boolean {
  const h = String(host || "").trim().toLowerCase().replace(/^www\./, "");
  const d = String(domain || "").trim().toLowerCase().replace(/^www\./, "");
  return Boolean(h && d) && (h === d || h.endsWith(`.${d}`));
}

/** A host of one of the catalogue's AI sites (the generic profile names none). */
export function isCatalogueAiHost(host: string, catalogue: SiteCatalogue = active): boolean {
  return catalogue.profiles.some((profile) => profile.domains.some((domain) => hostMatches(host, domain)));
}

/** Every https host pattern of the catalogue's sites. */
export function catalogueHostPatterns(catalogue: SiteCatalogue = active): string[] {
  return Array.from(new Set(catalogue.profiles.flatMap((profile) => profile.host_patterns)));
}

/** Every host name of the catalogue's sites (for discovery: a catalogue site is an AI site). */
export function catalogueDomains(catalogue: SiteCatalogue = active): string[] {
  return Array.from(new Set(catalogue.profiles.flatMap((profile) => profile.domains)));
}
