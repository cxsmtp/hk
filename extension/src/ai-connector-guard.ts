// AI connector connections: an employee connecting a company data source (Google Drive, Gmail, OneDrive / SharePoint,
// Outlook, GitHub, Slack, Dropbox, Box, Notion, ...) to an AI assistant (ChatGPT, Claude, Gemini, Copilot, ...).
//
// The connection is an OAuth consent on the data source's identity provider, asked for by the AI vendor: once given, the
// vendor reads the data from its own servers, where nothing in the browser can see it. So the extension acts at the
// consent page, with data from the connector catalogue (catalogue/connector-catalogue.ts):
//
//  - matchConnectorConsent: the URL is an authorize URL of a catalogued provider, its redirect_uri host (or client_id)
//    belongs to an AI app, and it is for a data source (Google and Microsoft: the scope must ask for one, so a plain
//    "Sign in with Google / Microsoft" never matches). A consent whose redirect_uri is not catalogued is attributed to an
//    AI app only when that app's "connect" UI was used in the opening tab just before (the content script's signal).
//  - connectorDecision: the tenant's policy (ai_connector_policy in the policy sync): the AI app's rule for the data
//    source, else the data source's, else the default (warn).
//  - buildConnectorRules: Declarative Net Request `block` rules (regexFilter on the authorize paths, the AI app's
//    redirect_uri / client_id and, for Google and Microsoft, the data scope) for every pair the policy warns on or
//    blocks. `block` needs no host permission; the service worker then shows Hawk AI's page in the tab (blocked, or a
//    warning with Continue / Cancel; Continue adds a short-lived session `allow` rule for that tab only).
//  - sanitizeConsentUrl: what telemetry may carry of the consent URL: no query values (no code, state, nonce, hint).

import {
  BUILTIN_CONNECTOR_CATALOGUE,
  type ConnectorAiApp,
  type ConnectorCatalogue,
  type ConnectorProvider,
  DATA_SOURCES,
} from "./catalogue/connector-catalogue";

export type ConnectorAction = "allow" | "warn" | "block";

export type AiConnectorPolicy = {
  enabled: boolean;
  default_action: ConnectorAction;
  source_actions: Record<string, ConnectorAction>;
  app_actions: Record<string, Record<string, ConnectorAction>>;
};

export type ConnectorMatchedBy = "redirect_uri" | "client_id" | "connector_ui";

export type ConnectorMatch = {
  provider: ConnectorProvider;
  /** The data source the decision is for (the strictest of `sources` once a policy is applied). */
  source: string;
  sources: string[];
  app: ConnectorAiApp;
  matchedBy: ConnectorMatchedBy;
  /** The redirect_uri's host (never its path or query). */
  redirectHost: string;
};

const ACTIONS: ConnectorAction[] = ["allow", "warn", "block"];
const ACTION_RANK: Record<ConnectorAction, number> = { allow: 0, warn: 1, block: 2 };
/** Query parameters of a sign-in page that carry the authorize URL it continues to (Google's account chooser). */
const NESTED_URL_KEYS = ["continue", "return_to", "next", "followup"];
const REDIRECT_KEYS = ["redirect_uri", "redirect_url"];

export const DEFAULT_AI_CONNECTOR_POLICY: AiConnectorPolicy = {
  enabled: true,
  default_action: "warn",
  source_actions: {},
  app_actions: {},
};

function action(value: unknown): ConnectorAction | null {
  const text = String(value ?? "").trim().toLowerCase();
  return (ACTIONS as string[]).includes(text) ? (text as ConnectorAction) : null;
}

function sourceActions(value: unknown): Record<string, ConnectorAction> {
  const out: Record<string, ConnectorAction> = {};
  if (!value || typeof value !== "object" || Array.isArray(value)) return out;
  for (const [source, raw] of Object.entries(value as Record<string, unknown>)) {
    const parsed = action(raw);
    if (parsed && source in DATA_SOURCES) out[source] = parsed;
  }
  return out;
}

/** The synced policy, checked (an absent or malformed one is the default: on, warn for every data source). */
export function normalizeAiConnectorPolicy(value: unknown): AiConnectorPolicy {
  if (!value || typeof value !== "object" || Array.isArray(value)) return { ...DEFAULT_AI_CONNECTOR_POLICY };
  const raw = value as Record<string, unknown>;
  const apps: Record<string, Record<string, ConnectorAction>> = {};
  if (raw.app_actions && typeof raw.app_actions === "object" && !Array.isArray(raw.app_actions)) {
    for (const [app, actions] of Object.entries(raw.app_actions as Record<string, unknown>)) {
      if (!/^[a-z0-9][a-z0-9_]{1,39}$/.test(app)) continue;
      const cleaned = sourceActions(actions);
      if (Object.keys(cleaned).length) apps[app] = cleaned;
    }
  }
  return {
    enabled: raw.enabled === undefined ? true : Boolean(raw.enabled),
    default_action: action(raw.default_action) || "warn",
    source_actions: sourceActions(raw.source_actions),
    app_actions: apps,
  };
}

export function connectorDecision(policy: AiConnectorPolicy | undefined, source: string, appId: string): ConnectorAction {
  const value = policy || DEFAULT_AI_CONNECTOR_POLICY;
  if (!value.enabled) return "allow";
  return value.app_actions[appId]?.[source] || value.source_actions[source] || value.default_action || "warn";
}

/** The strictest decision over the data sources of one consent, and the data source it comes from. */
export function decideMatch(policy: AiConnectorPolicy | undefined, match: ConnectorMatch): { decision: ConnectorAction; source: string } {
  let best = { decision: "allow" as ConnectorAction, source: match.sources[0] || match.source };
  for (const source of match.sources) {
    const decision = connectorDecision(policy, source, match.app.id);
    if (ACTION_RANK[decision] > ACTION_RANK[best.decision]) best = { decision, source };
  }
  return best;
}

// ---- URL matching ---------------------------------------------------------------------------------------------------

export function hostMatches(host: string, patterns: string[]): boolean {
  const clean = host.toLowerCase().replace(/\.$/, "");
  return patterns.some((pattern) => {
    if (pattern.startsWith("*.")) {
      const base = pattern.slice(2);
      return clean === base || clean.endsWith(`.${base}`);
    }
    return clean === pattern;
  });
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
}

function pathPatternRegex(pattern: string): string {
  return escapeRegex(pattern).replace(/\\\*/g, "[^/?#]+");
}

export function pathMatches(path: string, patterns: string[]): boolean {
  return patterns.some((pattern) => new RegExp(`^${pathPatternRegex(pattern)}(?:/|$)`, "i").test(path));
}

function parseHttps(value: string): URL | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

/** The provider whose authorize page this is, and the URL carrying the authorize parameters (maybe a nested one). */
function authorizeUrl(url: URL, catalogue: ConnectorCatalogue, depth = 0): { provider: ConnectorProvider; url: URL } | null {
  const provider = catalogue.providers.find((item) => hostMatches(url.hostname, item.hosts));
  if (!provider) return null;
  if (pathMatches(url.pathname, provider.authorize_paths)) return { provider, url };
  if (depth >= 2) return null;
  for (const key of NESTED_URL_KEYS) {
    const nested = parseHttps(url.searchParams.get(key) || "");
    if (!nested) continue;
    const found = authorizeUrl(nested, catalogue, depth + 1);
    if (found) return found;
  }
  return null;
}

function param(url: URL, keys: string[]): string {
  for (const key of keys) {
    const value = url.searchParams.get(key);
    if (value) return value;
  }
  return "";
}

function sourcesFor(provider: ConnectorProvider, scope: string): string[] {
  if (provider.source) return [provider.source];
  const text = scope.toLowerCase();
  return (provider.scope_sources || [])
    .filter((item) => item.markers.some((marker) => text.includes(marker)))
    .map((item) => item.source);
}

export type MatchOptions = {
  /** The AI app whose connector UI was used in the opening tab just before (content-script signal). */
  uiSignalAppId?: string;
};

export function matchConnectorConsent(
  rawUrl: string | undefined,
  catalogue: ConnectorCatalogue = BUILTIN_CONNECTOR_CATALOGUE,
  options: MatchOptions = {},
): ConnectorMatch | null {
  const url = parseHttps(String(rawUrl || ""));
  if (!url) return null;
  const found = authorizeUrl(url, catalogue);
  if (!found) return null;
  const { provider } = found;
  const sources = sourcesFor(provider, param(found.url, ["scope"]));
  if (!sources.length) return null; // a sign-in, not a data connection
  const redirect = parseHttps(param(found.url, REDIRECT_KEYS)) || (() => {
    try {
      return new URL(param(found.url, REDIRECT_KEYS));
    } catch {
      return null;
    }
  })();
  const redirectHost = redirect && /^https?:$/.test(redirect.protocol) ? redirect.hostname.toLowerCase() : "";
  const clientId = param(found.url, ["client_id"]);
  let app: ConnectorAiApp | undefined;
  let matchedBy: ConnectorMatchedBy = "redirect_uri";
  if (redirectHost) app = catalogue.ai_apps.find((item) => hostMatches(redirectHost, item.redirect_hosts));
  if (!app && clientId) {
    app = catalogue.ai_apps.find((item) => item.client_ids.includes(clientId));
    matchedBy = "client_id";
  }
  if (!app && options.uiSignalAppId) {
    app = catalogue.ai_apps.find((item) => item.id === options.uiSignalAppId);
    matchedBy = "connector_ui";
  }
  if (!app) return null; // another app's OAuth (not an AI assistant in the catalogue)
  return { provider, source: sources[0], sources, app, matchedBy, redirectHost };
}

/** scheme://host/path?key1=&key2= : the consent URL without its query values or fragment, for telemetry. */
export function sanitizeConsentUrl(rawUrl: string | undefined): string {
  let url: URL;
  try {
    url = new URL(String(rawUrl || ""));
  } catch {
    return "";
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return "";
  const keys: string[] = [];
  for (const key of url.searchParams.keys()) {
    if (/^[A-Za-z0-9_.[\]-]{1,40}$/.test(key) && !keys.includes(key)) keys.push(key);
  }
  const base = `${url.protocol}//${url.hostname}${url.pathname}`;
  return keys.length ? `${base}?${keys.slice(0, 30).map((key) => `${key}=`).join("&")}` : base;
}

// ---- Declarative Net Request rules -------------------------------------------------------------------------------

type Rule = chrome.declarativeNetRequest.Rule;

/** Dynamic rules: the consents the policy warns on or blocks (after the blocked-site range, 10000-11999). */
export const CONNECTOR_RULE_ID_BASE = 12000;
export const CONNECTOR_RULE_ID_COUNT = 900;
/** Session rules: Continue on the warning lets one tab through for a few minutes. */
export const CONNECTOR_ALLOW_RULE_ID_BASE = 12900;
export const CONNECTOR_ALLOW_RULE_ID_COUNT = 100;
export const CONNECTOR_ALLOW_MINUTES = 3;

const BLOCK = "block" as chrome.declarativeNetRequest.RuleActionType;
const ALLOW = "allow" as chrome.declarativeNetRequest.RuleActionType;
const MAIN_FRAME = "main_frame" as chrome.declarativeNetRequest.ResourceType;

export function connectorRuleIds(): number[] {
  return Array.from({ length: CONNECTOR_RULE_ID_COUNT }, (_value, idx) => CONNECTOR_RULE_ID_BASE + idx);
}

function hostAlternation(hosts: string[]): string {
  return hosts
    .map((host) => (host.startsWith("*.") ? `(?:[a-z0-9-]+\\.)*${escapeRegex(host.slice(2))}` : escapeRegex(host)))
    .join("|");
}

function requestDomains(hosts: string[]): string[] {
  return Array.from(new Set(hosts.map((host) => host.replace(/^\*\./, ""))));
}

/**
 * The query conditions naming the AI app: its redirect_uri host (plain or percent-encoded https://) or one of its client
 * ids. The redirect host must be followed by a path, port or query (never by "&": an OAuth callback has a path), so a
 * look-alike host (chatgpt.com.evil.example) does not match.
 */
function appKeyRegexes(app: ConnectorAiApp): string[] {
  return [
    // As browsers and OAuth libraries send it: percent-encoded (https%3A%2F%2Fhost%2F...).
    ...app.redirect_hosts.map((host) => `redirect_uri=https%3A%2F%2F${hostAlternation([host])}%2F`),
    ...app.client_ids.map((clientId) => `client_id=${escapeRegex(clientId)}(?:&|$)`),
  ];
}

/**
 * A scope marker as it appears in a query string: "/" percent-encoded, and each word's first letter in either case
 * (Microsoft writes Files.Read.All, Google auth/drive; RE2's case folding would not fit in the 2 KB budget).
 */
export function scopeMarkerRegex(marker: string): string {
  return marker
    .split(/([./])/)
    .map((part) => {
      if (part === ".") return "\\.";
      if (part === "/") return "%2F";
      const escaped = escapeRegex(part);
      const first = escaped.charAt(0);
      return /[a-z]/.test(first) ? `[${first}${first.toUpperCase()}]${escaped.slice(1)}` : escaped;
    })
    .join("");
}

function scopeRegex(marker: string): string {
  return `scope=[^&]*${scopeMarkerRegex(marker)}`;
}

/**
 * The regexFilters for one AI app and data source. Chrome compiles each with RE2 within 2 KB of memory, which leaves room
 * for very little: so one regex per redirect host (or client id), per scope marker and per order of redirect_uri and
 * scope; no lookaround; case-sensitive except the scope marker; the provider's hosts left to the rule's requestDomains.
 * (The authorize path is checked by matchConnectorConsent, which moves the tab; these rules only stop the request, on
 * the provider's hosts, for an AI app's data consent.)
 */
export function connectorRuleRegexes(app: ConnectorAiApp, markers?: string[]): string[] {
  const keys = appKeyRegexes(app);
  if (!markers) return keys;
  return keys.flatMap((key) => markers.flatMap((marker) => {
    const scope = scopeRegex(marker);
    return [`${key}.*${scope}`, `${scope}.*${key}`];
  }));
}

/** Block rules for every provider, AI app and data source the policy warns on or blocks. */
export function buildConnectorRules(
  policy: AiConnectorPolicy | undefined,
  catalogue: ConnectorCatalogue = BUILTIN_CONNECTOR_CATALOGUE,
): Rule[] {
  const rules: Rule[] = [];
  const add = (provider: ConnectorProvider, regexFilters: string[]) => {
    for (const regexFilter of regexFilters) {
      if (rules.length >= CONNECTOR_RULE_ID_COUNT) return;
      rules.push({
        id: CONNECTOR_RULE_ID_BASE + rules.length,
        priority: 2,
        action: { type: BLOCK },
        condition: {
          regexFilter,
          isUrlFilterCaseSensitive: true,
          requestDomains: requestDomains(provider.hosts),
          resourceTypes: [MAIN_FRAME],
        },
      });
    }
  };
  if (policy && !policy.enabled) return rules;
  for (const provider of catalogue.providers) {
    for (const app of catalogue.ai_apps) {
      if (provider.source) {
        if (connectorDecision(policy, provider.source, app.id) !== "allow") add(provider, connectorRuleRegexes(app));
        continue;
      }
      for (const scoped of provider.scope_sources || []) {
        if (connectorDecision(policy, scoped.source, app.id) !== "allow") add(provider, connectorRuleRegexes(app, scoped.markers));
      }
    }
  }
  return rules;
}

/** A session rule letting one tab through to one provider's consent pages after Continue on the warning. */
export function continueAllowRule(id: number, tabId: number, provider: ConnectorProvider): Rule {
  return {
    id,
    priority: 100,
    action: { type: ALLOW },
    condition: { tabIds: [tabId], requestDomains: requestDomains(provider.hosts), resourceTypes: [MAIN_FRAME] },
  };
}

/**
 * Install the connector rules for the synced policy (a separate update from the blocked-site rules, so a rule Chrome
 * refuses never takes the site blocks with it). Rules whose regex Chrome does not support are left out.
 */
export async function installConnectorRules(policy: AiConnectorPolicy | undefined, catalogue: ConnectorCatalogue): Promise<{ installed: number; skipped: number }> {
  if (typeof chrome === "undefined" || !chrome.declarativeNetRequest?.updateDynamicRules) return { installed: 0, skipped: 0 };
  const wanted = buildConnectorRules(policy, catalogue);
  const supported: Rule[] = [];
  let skipped = 0;
  for (const rule of wanted) {
    const regex = String(rule.condition.regexFilter || "");
    let ok = true;
    if (chrome.declarativeNetRequest.isRegexSupported) {
      try {
        const result = await chrome.declarativeNetRequest.isRegexSupported({ regex, isCaseSensitive: true });
        ok = Boolean(result?.isSupported);
      } catch {
        ok = true;
      }
    }
    if (ok) supported.push({ ...rule, id: CONNECTOR_RULE_ID_BASE + supported.length });
    else skipped += 1;
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: connectorRuleIds(), addRules: supported });
  return { installed: supported.length, skipped };
}

// ---- Hawk AI's page ------------------------------------------------------------------------------------------------

export const CONNECTOR_REASON = "ai_connector";

export function connectorPageUrl(input: { source: string; appId: string; mode: "block" | "warn"; token?: string }): string {
  const params = new URLSearchParams({ reason: CONNECTOR_REASON, source: input.source, app: input.appId });
  if (input.mode === "warn") {
    params.set("mode", "warn");
    if (input.token) params.set("token", input.token);
  }
  return `blocked.html?${params.toString()}`;
}
