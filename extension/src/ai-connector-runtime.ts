// The service worker's part of the AI connector guard (ai-connector-guard.ts holds the matching, the policy and the rule
// builder): it watches tab URLs (the "tabs" permission shows them; no host permission is needed), shows Hawk AI's page in
// place of a consent the policy blocks or warns on, handles Continue / Cancel on the warning, keeps the content script's
// "connect UI used" signals, and reports `ai_connector_connect_attempt` telemetry (never a query value of the URL).

import {
  CONNECTOR_ALLOW_MINUTES,
  CONNECTOR_ALLOW_RULE_ID_BASE,
  CONNECTOR_ALLOW_RULE_ID_COUNT,
  connectorPageUrl,
  continueAllowRule,
  decideMatch,
  matchConnectorConsent,
  normalizeAiConnectorPolicy,
  sanitizeConsentUrl,
  type ConnectorMatch,
} from "./ai-connector-guard";
import { resolveConnectorCatalogue } from "./catalogue/connector-catalogue";
import { getCachedCatalogue, getCachedPolicy } from "./policy-sync";
import { enqueueTelemetryEvent } from "./telemetry";

export type ConnectorDecisionReported = "allow" | "warn" | "warn_continued" | "warn_cancelled" | "block";

type PendingWarning = {
  tabId: number;
  url: string;
  providerId: string;
  source: string;
  appId: string;
  matchedBy: string;
  redirectHost: string;
  createdAt: number;
};

type ContinueAllowance = { ruleId: number; providerId: string; until: number };

type SessionState = {
  warnings: Record<string, PendingWarning>;
  allowances: Record<string, ContinueAllowance>;
};

const STATE_KEY = "aiConnectorState";
const WARNING_TTL_MS = 10 * 60 * 1000;
const UI_SIGNAL_TTL_MS = 2 * 60 * 1000;
const TELEMETRY_DEDUPE_MS = 20_000;
const BLOCKED_PAGE = "blocked.html";

const uiSignals = new Map<number, { appId: string; at: number }>();
const recentReports = new Map<string, number>();
let memoryState: SessionState = { warnings: {}, allowances: {} };

function sessionStore(): chrome.storage.StorageArea | null {
  try {
    return chrome.storage?.session || null;
  } catch {
    return null;
  }
}

async function loadState(): Promise<SessionState> {
  const store = sessionStore();
  if (!store) return memoryState;
  try {
    const stored = await store.get([STATE_KEY]);
    const value = stored?.[STATE_KEY];
    if (value && typeof value === "object") {
      memoryState = {
        warnings: { ...((value as SessionState).warnings || {}) },
        allowances: { ...((value as SessionState).allowances || {}) },
      };
    }
  } catch {
    // Memory only.
  }
  return memoryState;
}

async function saveState(state: SessionState): Promise<void> {
  memoryState = state;
  const store = sessionStore();
  if (!store) return;
  try {
    await store.set({ [STATE_KEY]: state });
  } catch {
    // Memory only.
  }
}

function randomToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Drop expired warnings and allowances, and the session rules of expired allowances. */
async function prune(state: SessionState, now = Date.now()): Promise<SessionState> {
  const expiredRuleIds: number[] = [];
  for (const [token, warning] of Object.entries(state.warnings)) {
    if (now - warning.createdAt > WARNING_TTL_MS) delete state.warnings[token];
  }
  for (const [tabId, allowance] of Object.entries(state.allowances)) {
    if (allowance.until <= now) {
      expiredRuleIds.push(allowance.ruleId);
      delete state.allowances[tabId];
    }
  }
  try {
    const sessionRules = await chrome.declarativeNetRequest.getSessionRules();
    const live = new Set(Object.values(state.allowances).map((item) => item.ruleId));
    for (const rule of sessionRules) {
      const inRange = rule.id >= CONNECTOR_ALLOW_RULE_ID_BASE && rule.id < CONNECTOR_ALLOW_RULE_ID_BASE + CONNECTOR_ALLOW_RULE_ID_COUNT;
      if (inRange && !live.has(rule.id)) expiredRuleIds.push(rule.id);
    }
    if (expiredRuleIds.length) {
      await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: Array.from(new Set(expiredRuleIds)) });
    }
  } catch {
    // Session rules unavailable: nothing to remove.
  }
  return state;
}

function shouldReport(key: string, now = Date.now()): boolean {
  const last = recentReports.get(key) || 0;
  if (now - last < TELEMETRY_DEDUPE_MS) return false;
  recentReports.set(key, now);
  if (recentReports.size > 200) {
    for (const [entry, at] of recentReports) if (now - at > TELEMETRY_DEDUPE_MS) recentReports.delete(entry);
  }
  return true;
}

export async function reportConnectAttempt(input: {
  url: string;
  appId: string;
  appDomain: string;
  providerId: string;
  source: string;
  decision: ConnectorDecisionReported;
  matchedBy: string;
  redirectHost: string;
  tabId?: number;
}): Promise<void> {
  const url = sanitizeConsentUrl(input.url);
  if (!shouldReport(`${input.tabId ?? ""}|${url}|${input.decision}`)) return;
  await enqueueTelemetryEvent({
    event_type: "ai_connector_connect_attempt",
    domain: input.appDomain,
    url,
    action_taken: `${input.decision}:ai_connector`,
    input_signal_types: [`ai_connector:${input.source}`, `matched_by:${input.matchedBy}`],
    connector_source: input.source,
    connector_ai_app: input.appId,
    connector_provider: input.providerId,
    connector_decision: input.decision,
    connector_matched_by: input.matchedBy,
    connector_redirect_host: input.redirectHost,
    severity: input.decision === "allow" || input.decision === "warn_continued" ? "high" : "med",
  });
}

function appDomain(match: ConnectorMatch): string {
  return match.app.site_hosts[0] || match.redirectHost || match.provider.hosts[0].replace(/^\*\./, "");
}

/**
 * A tab went to a URL: when it is an AI connector consent the policy warns on or blocks, show Hawk AI's page instead
 * (the declarativeNetRequest rule has already stopped the request; this also covers a consent no rule caught).
 */
export async function handleConnectorNavigation(tabId: number, tab: chrome.tabs.Tab, url: string): Promise<void> {
  if (!url.startsWith("https://")) return;
  const policy = await getCachedPolicy().catch(() => null);
  if (!policy) return; // not signed in: no tenant policy, nothing to enforce or report
  const catalogue = resolveConnectorCatalogue(await getCachedCatalogue().catch(() => null));
  const now = Date.now();
  const opener = typeof tab.openerTabId === "number" ? uiSignals.get(tab.openerTabId) : undefined;
  const own = uiSignals.get(tabId);
  const signal = [opener, own].find((item) => item && now - item.at <= UI_SIGNAL_TTL_MS);
  const match = matchConnectorConsent(url, catalogue, { uiSignalAppId: signal?.appId });
  if (!match) return;
  const connectorPolicy = normalizeAiConnectorPolicy((policy as { ai_connector_policy?: unknown }).ai_connector_policy);
  const { decision, source } = decideMatch(connectorPolicy, match);
  const state = await prune(await loadState(), now);
  const allowance = state.allowances[String(tabId)];
  if (allowance && allowance.providerId === match.provider.id && allowance.until > now) {
    await saveState(state);
    return; // Continue was chosen on the warning for this tab: let the consent through
  }
  const base = {
    url,
    appId: match.app.id,
    appDomain: appDomain(match),
    providerId: match.provider.id,
    source,
    matchedBy: match.matchedBy,
    redirectHost: match.redirectHost,
    tabId,
  };
  if (decision === "allow") {
    await saveState(state);
    await reportConnectAttempt({ ...base, decision: "allow" });
    return;
  }
  let pageUrl: string;
  if (decision === "block") {
    pageUrl = connectorPageUrl({ source, appId: match.app.id, mode: "block" });
  } else {
    const token = randomToken();
    state.warnings[token] = {
      tabId,
      url,
      providerId: match.provider.id,
      source,
      appId: match.app.id,
      matchedBy: match.matchedBy,
      redirectHost: match.redirectHost,
      createdAt: now,
    };
    pageUrl = connectorPageUrl({ source, appId: match.app.id, mode: "warn", token });
  }
  await saveState(state);
  await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(pageUrl) });
  await reportConnectAttempt({ ...base, decision });
}

function senderIsBlockedPage(sender: chrome.runtime.MessageSender): boolean {
  const page = chrome.runtime.getURL(BLOCKED_PAGE);
  return Boolean(sender.id === chrome.runtime.id && sender.tab?.id !== undefined && String(sender.url || "").startsWith(page));
}

async function continueWarning(token: string, sender: chrome.runtime.MessageSender): Promise<{ ok: boolean; error?: string }> {
  const state = await prune(await loadState());
  const warning = state.warnings[token];
  if (!warning || warning.tabId !== sender.tab?.id) return { ok: false, error: "This warning has expired. Start the connection again." };
  delete state.warnings[token];
  const catalogue = resolveConnectorCatalogue(await getCachedCatalogue().catch(() => null));
  const provider = catalogue.providers.find((item) => item.id === warning.providerId);
  if (!provider) return { ok: false, error: "Unknown provider" };
  const used = new Set(Object.values(state.allowances).map((item) => item.ruleId));
  let ruleId = CONNECTOR_ALLOW_RULE_ID_BASE;
  while (used.has(ruleId) && ruleId < CONNECTOR_ALLOW_RULE_ID_BASE + CONNECTOR_ALLOW_RULE_ID_COUNT - 1) ruleId += 1;
  const previous = state.allowances[String(warning.tabId)];
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: Array.from(new Set([ruleId, ...(previous ? [previous.ruleId] : [])])),
    addRules: [continueAllowRule(ruleId, warning.tabId, provider)],
  });
  state.allowances[String(warning.tabId)] = { ruleId, providerId: provider.id, until: Date.now() + CONNECTOR_ALLOW_MINUTES * 60_000 };
  await saveState(state);
  setTimeout(() => {
    void loadState().then((current) => prune(current)).then(saveState).catch(() => undefined);
  }, CONNECTOR_ALLOW_MINUTES * 60_000 + 1000);
  await reportConnectAttempt({
    url: warning.url,
    appId: warning.appId,
    appDomain: catalogue.ai_apps.find((app) => app.id === warning.appId)?.site_hosts[0] || provider.hosts[0],
    providerId: warning.providerId,
    source: warning.source,
    decision: "warn_continued",
    matchedBy: warning.matchedBy,
    redirectHost: warning.redirectHost,
  });
  await chrome.tabs.update(warning.tabId, { url: warning.url });
  return { ok: true };
}

async function cancelWarning(token: string, sender: chrome.runtime.MessageSender): Promise<{ ok: boolean }> {
  const state = await prune(await loadState());
  const warning = state.warnings[token];
  const tabId = sender.tab?.id;
  let home = "chrome://newtab/";
  if (warning && warning.tabId === tabId) {
    delete state.warnings[token];
    await saveState(state);
    const catalogue = resolveConnectorCatalogue(await getCachedCatalogue().catch(() => null));
    const app = catalogue.ai_apps.find((item) => item.id === warning.appId);
    if (app?.site_hosts[0]) home = `https://${app.site_hosts[0]}/`;
    await reportConnectAttempt({
      url: warning.url,
      appId: warning.appId,
      appDomain: app?.site_hosts[0] || warning.redirectHost || "unknown.invalid",
      providerId: warning.providerId,
      source: warning.source,
      decision: "warn_cancelled",
      matchedBy: warning.matchedBy,
      redirectHost: warning.redirectHost,
    });
  }
  if (typeof tabId !== "number") return { ok: false };
  // A consent opened as a pop-up (or a new tab) by the AI site: close it. Otherwise back to the AI app (going back in
  // history would land on the stopped consent again).
  if (typeof sender.tab?.openerTabId === "number") {
    await chrome.tabs.remove(tabId);
  } else {
    await chrome.tabs.update(tabId, { url: home });
  }
  return { ok: true };
}

export function handleConnectorMessage(
  message: { type?: string; token?: string; appId?: string },
  sender: chrome.runtime.MessageSender,
  sendResponse: (response: unknown) => void,
): boolean {
  const type = String(message?.type || "");
  if (type === "AI_CONNECTOR_UI_SIGNAL") {
    const appId = String(message.appId || "");
    if (typeof sender.tab?.id === "number" && /^[a-z0-9][a-z0-9_]{1,39}$/.test(appId)) {
      uiSignals.set(sender.tab.id, { appId, at: Date.now() });
    }
    sendResponse({ ok: true });
    return false;
  }
  if (type !== "AI_CONNECTOR_CONTINUE" && type !== "AI_CONNECTOR_CANCEL") return false;
  if (!senderIsBlockedPage(sender)) {
    sendResponse({ ok: false, error: "Not allowed" });
    return false;
  }
  const token = String(message.token || "");
  const run = type === "AI_CONNECTOR_CONTINUE" ? continueWarning(token, sender) : cancelWarning(token, sender);
  void run.then(sendResponse).catch((error) => sendResponse({ ok: false, error: String(error) }));
  return true;
}

/** Register the listeners (called once, synchronously, from the service worker's top level). */
export function installAiConnectorRuntime(onError: (error: unknown) => void): void {
  if (typeof chrome === "undefined" || !chrome.tabs?.onUpdated) return;
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo.url) return;
    void handleConnectorNavigation(tabId, tab, changeInfo.url).catch(onError);
  });
  chrome.tabs.onRemoved?.addListener((tabId) => {
    uiSignals.delete(tabId);
  });
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => handleConnectorMessage(message, sender, sendResponse));
}

export const __aiConnectorRuntimeTestHooks = {
  reset: () => {
    uiSignals.clear();
    recentReports.clear();
    memoryState = { warnings: {}, allowances: {} };
  },
  uiSignals,
};
