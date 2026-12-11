import { reinjectContentScriptsIntoOpenTabs } from "./reinject-content-scripts";
import {
  classifyDomainStatus,
  domainMatches,
  fetchWithTenantAuth,
  getCachedCatalogue,
  getCachedPolicy,
  getSettings,
  refreshPublicCatalogue,
  STORAGE_KEYS,
  SUPPORTED_AI_DOMAINS,
  syncPolicyNow,
  type ExtensionPolicy,
} from "./policy-sync";
import { getExtensionBuildHash } from "./build-info";
import { domainOfHostPattern, resolveSiteCatalogue } from "./catalogue/site-catalogue";
import { resolveDetectionCatalogue } from "./catalogue/detection-catalogue";
import { syncDynamicContentScripts, type DynamicSiteState } from "./dynamic-sites";
import { blockedDomainsFromRules, blockedHostForUrl, blockedPageUrl } from "./blocked-site-rules";
import { shouldBlockUnprotectedTab, unprotectedBlockedPageUrl } from "./unprotected-block";
import { installAiConnectorRuntime } from "./ai-connector-runtime";
import {
  blockedDataTransferResult,
  blockedInteractionResult,
  blockedInteractionV2Result,
  evaluateDataTransferWithEndpointAgent,
  evaluateEndpointFirst,
  evaluateWithEndpointAgent,
  endpointDecisionMetadata,
  endpointPlatformMode,
  getEndpointIdentityWithEndpointAgent,
  normalizeEndpointDecisionAction,
  type EndpointAgentDecision,
} from "./endpoint-agent";
import {
  ensureDeviceEnrollment,
  installDeviceHeartbeat,
  installManagedSettingsWatcher,
  rememberAttestedDeviceFacts,
  sendHeartbeat,
} from "./device-enrollment";
import {
  createCorrelationId,
  applyAttestedEndpointIdentity,
  enqueueTelemetryEvent,
  evaluateDataTransfer,
  evaluateInteraction,
  evaluateInteractionV2,
  flushTelemetryQueue,
  getEndpointContext,
  getPilotIdentityContext,
  getTelemetryNextRetryDelayMs,
  getTelemetryQueueDepth,
  submitDataTransferJustification,
  type BrowserTelemetryEvent,
} from "./telemetry";
import { classifyDiscoveryEligibility, discoveryOptionsFromPolicy, domainFromUrl } from "./discovery-heuristics";
import { endpointDataTransferPayload, endpointInteractionPayload } from "./endpoint-payload";

const POLICY_ALARM = "policy-sync";
const TELEMETRY_ALARM = "telemetry-flush";
const HEALTH_ALARM = "extension-health-status";
const HEALTH_LAST_AT_KEY = "lastHealthReportAt";
const HEALTH_LAST_STATUS_KEY = "lastHealthReportStatus";
const AUTOMATION_LOCK_KEY = "automationLockState";
const POLICY_CACHE_MAX_AGE_MS = 30_000;
const AUTOMATION_LOCK_TTL_MS = 5 * 60 * 1000;
const TELEMETRY_FLUSH_MIN_RETRY_DELAY_MS = 30_000;
const POLICY_MANAGED_DOMAINS = [
  "mail.google.com",
  "outlook.office.com",
  "outlook.live.com",
  "outlook.com",
  "hotmail.com",
  "live.com",
];
const MEETING_SURFACE_DOMAINS = [
  "meet.google.com",
  "teams.microsoft.com",
  "teams.live.com",
  "teams.cloud.microsoft",
];
const TRUSTED_CONTROL_PLANE_HOSTS = ["localhost", "127.0.0.1", "::1"];
const TRUSTED_CONTROL_PLANE_PATH_PREFIXES = [
  "/",
  "/dashboard",
  "/trust-center",
  "/analytics",
  "/ai-footprint",
  "/guided-demo",
  "/interaction-security",
  "/shadow-ai",
  "/ai-iam",
  "/monitoring",
  "/integrations",
  "/simulations",
  "/validation-coverage",
  "/automated-auditor",
  "/discovery",
];

const CONTENT_SCRIPT_SCOPED_DOMAINS = new Set(
  [...SUPPORTED_AI_DOMAINS, ...POLICY_MANAGED_DOMAINS, ...MEETING_SURFACE_DOMAINS, "app.slack.com", "localhost", "127.0.0.1"]
    .map((value) => value.replace(/^www\./, ""))
);

// Catalogue sites whose content script is registered at runtime (dynamic-sites.ts): handled by the content script.
let dynamicSiteState: DynamicSiteState | null = null;
let dynamicScopedDomains = new Set<string>();

function isContentScriptScoped(domain: string): boolean {
  if (CONTENT_SCRIPT_SCOPED_DOMAINS.has(domain)) return true;
  for (const scoped of dynamicScopedDomains) {
    if (domain === scoped || domain.endsWith(`.${scoped}`)) return true;
  }
  return false;
}

/** The catalogue versions in use (the synced ones, or the built-in ones before the first sync), for the status report. */
async function catalogueStatus(): Promise<Record<string, unknown>> {
  const cached = await getCachedCatalogue();
  const sites = resolveSiteCatalogue(cached);
  const detection = resolveDetectionCatalogue(cached);
  return {
    site_profiles_version: sites.version,
    site_profiles_source: sites.source,
    site_profiles_fallbacks: sites.fallbacks.slice(0, 20),
    detection_patterns_version: detection.version,
    detection_patterns_source: detection.source,
    detection_patterns_fallbacks: detection.fallbacks,
    catalogue_origin: cached?.source || "builtin",
    dynamic_sites_registered: dynamicSiteState?.registered.length ?? 0,
    dynamic_sites_missing_permission: dynamicSiteState?.missing.length ?? 0,
  };
}

/** Register the content script for the catalogue's new AI sites the extension has permission for. */
async function refreshDynamicSites(): Promise<DynamicSiteState> {
  const sites = resolveSiteCatalogue(await getCachedCatalogue());
  dynamicSiteState = await syncDynamicContentScripts(sites);
  dynamicScopedDomains = new Set(dynamicSiteState.registered.map(domainOfHostPattern).map((value) => value.replace(/^www\./, "")));
  if (dynamicSiteState.error) lastExtensionError = `dynamic_sites_failed:${dynamicSiteState.error}`;
  return dynamicSiteState;
}

/**
 * The public catalogue from the server address the extension knows without a sign-in (managed policy, saved, or the
 * downloaded package's hawk-server.json): a browser nobody has signed in to yet still gets the current AI sites.
 */
async function safeRefreshPublicCatalogue(): Promise<void> {
  try {
    await refreshPublicCatalogue();
  } catch {
    // The server may be older (no public catalogue) or unreachable: the cached or built-in catalogue stays in use.
  }
}

const discoveryEmissionCache = new Map<string, number>();
let lastExtensionError: string | null = null;
let lastObservedTab: { domain: string; url: string | null } = { domain: "", url: null };
let lastHealthReportAttemptMs = 0;
let telemetryFlushInFlight: Promise<void> | null = null;

function endpointDecisionAction(decision: EndpointAgentDecision): "allow" | "warn" | "block" {
  return normalizeEndpointDecisionAction(decision);
}

function endpointReason(decision: EndpointAgentDecision): string {
  return String(decision.reason || "endpoint_policy_decision");
}

type AutomationLockState = {
  active: boolean;
  activated_at: string;
  expires_at: string;
  confidence: number;
  suspected_tool: string | null;
  indicators: string[];
  source_event_type: string;
  source_domain: string;
};

function shouldEmitDiscoveryEvent(domain: string, eventType: string, action: string): boolean {
  const key = `${eventType}:${domain}:${action}`;
  const now = Date.now();
  const previous = discoveryEmissionCache.get(key) || 0;
  if (now - previous < 120_000) return false;
  discoveryEmissionCache.set(key, now);
  return true;
}

function _toFiniteNumber(value: unknown): number {
  const num = Number(value);
  return Number.isFinite(num) ? num : 0;
}

function _extractAutomationIndicators(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return Array.from(
    new Set(
      value
        .map((item) => String(item || "").trim().toLowerCase())
        .filter(Boolean)
    )
  );
}

async function getAutomationLockState(): Promise<AutomationLockState | null> {
  const stored = await chrome.storage.local.get([AUTOMATION_LOCK_KEY]);
  const lock = stored[AUTOMATION_LOCK_KEY] as AutomationLockState | null | undefined;
  if (!lock || typeof lock !== "object") return null;
  const expiresAtMs = Date.parse(String(lock.expires_at || ""));
  if (!Number.isFinite(expiresAtMs) || Date.now() >= expiresAtMs) {
    await chrome.storage.local.remove(AUTOMATION_LOCK_KEY);
    return null;
  }
  if (!lock.active) return null;
  return lock;
}

async function setAutomationLockState(input: {
  confidence: number;
  suspectedTool: string | null;
  indicators: string[];
  sourceEventType: string;
  sourceDomain: string;
}): Promise<void> {
  const now = Date.now();
  const lock: AutomationLockState = {
    active: true,
    activated_at: new Date(now).toISOString(),
    expires_at: new Date(now + AUTOMATION_LOCK_TTL_MS).toISOString(),
    confidence: Math.max(0, Math.min(1, _toFiniteNumber(input.confidence))),
    suspected_tool: input.suspectedTool || null,
    indicators: Array.from(new Set(input.indicators)).slice(0, 24),
    source_event_type: input.sourceEventType,
    source_domain: input.sourceDomain,
  };
  await chrome.storage.local.set({ [AUTOMATION_LOCK_KEY]: lock });
}

function shouldActivateAutomationLock(payload: Record<string, unknown>): boolean {
  const eventType = String(payload.event_type || "").trim().toLowerCase();
  if (eventType === "browser_automation_blocked") return true;
  if (eventType === "browser_automation_action") {
    const actionTaken = String(payload.action_taken || "").trim().toLowerCase();
    if (actionTaken.startsWith("block:")) return true;
  }
  if (eventType !== "browser_automation_detected") return false;

  const suspected = Boolean(payload.automation_suspected);
  const confidence = _toFiniteNumber(payload.automation_confidence);
  const indicators = _extractAutomationIndicators(payload.automation_indicators);
  const signalTypes = Array.isArray(payload.input_signal_types)
    ? payload.input_signal_types.map((item) => String(item || "").toLowerCase())
    : [];
  const hasDebugBannerSignal = indicators.includes("automation_banner_debugging_browser")
    || signalTypes.some((item) => item.includes("automation_indicator:automation_banner_debugging_browser"));

  return suspected && (confidence >= 0.85 || hasDebugBannerSignal);
}

async function maybeUpdateAutomationLockFromTelemetry(payload: Record<string, unknown>): Promise<void> {
  if (!shouldActivateAutomationLock(payload)) return;
  await setAutomationLockState({
    confidence: _toFiniteNumber(payload.automation_confidence),
    suspectedTool: String(payload.suspected_tool || "").trim() || null,
    indicators: _extractAutomationIndicators(payload.automation_indicators),
    sourceEventType: String(payload.event_type || ""),
    sourceDomain: String(payload.domain || ""),
  });
}

function _isRiskyDomainUnderPolicy(domain: string, policy: ExtensionPolicy): boolean {
  const status = classifyDomainStatus(domain, policy);
  if (status === "blocked" || status === "critical") return true;
  if (status === "unknown" && String(policy.unknown_domain_behavior || "").toLowerCase() === "block") return true;
  return false;
}

function _extractPathname(rawUrl: string | null | undefined): string {
  if (!rawUrl) return "";
  try {
    return new URL(rawUrl).pathname.toLowerCase();
  } catch {
    return "";
  }
}

function _isTrustedControlPlaneUrl(domain: string, rawUrl: string | null | undefined): boolean {
  const path = _extractPathname(rawUrl);
  const isTrustedHost = TRUSTED_CONTROL_PLANE_HOSTS.some((host) => domainMatches(domain, host))
    || domain.includes("hawk");
  if (!isTrustedHost) return false;
  return TRUSTED_CONTROL_PLANE_PATH_PREFIXES.some((prefix) =>
    path === prefix || path.startsWith(`${prefix}/`)
  );
}

async function maybeBlockTabFromAutomationLock(tab: chrome.tabs.Tab): Promise<void> {
  if (!tab.id) return;
  const domain = domainFromUrl(tab.url);
  if (!domain) return;
  if (_isTrustedControlPlaneUrl(domain, tab.url)) return;
  const lock = await getAutomationLockState();
  if (!lock) return;
  const { policy } = await resolvePolicy(false);
  if (!policy || policy.platform_mode !== "enforce") return;
  if (!_isRiskyDomainUnderPolicy(domain, policy)) return;

  await enqueueTelemetryEvent({
    event_type: "browser_automation_blocked",
    domain,
    url: tab.url || undefined,
    page_title: tab.title || undefined,
    action_taken: "block_risky_domain_navigation",
    input_signal_types: [
      "automation_lock_active",
      "automation_tab_navigation_blocked",
      ...(lock.suspected_tool ? [`suspected_tool:${lock.suspected_tool}`] : []),
    ],
    policy_version: policy.policy_version,
    platform_mode: policy.platform_mode,
    automation_suspected: true,
    automation_confidence: lock.confidence,
    suspected_tool: lock.suspected_tool ?? undefined,
    automation_indicators: lock.indicators,
    severity: "critical",
  });
  scheduleTelemetryFlush();
  await chrome.tabs.remove(tab.id);
}

async function safeSyncPolicyNow(): Promise<void> {
  try {
    await syncPolicyNow();
    lastExtensionError = null;
  } catch (error) {
    lastExtensionError = `policy_sync_failed:${String(error)}`;
  }
  await refreshDynamicSites().catch(() => undefined);
}

async function syncAttestedEndpointIdentity(): Promise<boolean> {
  const identity = await getEndpointIdentityWithEndpointAgent();
  if (!identity.ok || !identity.endpointIdentityVerified || !identity.endpointId) {
    return false;
  }
  const settings = await getSettings();
  const browserIdentity = await getPilotIdentityContext(settings);
  if (identity.userId && browserIdentity.user_id && identity.userId !== browserIdentity.user_id) {
    lastExtensionError = "endpoint_identity_user_mismatch";
    return false;
  }
  await applyAttestedEndpointIdentity(identity);
  await rememberAttestedDeviceFacts(identity).catch(() => undefined);
  if (lastExtensionError === "endpoint_identity_user_mismatch") {
    lastExtensionError = null;
  }
  return true;
}

async function resolvePolicy(forceSync = false): Promise<{ policy: Awaited<ReturnType<typeof getCachedPolicy>>; fromSync: boolean }> {
  let policy = await getCachedPolicy();
  let shouldSync = forceSync || !policy;

  if (!shouldSync) {
    const state = await chrome.storage.local.get([STORAGE_KEYS.lastSyncAt]);
    const lastSyncAtRaw = String(state[STORAGE_KEYS.lastSyncAt] || "").trim();
    const lastSyncAtMs = lastSyncAtRaw ? Date.parse(lastSyncAtRaw) : Number.NaN;
    const isStale = !Number.isFinite(lastSyncAtMs) || Date.now() - lastSyncAtMs > POLICY_CACHE_MAX_AGE_MS;
    shouldSync = isStale;
  }

  if (!shouldSync) {
    return { policy, fromSync: false };
  }

  try {
    policy = await syncPolicyNow();
    lastExtensionError = null;
    return { policy, fromSync: true };
  } catch (error) {
    lastExtensionError = `policy_sync_failed:${String(error)}`;
    return { policy, fromSync: false };
  }
}

// Set by a content script that could not install its guards (no sign-in / no policy); null while protecting.
let protectionInactiveReason: string | null = null;

async function reportExtensionStatus(trigger: string): Promise<void> {
  const settings = await getSettings();
  if (!settings.tenantId || !settings.backendUrl) return;
  if (!settings.accessToken && !settings.refreshToken && !settings.deviceToken) return;

  // The native host can become available after the MV3 worker starts (for
  // example after endpoint-agent repair or a browser restart). Re-attest on
  // every bounded status interval so a previously generated browser ID cannot
  // remain the long-lived source identity. Failure leaves the existing
  // identity untouched and Deep Scan readiness partial.
  try {
    await syncAttestedEndpointIdentity();
  } catch (error) {
    lastExtensionError = `endpoint_identity_sync_failed:${String(error)}`;
  }

  const policy = await getCachedPolicy();
  const state = await chrome.storage.local.get([STORAGE_KEYS.lastSyncAt]);
  const lastSyncAt = String(state[STORAGE_KEYS.lastSyncAt] || "").trim() || null;
  const queueDepth = getTelemetryQueueDepth();
  const manifest = chrome.runtime.getManifest();
  const extensionName = String(manifest.name || "Hawk AI").trim() || "Hawk AI";
  const extensionVersion = manifest.version;
  const extensionBuildHash = getExtensionBuildHash();
  const endpoint = await getEndpointContext();
  const identity = await getPilotIdentityContext(settings);
  const inactive = protectionInactiveReason !== null || !policy;
  const healthy = !!policy && !!lastSyncAt && !lastExtensionError && !inactive;
  const statusValue = inactive ? "protection_inactive" : healthy ? "ok" : "degraded";
  const correlationId = createCorrelationId();

  try {
    const response = await fetchWithTenantAuth("/extension/status", {
      method: "POST",
      body: JSON.stringify({
        correlation_id: correlationId,
        browser: settings.browser,
        browser_version: endpoint.browser_version,
        browser_profile: settings.browserProfile,
        extension_name: endpoint.extension_name || extensionName,
        extension_version: extensionVersion,
        extension_build_hash: extensionBuildHash,
        api_base_url: settings.backendUrl,
        backendUrl: settings.backendUrl,
        tenant_id: settings.tenantId,
        tenantId: settings.tenantId,
        enterprise_managed: settings.enterpriseManaged,
        policy_locked: settings.policyLocked,
        endpoint_id: endpoint.endpoint_id,
        hostname: endpoint.hostname,
        device_type: endpoint.device_type,
        os_type: endpoint.os_type,
        os_version: endpoint.os_version,
        user_id: identity.user_id,
        user_email: identity.user_email,
        healthy,
        status: statusValue,
        status_trigger: trigger,
        // Installed but not protecting (no policy): the console does not count this browser as covered.
        protection_active: !inactive,
        protection_inactive_reason: inactive ? (protectionInactiveReason || "no_policy") : null,
        last_sync_at: lastSyncAt,
        telemetry_queue_depth: queueDepth,
        policy_version: policy?.policy_version,
        platform_mode: policy?.platform_mode,
        // Which AI site catalogue and detection data this browser uses (synced versions, or the built-in ones).
        ...(await catalogueStatus()),
        backend_url_source: settings.backendUrlSource,
        last_error: lastExtensionError,
        active_domain: lastObservedTab.domain || null,
        active_url: stripSensitiveUrlParts(lastObservedTab.url),
      }),
    }, {
      settings,
      extraHeaders: {
        "Content-Type": "application/json",
      },
    });
    if (!response.ok) {
      throw new Error(`status_report_failed:${response.status}`);
    }
    lastExtensionError = null;
  } catch (error) {
    lastExtensionError = `status_report_failed:${String(error)}`;
  } finally {
    await chrome.storage.local.set({
      [HEALTH_LAST_AT_KEY]: new Date().toISOString(),
      [HEALTH_LAST_STATUS_KEY]: statusValue,
    });
  }
}

function stripSensitiveUrlParts(value: string | null | undefined): string | null {
  const raw = String(value || "").trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return `${parsed.origin}${parsed.pathname || "/"}`;
  } catch {
    return null;
  }
}

function scheduleHealthReport(trigger: string, force = false): void {
  const now = Date.now();
  if (!force && now - lastHealthReportAttemptMs < 60_000) return;
  lastHealthReportAttemptMs = now;
  void reportExtensionStatus(trigger);
}

function scheduleTelemetryFlush(): void {
  if (telemetryFlushInFlight) return;
  telemetryFlushInFlight = flushTelemetryQueue()
    .then(() => {
      lastExtensionError = null;
    })
    .catch((error) => {
      lastExtensionError = `telemetry_flush_failed:${String(error)}`;
    })
    .finally(() => {
      telemetryFlushInFlight = null;
      if (getTelemetryQueueDepth() > 0) {
        const retryDelayMs = getTelemetryNextRetryDelayMs();
        if (retryDelayMs <= 0) {
          scheduleTelemetryFlush();
        } else {
          chrome.alarms.create(TELEMETRY_ALARM, {
            when: Date.now() + Math.max(TELEMETRY_FLUSH_MIN_RETRY_DELAY_MS, retryDelayMs),
          });
        }
      }
    });
}

function shouldFlushTelemetryImmediately(payload: Record<string, unknown>): boolean {
  const eventType = String(payload.event_type || "");
  return [
    "prompt_submitted",
    "prompt_warned",
    "prompt_blocked",
    "prompt_held",
    "policy_warned",
    "policy_blocked",
    "data_transfer_check",
    "file_upload_attempted",
    "file_upload_detected",
    "extension_health_status",
    "extension_connected",
    "context_invalidated",
    "context_recovered",
    "backend_unreachable",
    "telemetry_queued",
    "extension_error",
  ].includes(eventType);
}

async function maybeEmitDomainDiscoveryFromTab(tab: chrome.tabs.Tab): Promise<void> {
  const domain = domainFromUrl(tab.url);
  if (!domain) return;
  // The AI-domain list comes from the server's catalogue through policy sync (cached copy here).
  const cachedForDiscovery = await getCachedPolicy().catch(() => null);
  const discovery = classifyDiscoveryEligibility(
    {
      domain,
      url: tab.url,
      title: tab.title,
    },
    {
      policyManagedDomains: POLICY_MANAGED_DOMAINS,
      scopedDomains: CONTENT_SCRIPT_SCOPED_DOMAINS,
      ...discoveryOptionsFromPolicy(cachedForDiscovery),
    }
  );
  if (!discovery.eligible) return;

  lastObservedTab = { domain, url: tab.url || null };

  if (isContentScriptScoped(domain)) {
    return;
  }

  const forceSync = discovery.hint === "policy_managed_domain";
  const { policy } = await resolvePolicy(forceSync);
  if (!policy) return;

  const status = classifyDomainStatus(domain, policy);
  const visitSignalTypes = [
    status === "unknown" ? "domain_policy_mismatch" : "domain_known",
    "tab_observer",
    ...(discovery.hint ? [`discovery_hint:${discovery.hint}`] : []),
  ];
  if (shouldEmitDiscoveryEvent(domain, "ai_domain_visit", status)) {
    await enqueueTelemetryEvent({
      event_type: "ai_domain_visit",
      domain,
      url: tab.url || undefined,
      page_title: tab.title || undefined,
      action_taken: status,
      input_signal_types: visitSignalTypes,
      policy_version: policy.policy_version,
      platform_mode: policy.platform_mode,
    });
  }

  if (status === "unknown" && shouldEmitDiscoveryEvent(domain, "unknown_ai_detected", policy.unknown_domain_behavior)) {
    const unknownSignalTypes = [
      "domain_policy_mismatch",
      "tab_observer",
      ...(discovery.hint ? [`discovery_hint:${discovery.hint}`] : []),
    ];
    await enqueueTelemetryEvent({
      event_type: "unknown_ai_detected",
      domain,
      url: tab.url || undefined,
      page_title: tab.title || undefined,
      action_taken: policy.unknown_domain_behavior,
      input_signal_types: unknownSignalTypes,
      policy_version: policy.policy_version,
      platform_mode: policy.platform_mode,
      severity: "high",
    });
  }

  scheduleTelemetryFlush();
}

async function initializeExtensionRuntime(): Promise<void> {
  await chrome.alarms.create(POLICY_ALARM, { periodInMinutes: 5 });
  await chrome.alarms.create(TELEMETRY_ALARM, { periodInMinutes: 1 });
  await chrome.alarms.create(HEALTH_ALARM, { periodInMinutes: 2 });
  await syncAttestedEndpointIdentity();
  // Silent rollout (device-enrollment.ts): a managed enrolment token is traded for a device credential, no sign-in.
  await ensureDeviceEnrollment().catch((error) => {
    lastExtensionError = `device_enrollment_failed:${String(error)}`;
  });
  // The server address is known without a sign-in (managed policy, saved, or the downloaded package): fetch the public
  // catalogue first, then the signed-in policy when there is a session (it carries the catalogue too).
  await safeRefreshPublicCatalogue();
  await safeSyncPolicyNow();
  scheduleTelemetryFlush();
  scheduleHealthReport("startup", true);
  void sendHeartbeat("startup").catch(() => undefined);
}

installDeviceHeartbeat();

// The managed settings (server, tenant, enrolment token) usually reach a force-installed extension just after
// onInstalled / onStartup, and change when IT edits the policy: enrol and sync with them as soon as they are there.
installManagedSettingsWatcher(async () => {
  await ensureDeviceEnrollment().catch((error) => {
    lastExtensionError = `device_enrollment_failed:${String(error)}`;
  });
  await safeRefreshPublicCatalogue();
  await safeSyncPolicyNow();
  scheduleHealthReport("startup", true);
  void sendHeartbeat("startup").catch(() => undefined);
});

chrome.runtime.onInstalled.addListener((details) => {
  void initializeExtensionRuntime();
  if (details?.reason === "update") {
    // Tabs left open across the update get the new content script; the old one stands down (instance-guard.ts).
    void reinjectContentScriptsIntoOpenTabs().catch(() => undefined);
  }
  void enqueueTelemetryEvent({
    event_type: "extension_installed",
    domain: "extension.local",
    action_taken: "installed",
    input_signal_types: ["lifecycle:on_installed"],
  }).then(() => {
    scheduleTelemetryFlush();
  }).catch(() => undefined);
});

// Chrome holds a downloaded update until the extension is idle. In a real Chromium the update downloaded from the
// server waited for the next browser restart, which can be weeks. Reloading takes it at once (what Chrome documents
// for this event); the tabs left open get the new content script (onInstalled above).
chrome.runtime.onUpdateAvailable?.addListener(() => {
  chrome.runtime.reload();
});

chrome.runtime.onStartup.addListener(() => {
  void initializeExtensionRuntime();
  void enqueueTelemetryEvent({
    event_type: "extension_connected",
    domain: "extension.local",
    action_taken: "startup",
    input_signal_types: ["lifecycle:on_startup"],
  }).then(() => {
    scheduleTelemetryFlush();
  }).catch(() => undefined);
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === POLICY_ALARM) {
    void (async () => {
      // Enrolment that failed at startup (server unreachable, a 5xx) is retried here, every 5 minutes, so the
      // organisation's policy applies within one sync of the server coming back, not at the next 15-minute heartbeat.
      // A device that is already enrolled returns at once (device-enrollment.ts).
      await ensureDeviceEnrollment().catch((error) => {
        lastExtensionError = `device_enrollment_failed:${String(error)}`;
      });
      const settings = await getSettings();
      if (!settings.tenantId || (!settings.accessToken && !settings.refreshToken && !settings.deviceToken)) await safeRefreshPublicCatalogue();
      await safeSyncPolicyNow();
    })();
    return;
  }
  if (alarm.name === TELEMETRY_ALARM) {
    scheduleTelemetryFlush();
    return;
  }
  if (alarm.name === HEALTH_ALARM) {
    scheduleHealthReport("alarm");
  }
});

/**
 * A blocked AI site's main frame is blocked by the managed DNR rules (see blocked-site-rules.ts). Instead of
 * Chrome's own "blocked by an extension" error page, the tab then shows the Hawk AI page that names the site and
 * the company policy. Only sites the installed rules block are moved, so the page never claims a block that the
 * rules did not make.
 */
async function maybeShowBlockedSitePage(tabId: number, tab: chrome.tabs.Tab, url: string): Promise<void> {
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  const host = blockedHostForUrl(url, blockedDomainsFromRules(rules));
  if (!host) return;
  void maybeEmitDomainDiscoveryFromTab({ ...tab, url }).catch((error) => {
    lastExtensionError = `tab_discovery_failed:${String(error)}`;
  });
  await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(blockedPageUrl(host)) });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const urlChanged = Boolean(changeInfo.url);
  if (!urlChanged && changeInfo.status !== "complete") return;
  if (changeInfo.url) {
    void maybeShowBlockedSitePage(tabId, tab, changeInfo.url).catch((error) => {
      lastExtensionError = `blocked_site_page_failed:${String(error)}`;
    });
  }
  void maybeBlockTabFromAutomationLock(tab).catch((error) => {
    lastExtensionError = `automation_lock_block_failed:${String(error)}`;
  });
  if (changeInfo.status !== "complete") return;
  void maybeEmitDomainDiscoveryFromTab(tab).catch((error) => {
    lastExtensionError = `tab_discovery_failed:${String(error)}`;
  });
});

// AI connector consents ("Connect Google Drive" in ChatGPT, ...): Hawk AI's blocked page or warning in place of a
// consent the policy blocks or warns on, Continue / Cancel, and telemetry (ai-connector-runtime.ts).
installAiConnectorRuntime((error) => {
  lastExtensionError = `ai_connector_guard_failed:${String(error)}`;
});

// A host permission granted or taken back (Options page button, chrome://extensions site access): register again.
if (typeof chrome !== "undefined" && chrome.permissions?.onAdded) {
  chrome.permissions.onAdded.addListener(() => {
    void refreshDynamicSites().then(() => scheduleHealthReport("permissions_changed", true)).catch(() => undefined);
  });
  chrome.permissions.onRemoved.addListener(() => {
    void refreshDynamicSites().then(() => scheduleHealthReport("permissions_changed", true)).catch(() => undefined);
  });
}

/**
 * Managed option block_ai_sites_when_unprotected: a known AI site whose content script found no sign-in or policy
 * is replaced by the Hawk AI page that says protection is not active yet. The option is read from the managed policy
 * here, never taken from the message.
 */
async function maybeBlockUnprotectedTab(message: any, sender: chrome.runtime.MessageSender): Promise<void> {
  const settings = await getSettings();
  const tabUrl = sender.tab?.url || sender.url;
  if (!shouldBlockUnprotectedTab({
    enabled: settings.blockAiSitesWhenUnprotected,
    active: Boolean(message?.active),
    aiSite: message?.ai_site === true,
    frameId: sender.frameId,
    tabId: sender.tab?.id,
    tabUrl,
  })) return;
  await chrome.tabs.update(sender.tab!.id!, {
    url: chrome.runtime.getURL(unprotectedBlockedPageUrl(domainFromUrl(String(tabUrl || "")) || "")),
  });
}

chrome.runtime.onMessage.addListener((message: any, sender, sendResponse) => {
  const type = String(message?.type || "");

  if (type === "GET_SITE_ACCESS" || type === "SYNC_DYNAMIC_SITES") {
    void (async () => {
      try {
        if (type === "SYNC_DYNAMIC_SITES") await safeRefreshPublicCatalogue();
        const state = await refreshDynamicSites();
        const status = await catalogueStatus();
        sendResponse({ ok: true, ...state, siteProfilesVersion: status.site_profiles_version, siteProfilesSource: status.site_profiles_source });
      } catch (error) {
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "ENDPOINT_AGENT_EVALUATE") {
    void evaluateWithEndpointAgent((message.payload || {}) as Record<string, unknown>)
      .then((result) => {
        sendResponse({ ok: result.ok, result });
      })
      .catch((error) => {
        sendResponse({
          ok: false,
          result: {
            ok: false,
            endpointAvailable: false,
            endpointAuthorized: false,
            source: "endpoint_agent_unavailable",
            error: String(error),
          },
        });
      });
    return true;
  }

  if (type === "GET_POLICY") {
    void (async () => {
      const forceSync = Boolean(message?.forceSync);
      const { policy, fromSync } = await resolvePolicy(forceSync);
      if (!policy) {
        sendResponse({ ok: false, error: "Policy unavailable" });
        return;
      }
      const status = classifyDomainStatus(String(message.domain || ""), policy);
      scheduleHealthReport("get_policy");
      sendResponse({ ok: true, policy, domainStatus: status, policyRefreshed: fromSync });
    })();
    return true;
  }

  if (type === "SYNC_POLICY_NOW") {
    void (async () => {
      try {
        const policy = await syncPolicyNow();
        lastExtensionError = null;
        await refreshDynamicSites().catch(() => undefined);
        scheduleHealthReport("manual_sync", true);
        sendResponse({ ok: true, policy });
      } catch (error) {
        lastExtensionError = `policy_sync_failed:${String(error)}`;
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "TELEMETRY_EVENT") {
    const payload = (message.payload || {}) as BrowserTelemetryEvent;
    sendResponse({ ok: true, accepted: true });
    void (async () => {
      try {
        await maybeUpdateAutomationLockFromTelemetry(payload);
        const flushImmediately = shouldFlushTelemetryImmediately(payload);
        await enqueueTelemetryEvent(payload, { flushImmediately });
        if (!flushImmediately) scheduleTelemetryFlush();
        lastExtensionError = null;
        scheduleHealthReport("telemetry_event");
      } catch (error) {
        lastExtensionError = `telemetry_event_failed:${String(error)}`;
      }
    })();
    return false;
  }

  if (type === "INTERACTION_EVAL") {
    void (async () => {
      try {
        const evaluated = await evaluateEndpointFirst(
          endpointInteractionPayload(message.payload || {}),
          () => evaluateInteraction(message.payload),
          (decision) => {
            const action = endpointDecisionAction(decision);
            const reason = endpointReason(decision);
            return {
              decision: action,
              tier: (action === "block" ? "clear_positive" : action === "allow" ? "clear_negative" : "ambiguous") as
                "clear_positive" | "clear_negative" | "ambiguous",
              reason_codes: [reason],
              policy_version: "endpoint-agent",
              platform_mode: endpointPlatformMode(decision),
              input_signal_types: ["endpoint_agent_native"],
              audit_log_id: String(decision.evidence_ref || ""),
              evidence_node_id: String(decision.evidence_ref || ""),
            };
          },
          { mapNonAuthorized: blockedInteractionResult }
        );
        lastExtensionError = null;
        sendResponse({
          ok: true,
          result: evaluated.result,
          ...endpointDecisionMetadata(evaluated),
        });
      } catch (error) {
        lastExtensionError = `interaction_eval_failed:${String(error)}`;
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "INTERACTION_EVALUATE") {
    void (async () => {
      try {
        const evaluated = await evaluateEndpointFirst(
          endpointInteractionPayload(message.payload || {}),
          () => evaluateInteractionV2(message.payload),
          (decision) => {
            const action = endpointDecisionAction(decision);
            const reason = endpointReason(decision);
            return {
              decision: action,
              reason,
              policy_id: "endpoint-agent",
              control_ids: [],
              user_message: reason,
              admin_summary: `Endpoint agent decision: ${action}.`,
              evidence_required: action !== "allow",
              input_signal_types: ["endpoint_agent_native"],
              reason_codes: [reason],
            };
          },
          { mapNonAuthorized: blockedInteractionV2Result }
        );
        lastExtensionError = null;
        sendResponse({
          ok: true,
          result: evaluated.result,
          ...endpointDecisionMetadata(evaluated),
        });
      } catch (error) {
        lastExtensionError = `interaction_evaluate_failed:${String(error)}`;
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "DATA_TRANSFER_CHECK") {
    void (async () => {
      try {
        const evaluated = await evaluateEndpointFirst(
          endpointDataTransferPayload(message.payload || {}),
          () => evaluateDataTransfer(message.payload),
          (decision) => {
            const action = endpointDecisionAction(decision);
            const reason = endpointReason(decision);
            return {
              decision: action,
              reason_code: reason,
              explanation: reason,
              recommended_action: action === "block" ? "cancel_transfer" : "continue",
              justification_required: false,
              audit_log_id: String(decision.evidence_ref || ""),
              evidence_node_id: String(decision.evidence_ref || ""),
              policy_version: "endpoint-agent",
              platform_mode: endpointPlatformMode(decision),
            };
          },
          {
            endpointEvaluate: evaluateDataTransferWithEndpointAgent,
            mapNonAuthorized: blockedDataTransferResult,
          }
        );
        lastExtensionError = null;
        sendResponse({
          ok: true,
          result: evaluated.result,
          ...endpointDecisionMetadata(evaluated),
        });
      } catch (error) {
        lastExtensionError = `data_transfer_check_failed:${String(error)}`;
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "DATA_TRANSFER_JUSTIFY") {
    void (async () => {
      try {
        const result = await submitDataTransferJustification(message.payload);
        lastExtensionError = null;
        sendResponse({ ok: true, result });
      } catch (error) {
        lastExtensionError = `data_transfer_justify_failed:${String(error)}`;
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "PROTECTION_STATE") {
    const active = Boolean(message.active);
    const nextReason = active ? null : String(message.reason || "no_policy").slice(0, 64);
    const changed = nextReason !== protectionInactiveReason;
    protectionInactiveReason = nextReason;
    sendResponse({ ok: true });
    if (changed) scheduleHealthReport("protection_state", true);
    if (!active) {
      void maybeBlockUnprotectedTab(message, sender).catch((error) => {
        lastExtensionError = `unprotected_block_failed:${String(error)}`;
      });
    }
    return false;
  }

  if (type === "OPEN_OPTIONS") {
    try {
      void chrome.runtime.openOptionsPage();
      sendResponse({ ok: true });
    } catch (error) {
      sendResponse({ ok: false, error: String(error) });
    }
    return false;
  }

  if (type === "REPORT_EXTENSION_HEALTH") {
    void (async () => {
      try {
        await reportExtensionStatus("manual_request");
        sendResponse({ ok: true });
      } catch (error) {
        sendResponse({ ok: false, error: String(error) });
      }
    })();
    return true;
  }

  if (type === "GET_EXTENSION_STATE") {
    void (async () => {
      const settings = await getSettings();
      const stored = await chrome.storage.local.get([
        STORAGE_KEYS.lastSyncAt,
        STORAGE_KEYS.cachedPolicy,
        STORAGE_KEYS.backendUrl,
        STORAGE_KEYS.tenantId,
        HEALTH_LAST_AT_KEY,
        HEALTH_LAST_STATUS_KEY,
        AUTOMATION_LOCK_KEY,
      ]);
      sendResponse({
        ok: true,
        lastSyncAt: stored[STORAGE_KEYS.lastSyncAt] || null,
        lastHealthReportAt: stored[HEALTH_LAST_AT_KEY] || null,
        lastHealthReportStatus: stored[HEALTH_LAST_STATUS_KEY] || null,
        policy: stored[STORAGE_KEYS.cachedPolicy] || null,
        backendUrl: stored[STORAGE_KEYS.backendUrl] || "",
        effectiveBackendUrl: settings.backendUrl,
        backendUrlSource: settings.backendUrlSource,
        catalogue: await catalogueStatus(),
        tenantId: stored[STORAGE_KEYS.tenantId] || "",
        hasRefreshToken: Boolean(settings.refreshToken),
        tokenStorage: "session",
        telemetryQueueDepth: getTelemetryQueueDepth(),
        automationLockState: stored[AUTOMATION_LOCK_KEY] || null,
        lastError: lastExtensionError,
      });
    })();
    return true;
  }

  if (type === "CLEAR_AUTOMATION_LOCK") {
    void (async () => {
      await chrome.storage.local.remove(AUTOMATION_LOCK_KEY);
      sendResponse({ ok: true });
    })();
    return true;
  }

  return false;
});
