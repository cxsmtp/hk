/**
 * Silent rollout: the extension works with nobody signing in.
 *
 * IT pushes the extension by browser policy with, in its managed storage (chrome.storage.managed), the server address,
 * the tenant, an enrolment token and the machine's facts the install script read (host name, serial number, asset tag,
 * OS version, OS user). On start the extension trades the enrolment token and those facts for a device credential of
 * its own (POST /extension/enroll); policy sync, telemetry and status then use that credential
 * (policy-sync.ts fetchWithTenantAuth). The email sign-in on the Options page stays for unmanaged installs and wins when
 * someone signs in.
 *
 * Who: the browser profile's email (chrome.identity.getProfileUserInfo, accountStatus ANY), else the OS user from the
 * endpoint agent or the install script. What machine: the endpoint agent's attested facts first (native messaging),
 * then managed policy, then what the browser knows.
 *
 * Check-in: a heartbeat (POST /extension/heartbeat) on start, when the machine comes back online, and every
 * HEARTBEAT_MINUTES, with the device id, host name, serial, OS, browser and version, extension version, profile email
 * and last policy version. The server says when the credential is due for rotation (POST /extension/device/refresh).
 *
 * The enrolment token and the device credential are never logged or sent anywhere but this extension's own server.
 */

import {
  fetchWithTenantAuth,
  getCachedPolicy,
  getSettings,
  readStoredDeviceCredential,
  setDeviceCredentialRecovery,
  STORAGE_KEYS,
  type ExtensionSettings,
  type StoredDeviceCredential,
} from "./policy-sync";
import { applyAttestedEndpointIdentity, getEndpointContext } from "./telemetry";
import type { EndpointAgentIdentity } from "./endpoint-agent";

export const HEARTBEAT_ALARM = "hawk-device-heartbeat";
export const HEARTBEAT_MINUTES = 15;
const ATTESTED_FACTS_KEY = "hawkAttestedDeviceFacts";
const MIN_HEARTBEAT_GAP_MS = 60_000;

export type IdentitySource = "endpoint_agent" | "browser_profile" | "managed_os_user" | "signed_in" | "none";
export type HardwareSource = "endpoint_agent" | "managed_policy" | "browser";

export type ManagedDeviceConfig = {
  enrollmentToken: string;
  tenantId: string;
  hostname: string;
  serialNumber: string;
  assetTag: string;
  osVersion: string;
  osUser: string;
};

export type AttestedDeviceFacts = {
  hostname?: string;
  serialNumber?: string;
  osUser?: string;
  osType?: string;
  userEmail?: string;
};

export type DeviceFacts = {
  endpoint_id: string;
  hostname: string;
  serial_number?: string;
  asset_tag?: string;
  os_type?: string;
  os_version?: string;
  os_user?: string;
  device_type?: string;
  browser_type: string;
  browser_version?: string;
  browser_profile: string;
  extension_version?: string;
  profile_email?: string;
  identity_source: IdentitySource;
  hardware_source: HardwareSource;
  policy_version?: string;
};

function text(value: unknown, limit = 255): string {
  return String(value ?? "").trim().slice(0, limit);
}

/** A rollout file's placeholder (__HAWK_ENROLLMENT_TOKEN__, __HAWK_TENANT_ID__) the administrator never filled in. */
export const UNFILLED_PLACEHOLDER = /^__HAWK_[A-Z_]+__$/;

function first(managed: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const value = text(managed[key], 512);
    if (value && !UNFILLED_PLACEHOLDER.test(value)) return value;
  }
  return "";
}

/** The silent-rollout keys of chrome.storage.managed (the scripts of Deployments → Silent rollout write them). */
export async function readManagedDeviceConfig(): Promise<ManagedDeviceConfig> {
  let managed: Record<string, unknown> = {};
  try {
    if (typeof chrome !== "undefined" && chrome.storage?.managed) {
      const value = await chrome.storage.managed.get();
      if (value && typeof value === "object") managed = value as Record<string, unknown>;
    }
  } catch {
    managed = {};
  }
  return {
    enrollmentToken: first(managed, ["enrollment_token", "enrollmentToken"]),
    tenantId: first(managed, ["tenant_id", "tenantId"]),
    hostname: first(managed, ["hostname", "pilot_hostname", "pilotHostname"]),
    serialNumber: first(managed, ["serial_number", "serialNumber"]),
    assetTag: first(managed, ["asset_tag", "assetTag"]),
    osVersion: first(managed, ["os_version", "pilot_os_version", "pilotOsVersion"]),
    osUser: first(managed, ["os_user", "osUser"]),
  };
}

/** The browser profile's email (needs the identity and identity.email permissions); "" when none or not allowed. */
export async function getProfileEmail(): Promise<string> {
  const identity = (globalThis as { chrome?: typeof chrome }).chrome?.identity;
  if (!identity || typeof identity.getProfileUserInfo !== "function") return "";
  try {
    const info = await new Promise<{ email?: string }>((resolve) => {
      try {
        identity.getProfileUserInfo({ accountStatus: "ANY" as chrome.identity.AccountStatus }, (value) => resolve(value || {}));
      } catch {
        resolve({});
      }
    });
    const email = text(info?.email, 320).toLowerCase();
    return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) ? email : "";
  } catch {
    return "";
  }
}

/** Kept when the endpoint agent attests this machine (service-worker.ts syncAttestedEndpointIdentity). */
export async function rememberAttestedDeviceFacts(identity: EndpointAgentIdentity): Promise<void> {
  if (!identity.ok || !identity.endpointIdentityVerified) return;
  const facts: AttestedDeviceFacts = {
    hostname: identity.hostname,
    serialNumber: identity.serialNumber,
    osUser: identity.osUser,
    osType: identity.osType,
    userEmail: identity.userEmail,
  };
  await chrome.storage.local.set({ [ATTESTED_FACTS_KEY]: facts });
}

async function readAttestedFacts(): Promise<AttestedDeviceFacts> {
  try {
    const stored = await chrome.storage.local.get([ATTESTED_FACTS_KEY]);
    const value = stored?.[ATTESTED_FACTS_KEY];
    return value && typeof value === "object" ? value as AttestedDeviceFacts : {};
  } catch {
    return {};
  }
}

function extensionVersion(): string {
  try {
    return text(chrome.runtime.getManifest?.().version, 64);
  } catch {
    return "";
  }
}

/** The machine and the person, best source first: endpoint agent, then managed policy, then the browser. */
export async function collectDeviceFacts(settingsOverride?: ExtensionSettings): Promise<DeviceFacts> {
  const settings = settingsOverride || await getSettings();
  const [managed, attested, endpoint, email, policy] = await Promise.all([
    readManagedDeviceConfig(),
    readAttestedFacts(),
    getEndpointContext(),
    getProfileEmail(),
    getCachedPolicy().catch(() => null),
  ]);
  const osUser = text(attested.osUser || managed.osUser, 128);
  const identitySource: IdentitySource = attested.userEmail
    ? "endpoint_agent"
    : email
      ? "browser_profile"
      : osUser
        ? "managed_os_user"
        : settings.accessToken || settings.refreshToken
          ? "signed_in"
          : "none";
  const hardwareSource: HardwareSource = attested.serialNumber || attested.hostname
    ? "endpoint_agent"
    : managed.serialNumber || managed.hostname
      ? "managed_policy"
      : "browser";
  const facts: DeviceFacts = {
    endpoint_id: endpoint.endpoint_id,
    hostname: text(attested.hostname || managed.hostname || endpoint.hostname),
    serial_number: text(attested.serialNumber || managed.serialNumber, 128) || undefined,
    asset_tag: text(managed.assetTag, 128) || undefined,
    os_type: text(attested.osType || endpoint.os_type, 32) || undefined,
    os_version: text(managed.osVersion || endpoint.os_version, 128) || undefined,
    os_user: osUser || undefined,
    device_type: endpoint.device_type,
    browser_type: settings.browser,
    browser_version: endpoint.browser_version,
    browser_profile: settings.browserProfile || "default",
    extension_version: extensionVersion() || undefined,
    profile_email: (attested.userEmail || email) || undefined,
    identity_source: identitySource,
    hardware_source: hardwareSource,
    policy_version: policy?.policy_version || undefined,
  };
  return facts;
}

async function saveCredential(credential: StoredDeviceCredential): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_KEYS.deviceCredential]: credential });
  if (credential.tenantId) {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.tenantId]);
    if (!stored?.[STORAGE_KEYS.tenantId]) await chrome.storage.local.set({ [STORAGE_KEYS.tenantId]: credential.tenantId });
  }
}

export async function clearDeviceCredential(): Promise<void> {
  try {
    await chrome.storage.local.remove([STORAGE_KEYS.deviceCredential]);
  } catch {
    // Best effort: the next enrolment replaces it anyway.
  }
}

type CredentialAnswer = {
  device_id?: string;
  tenant_id?: string;
  device_token?: string;
  expires_at?: string;
  refresh_after?: string;
};

function credentialFrom(answer: CredentialAnswer, backendUrl: string): StoredDeviceCredential | null {
  const token = text(answer.device_token, 256);
  const deviceId = text(answer.device_id, 64);
  if (!token.startsWith("hkd_") || !deviceId) return null;
  return {
    token,
    deviceId,
    tenantId: text(answer.tenant_id, 64),
    backendUrl,
    expiresAt: answer.expires_at || undefined,
    refreshAfter: answer.refresh_after || undefined,
  };
}

let enrollInFlight: Promise<StoredDeviceCredential | null> | null = null;

/**
 * Enrol with the managed enrolment token when there is one and no usable device credential for this server. Returns
 * the credential in use, or null (no token in policy: an unmanaged install that signs in instead).
 */
export function ensureDeviceEnrollment(options: { force?: boolean } = {}): Promise<StoredDeviceCredential | null> {
  if (enrollInFlight) return enrollInFlight;
  enrollInFlight = performEnrollment(Boolean(options.force)).finally(() => {
    enrollInFlight = null;
  });
  return enrollInFlight;
}

async function performEnrollment(force: boolean): Promise<StoredDeviceCredential | null> {
  const settings = await getSettings();
  const managed = await readManagedDeviceConfig();
  const existing = await readStoredDeviceCredential();
  const usable = existing
    && existing.backendUrl === settings.backendUrl
    && (!existing.expiresAt || Date.parse(existing.expiresAt) > Date.now());
  if (usable && !force) return existing;
  if (!managed.enrollmentToken || !settings.backendUrl || settings.backendUrlSource === "default") return usable ? existing : null;

  const facts = await collectDeviceFacts(settings);
  const response = await fetch(`${settings.backendUrl}/extension/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "omit",
    cache: "no-store",
    body: JSON.stringify({
      ...facts,
      enrollment_token: managed.enrollmentToken,
      ...(managed.tenantId || settings.tenantId ? { tenant_id: managed.tenantId || settings.tenantId } : {}),
    }),
  });
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) await clearDeviceCredential();
    throw new Error(`Device enrolment failed: ${response.status}`);
  }
  const credential = credentialFrom(await response.json() as CredentialAnswer, settings.backendUrl);
  if (!credential) throw new Error("Device enrolment answer missing the device credential.");
  await saveCredential(credential);
  if (credential.deviceId !== facts.endpoint_id) {
    // The server's id for this device (the same machine enrolled before): telemetry uses it from now on.
    await applyAttestedEndpointIdentity({ endpointId: credential.deviceId, endpointIdentityVerified: true }).catch(() => undefined);
  }
  return credential;
}

/** A new device credential (POST /extension/device/refresh); the old one stops on the server. */
export async function refreshDeviceCredential(): Promise<StoredDeviceCredential | null> {
  const settings = await getSettings();
  if (!settings.deviceToken || settings.accessToken || settings.refreshToken) return null;
  const response = await fetchWithTenantAuth("/extension/device/refresh", { method: "POST", body: "{}" }, { settings });
  if (!response.ok) return null;
  const credential = credentialFrom(await response.json() as CredentialAnswer, settings.backendUrl);
  if (credential) await saveCredential(credential);
  return credential;
}

// The saved credential was refused (revoked, expired, rotated elsewhere): enrol again with the managed token.
setDeviceCredentialRecovery(async () => {
  await clearDeviceCredential();
  const credential = await ensureDeviceEnrollment({ force: true }).catch(() => null);
  return credential?.token || null;
});

let lastHeartbeatAt = 0;

export type HeartbeatReason = "startup" | "online" | "alarm" | "installed" | "manual";

/** Check in with the console. Skipped when there is neither a device credential nor a sign-in. */
export async function sendHeartbeat(reason: HeartbeatReason, options: { force?: boolean } = {}): Promise<boolean> {
  const now = Date.now();
  if (!options.force && reason !== "startup" && now - lastHeartbeatAt < MIN_HEARTBEAT_GAP_MS) return false;
  if (typeof navigator !== "undefined" && navigator.onLine === false) return false;
  try {
    await ensureDeviceEnrollment();
  } catch {
    // Enrolment failed (server unreachable, token revoked): a signed-in session may still report.
  }
  const settings = await getSettings();
  if (!settings.backendUrl || !settings.tenantId) return false;
  if (!settings.deviceToken && !settings.accessToken && !settings.refreshToken) return false;
  lastHeartbeatAt = now;
  const facts = await collectDeviceFacts(settings);
  const response = await fetchWithTenantAuth("/extension/heartbeat", {
    method: "POST",
    body: JSON.stringify({ ...facts, reason }),
  }, { settings });
  if (!response.ok) return false;
  let answer: { refresh_credential?: boolean } = {};
  try {
    answer = await response.json() as { refresh_credential?: boolean };
  } catch {
    answer = {};
  }
  const stored = await readStoredDeviceCredential();
  const due = Boolean(answer.refresh_credential)
    || Boolean(stored?.refreshAfter && Date.parse(stored.refreshAfter) <= Date.now());
  if (due && settings.deviceToken) await refreshDeviceCredential().catch(() => null);
  return true;
}

let triggersInstalled = false;

/** Heartbeats every HEARTBEAT_MINUTES (an alarm) and whenever the machine comes back online. */
export function installDeviceHeartbeat(): void {
  if (triggersInstalled) return;
  triggersInstalled = true;
  try {
    void chrome.alarms?.create(HEARTBEAT_ALARM, { periodInMinutes: HEARTBEAT_MINUTES });
    chrome.alarms?.onAlarm.addListener((alarm) => {
      if (alarm.name === HEARTBEAT_ALARM) void sendHeartbeat("alarm").catch(() => undefined);
    });
  } catch {
    // No alarms API (tests, very old browsers): the online and startup heartbeats still run.
  }
  const scope = globalThis as { addEventListener?: (type: string, listener: () => void) => void };
  scope.addEventListener?.("online", () => {
    void sendHeartbeat("online", { force: true }).catch(() => undefined);
  });
}

export const MANAGED_SETTLE_MS = 1_000;
let managedWatcherInstalled = false;
let managedTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * Runs `onManagedSettings` when the administrator's managed settings arrive or change (chrome.storage.onChanged, area
 * "managed"), once per burst of changes.
 *
 * A force-installed extension starts before its policy reaches it: Chrome learns the extension's managed schema only
 * once it is installed, and hands chrome.storage.managed its values a moment after onInstalled / onStartup. Started
 * with the browser, the extension then saw no server and no enrolment token, did nothing, and enrolled only at the
 * next heartbeat, up to HEARTBEAT_MINUTES later. The same happens when IT changes the server or rotates the token.
 */
export function installManagedSettingsWatcher(onManagedSettings: () => Promise<void> | void): void {
  if (managedWatcherInstalled) return;
  const onChanged = (globalThis as { chrome?: typeof chrome }).chrome?.storage?.onChanged;
  if (!onChanged) return;
  managedWatcherInstalled = true;
  onChanged.addListener((_changes, areaName) => {
    if (areaName !== "managed") return;
    if (managedTimer) clearTimeout(managedTimer);
    managedTimer = setTimeout(() => {
      managedTimer = null;
      void Promise.resolve().then(onManagedSettings).catch(() => undefined);
    }, MANAGED_SETTLE_MS);
  });
}

export function resetDeviceEnrollmentForTests(): void {
  lastHeartbeatAt = 0;
  triggersInstalled = false;
  enrollInFlight = null;
  managedWatcherInstalled = false;
  if (managedTimer) clearTimeout(managedTimer);
  managedTimer = null;
}
