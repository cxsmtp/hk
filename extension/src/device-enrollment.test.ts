import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  collectDeviceFacts,
  ensureDeviceEnrollment,
  getProfileEmail,
  HEARTBEAT_ALARM,
  HEARTBEAT_MINUTES,
  installDeviceHeartbeat,
  installManagedSettingsWatcher,
  MANAGED_SETTLE_MS,
  rememberAttestedDeviceFacts,
  resetDeviceEnrollmentForTests,
  sendHeartbeat,
} from "./device-enrollment";
import { fetchWithTenantAuth, getSettings, STORAGE_KEYS } from "./policy-sync";

function createStorage(initial: Record<string, unknown> = {}) {
  const store = new Map<string, unknown>(Object.entries(initial));
  return {
    store,
    get: vi.fn(async (keys?: string | string[]) => {
      if (!keys) return Object.fromEntries(store.entries());
      const normalizedKeys = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(normalizedKeys.map((key) => [key, store.get(key)]));
    }),
    set: vi.fn(async (values: Record<string, unknown>) => {
      for (const [key, value] of Object.entries(values)) store.set(key, value);
    }),
    remove: vi.fn(async (keys: string | string[]) => {
      for (const key of Array.isArray(keys) ? keys : [keys]) store.delete(key);
    }),
  };
}

const API = "https://hawk.example.com/api";
const MANAGED = {
  api_base_url: API,
  tenant_id: "tenant-1",
  enrollment_token: "hket_abcdef012345_secretpart",
  hostname: "FIN-LAPTOP-042",
  serial_number: "5CD1234XYZ",
  asset_tag: "ACME-0042",
  os_version: "Windows 11 Pro 10.0.22631",
  os_user: "ACME\\jane",
  enterprise_managed: true,
  policy_locked: true,
};

type Setup = {
  managed?: Record<string, unknown>;
  email?: string;
  local?: Record<string, unknown>;
};

function stubChrome(setup: Setup = {}) {
  const local = createStorage(setup.local || {});
  const session = createStorage();
  const alarmListeners: Array<(alarm: { name: string }) => void> = [];
  const alarms = {
    create: vi.fn(async () => undefined),
    onAlarm: { addListener: vi.fn((listener: (alarm: { name: string }) => void) => alarmListeners.push(listener)) },
  };
  const getProfileUserInfo = vi.fn((_details: unknown, callback: (info: { email: string; id: string }) => void) => {
    callback({ email: setup.email ?? "", id: setup.email ? "123" : "" });
  });
  vi.stubGlobal("chrome", {
    storage: {
      local,
      session,
      managed: { get: vi.fn(async () => setup.managed ?? MANAGED) },
    },
    identity: { getProfileUserInfo },
    alarms,
    runtime: {
      getManifest: () => ({ name: "Hawk AI", version: "0.2.0" }),
      getPlatformInfo: async () => ({ os: "win", arch: "x86-64" }),
      getURL: (path: string) => `chrome-extension://abc/${path}`,
    },
  });
  return { local, session, alarms, alarmListeners, getProfileUserInfo };
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const ENROLLED = {
  device_id: "dev_server0001",
  tenant_id: "tenant-1",
  device_token: "hkd_0123456789ab_devicesecret",
  expires_at: new Date(Date.now() + 30 * 86_400_000).toISOString(),
  refresh_after: new Date(Date.now() + 23 * 86_400_000).toISOString(),
};

describe("silent rollout: device enrolment", () => {
  beforeEach(() => {
    resetDeviceEnrollmentForTests();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("reads the browser profile email with accountStatus ANY", async () => {
    const { getProfileUserInfo } = stubChrome({ email: "Jane.Doe@Acme.example" });
    expect(await getProfileEmail()).toBe("jane.doe@acme.example");
    expect(getProfileUserInfo.mock.calls[0][0]).toEqual({ accountStatus: "ANY" });
  });

  it("has no email when the profile is not signed in or the API is missing", async () => {
    stubChrome({ email: "" });
    expect(await getProfileEmail()).toBe("");
    vi.stubGlobal("chrome", { storage: {} });
    expect(await getProfileEmail()).toBe("");
  });

  it("collects the machine from managed policy and the person from the profile", async () => {
    stubChrome({ email: "jane@acme.example" });
    const facts = await collectDeviceFacts();
    expect(facts).toMatchObject({
      hostname: "FIN-LAPTOP-042",
      serial_number: "5CD1234XYZ",
      asset_tag: "ACME-0042",
      os_version: "Windows 11 Pro 10.0.22631",
      os_type: "windows",
      os_user: "ACME\\jane",
      browser_type: "chrome",
      extension_version: "0.2.0",
      profile_email: "jane@acme.example",
      identity_source: "browser_profile",
      hardware_source: "managed_policy",
    });
    expect(facts.endpoint_id).toMatch(/^ep_/);
  });

  it("prefers the endpoint agent's attested facts, and falls back to the OS user", async () => {
    stubChrome({ email: "" });
    await rememberAttestedDeviceFacts({
      ok: true, endpointAvailable: true, endpointIdentityVerified: true, protocolVersion: 1, requestId: "r1",
      endpointId: "agent-endpoint-1", hostname: "AGENT-HOST", serialNumber: "AGENT-SERIAL", osUser: "jdoe",
    });
    const facts = await collectDeviceFacts();
    expect(facts.hostname).toBe("AGENT-HOST");
    expect(facts.serial_number).toBe("AGENT-SERIAL");
    expect(facts.os_user).toBe("jdoe");
    expect(facts.identity_source).toBe("managed_os_user");
    expect(facts.hardware_source).toBe("endpoint_agent");
  });

  it("trades the managed token for a device credential, then calls the API with it and no sign-in", async () => {
    const { local } = stubChrome({ email: "jane@acme.example" });
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/extension/enroll")) return jsonResponse(ENROLLED);
      return jsonResponse({ ok: true });
    });
    vi.stubGlobal("fetch", fetchMock);

    const credential = await ensureDeviceEnrollment();
    expect(credential?.token).toBe(ENROLLED.device_token);
    const [enrollUrl, enrollInit] = fetchMock.mock.calls[0];
    expect(enrollUrl).toBe(`${API}/extension/enroll`);
    const body = JSON.parse(String(enrollInit?.body));
    expect(body).toMatchObject({
      enrollment_token: MANAGED.enrollment_token,
      tenant_id: "tenant-1",
      hostname: "FIN-LAPTOP-042",
      serial_number: "5CD1234XYZ",
      profile_email: "jane@acme.example",
    });
    expect(new Headers(enrollInit?.headers).get("Authorization")).toBeNull();
    expect((local.store.get(STORAGE_KEYS.deviceCredential) as { deviceId: string }).deviceId).toBe("dev_server0001");
    // The server's device id becomes the endpoint id telemetry uses.
    expect(local.store.get("endpointId")).toBe("dev_server0001");

    const settings = await getSettings();
    expect(settings.accessToken).toBe("");
    expect(settings.deviceToken).toBe(ENROLLED.device_token);
    await fetchWithTenantAuth("/extension/policy-sync", { method: "GET" });
    const [, syncInit] = fetchMock.mock.calls[1];
    const headers = new Headers(syncInit?.headers);
    expect(headers.get("Authorization")).toBe(`Bearer ${ENROLLED.device_token}`);
    expect(headers.get("X-Tenant-ID")).toBe("tenant-1");

    // Enrolled once: a second call reuses the credential.
    await ensureDeviceEnrollment();
    expect(fetchMock.mock.calls.filter(([url]) => String(url).endsWith("/extension/enroll"))).toHaveLength(1);
  });

  it("does nothing without an enrolment token (unmanaged installs sign in)", async () => {
    stubChrome({ managed: { api_base_url: API, tenant_id: "tenant-1" } });
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await ensureDeviceEnrollment()).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(fetchWithTenantAuth("/extension/policy-sync")).rejects.toThrow(/Sign in/);
  });

  it("treats a rollout placeholder nobody filled in as no token (a Google Admin file uploaded as downloaded)", async () => {
    stubChrome({ managed: { api_base_url: API, tenant_id: "__HAWK_TENANT_ID__", enrollment_token: "__HAWK_ENROLLMENT_TOKEN__" } });
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await ensureDeviceEnrollment()).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
    // Nor is the tenant placeholder taken for a tenant: the extension asks for its settings instead.
    expect((await getSettings()).tenantId).not.toContain("__HAWK_");
    await expect(fetchWithTenantAuth("/extension/policy-sync")).rejects.toThrow(/tenant ID are required/);
  });

  it("enrols again when the server refuses the saved credential", async () => {
    stubChrome({
      local: {
        [STORAGE_KEYS.deviceCredential]: { token: "hkd_old000000000_x", deviceId: "dev_server0001", tenantId: "tenant-1", backendUrl: API },
      },
    });
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/extension/enroll")) return jsonResponse(ENROLLED);
      const auth = new Headers(init?.headers).get("Authorization");
      return auth === "Bearer hkd_old000000000_x" ? jsonResponse({ detail: "revoked" }, 401) : jsonResponse({ ok: true });
    });
    vi.stubGlobal("fetch", fetchMock);
    const response = await fetchWithTenantAuth("/extension/policy-sync");
    expect(response.status).toBe(200);
    expect(fetchMock.mock.calls.map(([url]) => String(url).replace(API, ""))).toEqual([
      "/extension/policy-sync",
      "/extension/enroll",
      "/extension/policy-sync",
    ]);
  });
});

describe("silent rollout: heartbeat", () => {
  beforeEach(() => {
    resetDeviceEnrollmentForTests();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("checks in on start with the device's facts, and rotates the credential when the server asks", async () => {
    const { local } = stubChrome({ email: "jane@acme.example" });
    const paths: string[] = [];
    let heartbeatBody: Record<string, unknown> = {};
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      const path = String(url).replace(API, "");
      paths.push(path);
      if (path === "/extension/enroll") return jsonResponse(ENROLLED);
      if (path === "/extension/heartbeat") {
        heartbeatBody = JSON.parse(String(init?.body));
        return jsonResponse({ device_id: "dev_server0001", status: "online", refresh_credential: true });
      }
      if (path === "/extension/device/refresh") return jsonResponse({ ...ENROLLED, device_token: "hkd_newnewnewnew_rotated" });
      return jsonResponse({});
    }));

    expect(await sendHeartbeat("startup")).toBe(true);
    expect(paths).toEqual(["/extension/enroll", "/extension/heartbeat", "/extension/device/refresh"]);
    expect(heartbeatBody).toMatchObject({
      reason: "startup",
      hostname: "FIN-LAPTOP-042",
      serial_number: "5CD1234XYZ",
      browser_type: "chrome",
      extension_version: "0.2.0",
      profile_email: "jane@acme.example",
      identity_source: "browser_profile",
    });
    expect((local.store.get(STORAGE_KEYS.deviceCredential) as { token: string }).token).toBe("hkd_newnewnewnew_rotated");
  });

  it("is sent every 15 minutes by an alarm and when the machine comes back online, at most once a minute otherwise", async () => {
    const { alarms, alarmListeners } = stubChrome({ email: "" });
    const listeners: Record<string, () => void> = {};
    vi.stubGlobal("addEventListener", vi.fn((type: string, listener: () => void) => {
      listeners[type] = listener;
    }));
    const heartbeats = vi.fn();
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      const path = String(url).replace(API, "");
      if (path === "/extension/enroll") return jsonResponse(ENROLLED);
      if (path === "/extension/heartbeat") heartbeats();
      return jsonResponse({ refresh_credential: false });
    }));

    installDeviceHeartbeat();
    installDeviceHeartbeat();
    expect(alarms.create).toHaveBeenCalledTimes(1);
    expect(alarms.create).toHaveBeenCalledWith(HEARTBEAT_ALARM, { periodInMinutes: HEARTBEAT_MINUTES });
    expect(HEARTBEAT_MINUTES).toBe(15);
    expect(typeof listeners.online).toBe("function");

    alarmListeners[0]({ name: HEARTBEAT_ALARM });
    await vi.waitFor(() => expect(heartbeats).toHaveBeenCalledTimes(1));
    // Another alarm within the minute is skipped; coming back online is not.
    expect(await sendHeartbeat("alarm")).toBe(false);
    listeners.online();
    await vi.waitFor(() => expect(heartbeats).toHaveBeenCalledTimes(2));
    alarmListeners[0]({ name: "some-other-alarm" });
    expect(heartbeats).toHaveBeenCalledTimes(2);
  });

  it("is skipped with neither a device credential nor a sign-in", async () => {
    stubChrome({ managed: { api_base_url: API, tenant_id: "tenant-1" } });
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await sendHeartbeat("startup")).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("silent rollout: managed settings that arrive after start", () => {
  beforeEach(() => {
    resetDeviceEnrollmentForTests();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("enrols as soon as the policy reaches the extension, not at the next heartbeat", async () => {
    // A force-installed extension starts with empty managed storage: Chrome hands it the policy a moment later.
    const managed: Record<string, unknown> = {};
    stubChrome({ managed });
    const changeListeners: Array<(changes: Record<string, unknown>, areaName: string) => void> = [];
    (globalThis as unknown as { chrome: { storage: Record<string, unknown> } }).chrome.storage.onChanged = {
      addListener: vi.fn((listener: (changes: Record<string, unknown>, areaName: string) => void) => changeListeners.push(listener)),
    };
    const fetchMock = vi.fn(async (url: string) => (String(url).endsWith("/extension/enroll") ? jsonResponse(ENROLLED) : jsonResponse({}, 404)));
    vi.stubGlobal("fetch", fetchMock);
    const enrolCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).endsWith("/extension/enroll"));
    expect(await ensureDeviceEnrollment()).toBeNull();
    expect(enrolCalls()).toHaveLength(0);

    vi.useFakeTimers();
    installManagedSettingsWatcher(() => ensureDeviceEnrollment().then(() => undefined));
    installManagedSettingsWatcher(() => undefined);
    expect(changeListeners).toHaveLength(1);
    changeListeners[0]({ tenant_id: { newValue: "tenant-1" } }, "local");
    Object.assign(managed, MANAGED);
    // One run for a burst of changes, after they settle.
    changeListeners[0]({ api_base_url: { newValue: API } }, "managed");
    changeListeners[0]({ enrollment_token: { newValue: "…" } }, "managed");
    await vi.advanceTimersByTimeAsync(MANAGED_SETTLE_MS);
    vi.useRealTimers();
    await vi.waitFor(() => expect(enrolCalls()).toHaveLength(1));
    expect(String(enrolCalls()[0][0])).toBe(`${API}/extension/enroll`);
  });
});
