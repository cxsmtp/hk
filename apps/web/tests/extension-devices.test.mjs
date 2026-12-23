import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const lib = await load("lib/extension-devices.ts");

function device(overrides = {}) {
  return {
    device_id: "dev-1",
    hostname: "LAPTOP-01",
    serial_number: "SN123",
    asset_tag: "AT-9",
    device_type: "laptop",
    os_type: "windows",
    os_version: "11",
    browser_type: "chrome",
    browser_version: "131",
    extension_version: "0.2.0",
    managed: true,
    enrolled_at: null,
    first_seen_at: null,
    last_seen_at: null,
    last_heartbeat_at: null,
    last_policy_version: null,
    status: "online",
    hardware_source: "managed_policy",
    person: { email: "ana@example.com", name: "Ana", user_id: "u1", os_user: "ana", source: "browser_profile", mapped: true },
    ai_apps: ["chatgpt"],
    accounts: [],
    ...overrides,
  };
}

test("filterDevices: status, OS, browser, text and personal accounts", () => {
  const devices = [
    device(),
    device({ device_id: "dev-2", hostname: "MAC-02", os_type: "macos", browser_type: "edge", status: "stale", ai_apps: [] }),
    device({
      device_id: "dev-3",
      hostname: "LNX-03",
      os_type: "linux",
      status: "not_seen",
      accounts: [{ app: "claude", app_label: "Claude", workspace_type: "", classification: "personal", account_email_domain: "", account_ref: "", last_seen: null }],
    }),
  ];
  const ids = (filters) => lib.filterDevices(devices, { ...lib.EMPTY_FILTERS, ...filters }).map((d) => d.device_id);
  assert.deepEqual(ids({}), ["dev-1", "dev-2", "dev-3"]);
  assert.deepEqual(ids({ status: "stale" }), ["dev-2"]);
  assert.deepEqual(ids({ os: "linux" }), ["dev-3"]);
  assert.deepEqual(ids({ browser: "edge" }), ["dev-2"]);
  assert.deepEqual(ids({ query: "  mac-02 " }), ["dev-2"]);
  assert.deepEqual(ids({ query: "sn123" }), ["dev-1", "dev-2", "dev-3"]);
  assert.deepEqual(ids({ query: "chatgpt" }), ["dev-1", "dev-3"]);
  assert.deepEqual(ids({ personal: true }), ["dev-3"]);
});

test("deviceQuery sends only the filters set, trimmed", () => {
  assert.equal(lib.deviceQuery({ status: "", os: "", browser: "", query: " " }), "");
  assert.equal(lib.deviceQuery({ status: "online", os: "macos", browser: "", query: " ana " }), "status=online&os=macos&q=ana");
});

test("deploymentHealth: shares of the installed devices and a verdict", () => {
  assert.equal(lib.deploymentHealth({ installed: 0, active: 0, stale: 0, not_seen: 0, revoked: 0, managed: 0, identified: 0 }).verdict, "empty");
  const health = lib.deploymentHealth({ installed: 10, active: 9, stale: 1, not_seen: 0, revoked: 0, managed: 10, identified: 7 });
  assert.equal(health.activePercent, 90);
  assert.equal(health.stalePercent, 10);
  assert.equal(health.identifiedPercent, 70);
  assert.equal(health.verdict, "healthy");
  assert.equal(lib.deploymentHealth({ installed: 4, active: 2, stale: 2, not_seen: 0, revoked: 0, managed: 4, identified: 4 }).verdict, "attention");
});

test("lastSeenLabel and personLabel", () => {
  const now = Date.parse("2026-12-09T12:00:00Z");
  assert.equal(lib.lastSeenLabel(null, now), "Never");
  assert.equal(lib.lastSeenLabel("nonsense", now), "Never");
  assert.equal(lib.lastSeenLabel("2026-12-09T11:59:50Z", now), "Just now");
  assert.equal(lib.lastSeenLabel("2026-12-09T11:45:00Z", now), "15 min ago");
  assert.equal(lib.lastSeenLabel("2026-12-09T07:00:00Z", now), "5 h ago");
  assert.equal(lib.lastSeenLabel("2026-12-06T12:00:00Z", now), "3 days ago");

  assert.deepEqual(lib.personLabel(device()), { primary: "ana@example.com", secondary: "Ana · Browser profile · ana" });
  assert.deepEqual(lib.personLabel(device({ person: { email: null, name: null, user_id: null, os_user: "bob", source: "managed_os_user", mapped: false } })), {
    primary: "bob",
    secondary: "OS user (policy)",
  });
  assert.equal(lib.personLabel(device({ person: { email: null, name: null, user_id: null, os_user: null, source: "none", mapped: false } })).primary, "Unknown");
  assert.equal(lib.osLabel({ os_type: "macos", os_version: "14.5" }), "macOS 14.5");
  assert.equal(lib.osLabel({ os_type: "windows", os_version: "Windows 11" }), "Windows 11");
});

test("tokenStateText and guidesByOs", () => {
  assert.match(lib.tokenStateText(null), /No enrolment token yet/);
  assert.match(lib.tokenStateText({ active: 0, total: 2, newest: null, state: "all_revoked_or_expired" }), /cannot enrol/);
  const newest = { id: "t", label: "HQ", prefix: "hket_abc", state: "active", devices_enrolled: 1 };
  assert.equal(lib.tokenStateText({ active: 1, total: 1, newest, state: "ready" }), "1 enrolment token is active (newest hket_abc…, 1 device enrolled).");

  const guides = [
    { id: "jamf", os: "macos", tool: "Jamf", script: "macos", steps: [] },
    { id: "google-admin", os: "chromeos", tool: "Google Admin", script: "google-admin", steps: [] },
    { id: "intune", os: "windows", tool: "Intune", script: "windows", steps: [] },
  ];
  assert.deepEqual(
    lib.guidesByOs(guides).map((g) => [g.os, g.label, g.guides.map((x) => x.id)]),
    [["windows", "Windows", ["intune"]], ["macos", "macOS", ["jamf"]], ["chromeos", "Google Admin", ["google-admin"]]],
  );
  const scripts = { windows: { fileName: "w" }, macos: { fileName: "m" }, linux: { fileName: "l" }, googleAdmin: { fileName: "g" } };
  assert.equal(lib.scriptForGuide(scripts, { script: "google-admin" }).fileName, "g");
});

test("the pages: the token is shown once and never stored, and both pages are in the Deployments menu", () => {
  const rollout = source("app/deploy/silent-rollout/page.tsx");
  assert.ok(!/localStorage|sessionStorage/.test(rollout), "the token is never kept in the browser");
  assert.match(rollout, /https:\/\/docs\.cyquake\.com\/t\/browser-extension-rollout" target="_blank" rel="noopener noreferrer"/);
  const nav = source("lib/navigation.ts");
  assert.ok(nav.includes('"/deploy/devices"') && nav.includes('"/deploy/silent-rollout"'));
});
