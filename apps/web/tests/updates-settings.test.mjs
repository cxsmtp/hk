import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadUpdates() {
  const result = ts.transpileModule(source("lib/updates-settings.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const version = (v, tags = [v]) => ({ version: v, label: "", digest: `sha256:${"a".repeat(64)}`, created: "2026-11-25T10:00:00Z", revision: "abc", tags });
const updater = { connected: true, manages: true, heartbeat: null, status: null, pending: null, busy: false };

test("versions are named HK-xx.xx.xx and compared as numbers", async () => {
  const { label, cmpVer } = await loadUpdates();
  assert.equal(label("0.2.0"), "HK-00.02.00");
  assert.equal(label("10.0.7"), "HK-10.00.07");
  assert.equal(cmpVer("0.10.0", "0.9.0"), 1);
  assert.equal(cmpVer("0.1.0", "0.1.0"), 0);
});

test("the newest 3 versions, then 10 more at a time, and the running one always", async () => {
  const { visibleVersions } = await loadUpdates();
  const all = Array.from({ length: 25 }, (_, i) => version(`0.${25 - i}.0`));
  let page = visibleVersions(all, "0.25.0", 3);
  assert.deepEqual(page.rows.map((v) => v.version), ["0.25.0", "0.24.0", "0.23.0"]);
  assert.equal(page.more, 22);
  page = visibleVersions(all, "0.2.0", 3);
  assert.deepEqual(page.rows.map((v) => v.version), ["0.25.0", "0.24.0", "0.23.0", "0.2.0"], "the running one is always listed");
  assert.equal(page.more, 21);
  page = visibleVersions(all, "0.2.0", 13);
  assert.equal(page.rows.length, 14);
  assert.equal(page.more, 11);
  assert.equal(visibleVersions(all, "0.2.0", 33).more, 0);
});

test("each version has its chips and one action: update a newer one, roll back to an older one", async () => {
  const { versionRow, available } = await loadUpdates();
  const u = { running: { version: "0.2.0", label: "HK-00.02.00" }, failed: ["0.4.0"], updater };
  assert.deepEqual(versionRow(version("0.2.0", ["0.2.0", "stable"]), u), { chips: [["ok", "Running"], ["ok", "Stable"]], action: null, why: "" });
  assert.deepEqual(versionRow(version("0.3.0", ["0.3.0", "latest"]), u), { chips: [["", "Latest"]], action: "update", why: "" });
  assert.deepEqual(versionRow(version("0.4.0"), u), { chips: [["bad", "Failed to start"]], action: "update", why: "" }, "by hand it may be tried again");
  assert.equal(versionRow(version("0.1.0"), u).action, "rollback");
  assert.deepEqual(versionRow(version("0.3.0"), { ...u, updater: { ...updater, connected: false } }), { chips: [], action: null, why: "not available" });
  assert.equal(available({ latest: version("0.3.0"), running: u.running, failed: [] }).version, "0.3.0");
  assert.equal(available({ latest: version("0.4.0"), running: u.running, failed: ["0.4.0"] }), null, "a version that failed is not offered as the update");
  assert.equal(available({ latest: version("0.2.0"), running: u.running, failed: [] }), null);
});

test("software integrity's five states, the files that differ, and the notice", async () => {
  const { INTEG, changedFiles, integrityNoticeText } = await loadUpdates();
  assert.deepEqual(INTEG.genuine, ["ok", "Genuine"]);
  assert.deepEqual(INTEG.tampered, ["bad", "Files changed"]);
  assert.deepEqual(INTEG["not-genuine"], ["bad", "Not signed by the release workflow"]);
  assert.deepEqual(INTEG.unconfirmed, ["warn", "Not confirmed yet"]);
  assert.deepEqual(INTEG.unsigned, ["", "Development copy"]);
  const files = { ok: false, checked: 9, changed: ["a.py"], missing: ["b.py"], extra: ["c.py"], counts: { changed: 1, missing: 1, extra: 1 } };
  assert.equal(changedFiles({ state: "tampered", summary: "", files }), "changed a.py · missing b.py · added c.py");
  assert.equal(changedFiles({ state: "genuine", summary: "", files: { ...files, ok: true } }), "");
  assert.equal(integrityNoticeText({ state: "tampered", summary: "1 file differs." }), "Software integrity: Files changed. 1 file differs.");
  assert.equal(integrityNoticeText(null), "");
});

test("events, hours and the updater's callout read as the page words them", async () => {
  const { eventLine, eventBad, EVENTS, HOURS, serverNow, updaterCallout } = await loadUpdates();
  assert.equal(eventLine({ at: "", type: "rolled-back", to: "0.3.0", from: "0.2.0", error: "Hawk AI did not come up within 150 s", automatic: true }), "HK-00.03.00 · from HK-00.02.00 · Hawk AI did not come up within 150 s · by auto-update");
  assert.equal(eventLine({ at: "", type: "restart", action: "restart", by: "owner@example.com" }), "by owner@example.com");
  assert.equal(eventBad("rolled-back") && eventBad("refused") && eventBad("failed"), true);
  assert.equal(eventBad("switch"), false);
  assert.equal(EVENTS.switch, "Switched");
  assert.equal(HOURS.length, 25);
  assert.deepEqual(HOURS[0], { value: "", text: "any time" });
  assert.deepEqual(HOURS[3], { value: "2", text: "02:00" });
  assert.equal(serverNow({ zone: "Asia/Dubai", hour: 2, minute: 5 }), "02:05 (Asia/Dubai)");
  assert.match(updaterCallout({ ...updater, connected: false }), /set HAWK_RELEASE in deploy\/.env/);
  assert.match(updaterCallout({ ...updater, manages: false, heartbeat: { engineError: "api runs hawk-api:local." } }), /cannot update this installation: api runs hawk-api:local\./);
  assert.equal(updaterCallout(updater), "");
});

test("the page is FTR's Updates page: its panels, controls and words", () => {
  const page = source("app/settings/updates/page.tsx");
  for (const text of [
    "✓ Changes save as you type.",
    "Update &amp; recovery",
    "<small>Running</small>",
    "<small>Latest published</small>",
    "<small>Auto-update</small>",
    "This installation follows",
    "Update by itself only in the hour from",
    "Installing by hand is never held back.",
    "Software integrity",
    "Check now",
    "File list SHA-256",
    "Sigstore log entry",
    "Check for updates",
    "Download troubleshooting report",
    "Roll back to this",
    "Update now",
    "Recent events",
    "Nothing yet.",
    "Load {Math.min(10, page.more)} more",
  ]) {
    assert.ok(page.includes(text), text);
  }
  assert.ok(page.includes('import "../ftr-settings.css"'));
  const nav = (source("lib/navigation.ts") + source("lib/settings-menu.mjs"));
  assert.ok(nav.includes('{ href: "/settings/updates", label: "Updates" }'));
  assert.ok(source("components/app-shell.tsx").includes("<IntegrityNotice />"));
});

test("the one-container install: each version shows the two commands for it, with nothing but a tag put in them", async () => {
  const { isAppliance, applianceCommands, versionRow } = await loadUpdates();
  const appliance = {
    container: "hawk-ai",
    volume: "hawk-ai",
    image: "ghcr.io/cxsmtp/hk-appliance",
    commands: [],
    commandTemplate: ["docker pull ghcr.io/cxsmtp/hk-appliance:{tag}", "docker stop -t 60 hawk-ai && docker rm hawk-ai && docker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:{tag}"],
    restart: "docker restart -t 60 hawk-ai",
    running: "0.2.0",
  };
  const status = { mode: "appliance", appliance, running: { version: "0.2.0", label: "" }, failed: [], updater: { ...updater, connected: false, manages: false } };
  assert.equal(isAppliance(status), true);
  assert.equal(isAppliance({ mode: "compose", appliance: null }), false);
  assert.equal(isAppliance({}), false);
  assert.deepEqual(applianceCommands(appliance, "0.3.0"), [
    "docker pull ghcr.io/cxsmtp/hk-appliance:0.3.0",
    "docker stop -t 60 hawk-ai && docker rm hawk-ai && docker run -d --name hawk-ai --restart unless-stopped -p 443:8443 -p 80:8080 -v hawk-ai:/data ghcr.io/cxsmtp/hk-appliance:0.3.0",
  ]);
  assert.ok(applianceCommands(appliance, "0.3.0; echo x").every((line) => line.endsWith(":latest")));
  assert.equal(versionRow(version("0.3.0"), status).action, "commands");
  assert.equal(versionRow(version("0.1.0"), status).action, "commands");
  assert.equal(versionRow(version("0.2.0"), status).action, null);
  // The installer's installation keeps its buttons.
  assert.equal(versionRow(version("0.3.0"), { running: status.running, failed: [], updater }).action, "update");
});

test("an installation made by the installer image is told to run that image again", async () => {
  const { updaterCallout, installerCommand } = await loadUpdates();
  const updater = { connected: false, manages: false, busy: false, heartbeat: null };
  const installer = { commandTemplate: "podman run --rm -it --pull=always --security-opt label=disable -v /run/podman/podman.sock:/var/run/docker.sock -v hawk-ai:/hawk ghcr.io/cxsmtp/hk-installer:{tag}" };
  assert.match(updaterCallout(updater, installer), /installer image/);
  assert.doesNotMatch(updaterCallout(updater, installer), /deploy\/install\.sh/);
  assert.equal(installerCommand(installer, "0.3.24"), "podman run --rm -it --pull=always --security-opt label=disable -v /run/podman/podman.sock:/var/run/docker.sock -v hawk-ai:/hawk ghcr.io/cxsmtp/hk-installer:0.3.24");
  assert.match(updaterCallout(updater, null), /set HAWK_RELEASE in deploy\/.env/);
});

test("the one-container install: the commands come for Podman first and Docker second, and self-update turns them into Update now", async () => {
  const { applianceCommandVariants, selfUpdates, selfUpdateReason, versionRow, installerVariants } = await loadUpdates();
  const appliance = {
    container: "hawk-ai",
    volume: "hawk-ai",
    image: "ghcr.io/cxsmtp/hk-appliance",
    commands: [],
    commandTemplate: ["docker pull ghcr.io/cxsmtp/hk-appliance:{tag}", "docker stop -t 60 hawk-ai && docker rm hawk-ai && docker run -d --name hawk-ai ghcr.io/cxsmtp/hk-appliance:{tag}"],
    commandTemplates: {
      podman: ["podman pull ghcr.io/cxsmtp/hk-appliance:{tag}", "podman stop -t 60 hawk-ai && podman rm hawk-ai && podman run -d --name hawk-ai ghcr.io/cxsmtp/hk-appliance:{tag}"],
      docker: ["docker pull ghcr.io/cxsmtp/hk-appliance:{tag}", "docker stop -t 60 hawk-ai && docker rm hawk-ai && docker run -d --name hawk-ai ghcr.io/cxsmtp/hk-appliance:{tag}"],
    },
    restart: "docker restart -t 60 hawk-ai",
    running: "0.2.0",
    selfUpdate: { available: false, reason: "Hawk AI can't reach the container engine on this machine: the container was started without the engine's socket (/run/hawk/engine.sock).", engine: "", enable: [], hostAutomation: [] },
  };
  const variants = applianceCommandVariants(appliance, "0.3.0");
  assert.deepEqual(variants.map((v) => v.label), ["Podman", "Docker"]);
  assert.equal(variants[0].lines[0], "podman pull ghcr.io/cxsmtp/hk-appliance:0.3.0");
  assert.equal(variants[1].lines[0], "docker pull ghcr.io/cxsmtp/hk-appliance:0.3.0");
  assert.ok(applianceCommandVariants(appliance, "$(id)").every((v) => v.lines.every((l) => !l.includes("$(id)"))));
  // An older API sends Docker's only: Podman's are the same words.
  const older = applianceCommandVariants({ commandTemplate: appliance.commandTemplate }, "latest");
  assert.equal(older[0].lines[0], "podman pull ghcr.io/cxsmtp/hk-appliance:latest");
  const off = { mode: "appliance", appliance, running: { version: "0.2.0", label: "" }, failed: [], updater: { ...updater, connected: true, manages: false } };
  assert.equal(selfUpdates(off), false);
  assert.match(selfUpdateReason(appliance), /^Hawk AI can't reach the container engine on this machine/);
  assert.match(selfUpdateReason(null), /can't reach the container engine/);
  assert.equal(versionRow(version("0.3.0"), off).action, "commands");
  const on = { ...off, appliance: { ...appliance, selfUpdate: { ...appliance.selfUpdate, available: true, reason: "" } }, updater };
  assert.equal(selfUpdates(on), true);
  assert.equal(versionRow(version("0.3.0"), on).action, "update");
  assert.equal(versionRow(version("0.1.0"), on).action, "rollback");
  const installer = { commandTemplate: "podman run x:{tag}", commandTemplates: { podman: "podman run x:{tag}", docker: "docker run x:{tag}" } };
  assert.deepEqual(installerVariants(installer, "1.2.3").map((v) => [v.label, v.lines[0]]), [["Podman", "podman run x:1.2.3"], ["Docker", "docker run x:1.2.3"]]);
});

test("the page shows every host command in tabs, Podman first, each line with a Copy button, and why self-update is off", () => {
  const page = source("app/settings/updates/page.tsx");
  assert.match(page, /import \{ CommandTabs \} from "@\/components\/command-tabs"/);
  for (const ui of ["appliance-commands", "self-update-commands", "host-automation-commands", "installer-update"]) assert.ok(page.includes(`ui="${ui}"`), ui);
  assert.match(page, /data-ui="self-update-reason"/);
  assert.match(page, /rootless Podman/);
  assert.doesNotMatch(page, /Not in one container/);
  const tabs = source("components/command-tabs.tsx");
  assert.match(tabs, /<CopyButton text=\{line\}/);
  assert.match(tabs, /role="tablist"/);
  assert.match(source("components/copy-button.tsx"), /export function CopyButton/);
});

test("while Hawk AI starts, the page says so and asks again by itself, with Try again; never a bare API 502", async () => {
  const { isStartingUp, STARTING_RETRY_MS } = await loadUpdates();
  for (const status of [0, 502, 503, 504]) assert.equal(isStartingUp({ status }), true, status);
  assert.equal(isStartingUp(new TypeError("Failed to fetch")), true);
  for (const status of [400, 401, 403, 404, 500]) assert.equal(isStartingUp({ status }), false, status);
  assert.equal(isStartingUp(null), false);
  assert.equal(STARTING_RETRY_MS, 5000);
  const page = source("app/settings/updates/page.tsx");
  assert.match(page, /setStarting\(isStartingUp\(error\)\)/);
  assert.match(page, /setTimeout\(\(\) => void load\(\), STARTING_RETRY_MS\)/);
  assert.match(page, /"Hawk AI is starting: retrying…"/);
  assert.match(page, /data-ui="updates-retry" onClick=\{\(\) => void load\(\)\}/);
  assert.doesNotMatch(page, /API \$\{/);
});
