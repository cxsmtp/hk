import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

async function loadModule(path) {
  const source = readFileSync(new URL(path, import.meta.url), "utf8");
  const result = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    reportDiagnostics: true,
  });
  const errors = (result.diagnostics || []).filter((diagnostic) => diagnostic.category === ts.DiagnosticCategory.Error);
  assert.deepEqual(errors, []);
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("the Defender panel has the six tabs and lists the pull's items on three of them", async () => {
  const { DEFENDER_TABS, TAB_ITEM_TYPE } = await loadModule("../src/lib/defender-console.ts");
  assert.deepEqual(DEFENDER_TABS.map((tab) => tab.key), ["status", "coverage", "indicators", "ai_apps", "cves", "alerts"]);
  assert.deepEqual(TAB_ITEM_TYPE, { ai_apps: "ai_app", cves: "vulnerability", alerts: "endpoint_alert" });
});

test("the coverage query and headline", async () => {
  const { coverageQuery, coverageHeadline } = await loadModule("../src/lib/defender-console.ts");
  assert.equal(coverageQuery({ platform: "", includeServers: false, search: "" }), "");
  assert.equal(coverageQuery({ platform: "macos", includeServers: true, search: " fin " }, "csv"), "platform=macos&include_servers=true&search=fin&format=csv");
  assert.deepEqual(coverageHeadline({ active: 40, percent: 30, summary: "12 of 40 active Defender devices have Hawk AI (30%)." }), { text: "12 of 40 active Defender devices have Hawk AI (30%).", tone: "bad" });
  assert.equal(coverageHeadline({ active: 20, percent: 96, summary: "x" }).tone, "ok");
  assert.equal(coverageHeadline({ active: 20, percent: 80, summary: "x" }).tone, "warn");
  assert.equal(coverageHeadline(null).tone, "none");
});

test("the preview line says what a sync will add, change and remove", async () => {
  const { previewLine, syncTone } = await loadModule("../src/lib/defender-console.ts");
  assert.equal(previewLine({ add: 3, change: 1, remove: 2, renew: 0, unchanged: 4 }), "Will add 3 · change 1 · remove 2.");
  assert.equal(previewLine({ add: 0, change: 0, remove: 0, renew: 5, unchanged: 4 }), "Defender already matches Hawk AI's decisions (renew 5 before they expire).");
  assert.equal(previewLine(null), "Nothing computed yet.");
  assert.equal(syncTone("needs_preview"), "warn");
  assert.equal(syncTone("failed"), "bad");
});

test("settings go to the API bounded, device groups split on commas and lines", async () => {
  const { settingsPayload } = await loadModule("../src/lib/defender-console.ts");
  const body = settingsPayload({ enabled: true, block: true, warn: false, audit: false, generate_alert: false, expiry_days: 900, preview_threshold: -3, device_groups: "Finance, Sales\nHR,," });
  assert.deepEqual(body, { enabled: true, block: true, warn: false, audit: false, generate_alert: false, expiry_days: 365, preview_threshold: 0, device_groups: ["Finance", "Sales", "HR"] });
});

test("Ti.ReadWrite.All reads as not needed while sending blocks is off", async () => {
  const { defenderRowState, defenderMissing } = await loadModule("../src/lib/defender-status.ts");
  const row = { part: "indicators", label: "Send Hawk AI blocks to Defender", api: "WindowsDefenderATP", permission: "Ti.ReadWrite.All", required: false, granted: false, status: "off" };
  assert.deepEqual(defenderRowState(row, "on"), { tone: "off", text: "Needed only to send Hawk AI blocks to Defender (off)" });
  assert.equal(defenderRowState({ ...row, granted: true, status: "on" }, "on").tone, "ok");
  assert.deepEqual(defenderMissing({ endpoint_api: "on", permissions: [row] }), []);
});

test("the panel is on the Defender connector, and the rollout page shows the coverage line", () => {
  const page = readFileSync(new URL("../src/app/integrations/page.tsx", import.meta.url), "utf8");
  assert.match(page, /<DefenderConsole connector=\{microsoftRepairTarget\} \/>/);
  const devices = readFileSync(new URL("../src/app/deploy/devices/page.tsx", import.meta.url), "utf8");
  assert.match(devices, /<DefenderCoverageLine \/>/);
  const panel = readFileSync(new URL("../src/components/integrations/defender-console.tsx", import.meta.url), "utf8");
  for (const words of ["Send Hawk AI blocks to Defender", "Approve and sync", "Export CSV", "Include servers"]) assert.ok(panel.includes(words), words);
});
