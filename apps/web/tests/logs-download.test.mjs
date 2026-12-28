import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load() {
  const result = ts.transpileModule(source("lib/logs-download.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("the choices are 1, 3, 7 and 15 days, 15 by default and at most", async () => {
  const { LOG_DAY_CHOICES, DEFAULT_LOG_DAYS, clampLogDays, logDaysLabel } = await load();
  assert.deepEqual([...LOG_DAY_CHOICES], [1, 3, 7, 15]);
  assert.equal(DEFAULT_LOG_DAYS, 15);
  assert.equal(clampLogDays(30), 15);
  assert.equal(clampLogDays(0), 1);
  assert.equal(clampLogDays(5), 3);
  assert.equal(clampLogDays("x"), 15);
  assert.equal(logDaysLabel(1), "Last 24 hours");
  assert.equal(logDaysLabel(7), "Last 7 days");
});

test("the file name comes from the server, or is made safely", async () => {
  const { logsFileName } = await load();
  assert.equal(logsFileName('attachment; filename="hawk-ai-logs-20261228T120000Z-15d.zip"', 15), "hawk-ai-logs-20261228T120000Z-15d.zip");
  assert.equal(logsFileName('attachment; filename="../../evil.sh"', 3, new Date("2026-12-28T12:00:00Z")), "hawk-ai-logs-20261228T120000Z-3d.zip");
  assert.equal(logsFileName(null, 99, new Date("2026-12-28T12:00:00Z")), "hawk-ai-logs-20261228T120000Z-15d.zip");
});

test("Logs is the last item of the left menu, for those who hold logs.download", async () => {
  const { canDownloadLogs } = await load();
  assert.equal(canDownloadLogs(["logs.download"]), true);
  assert.equal(canDownloadLogs(["audit.view"]), false);
  assert.equal(canDownloadLogs(null), false);
  const sidebar = source("components/sidebar.tsx");
  assert.match(sidebar, /data-ui="sidebar-logs"/);
  assert.match(sidebar, /href="\/logs"/);
  // After the specialist tools: the very bottom of the menu.
  assert.ok(sidebar.indexOf('data-ui="sidebar-logs"') > sidebar.indexOf("{specialistLinks}"));
  const page = source("app/logs/page.tsx");
  assert.match(page, /api\.downloadLogs\(/);
  assert.match(page, /LOG_DAY_CHOICES/);
});

test("Logs is core: no licence module owns it", async () => {
  const licence = source("lib/licence.ts");
  assert.doesNotMatch(licence, /\["\/logs"/);
});
