import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// Console → QuickScan (apps/api/app/services/quickscan_service.py): the page, its helpers, the API calls and the menu.
registerProductionAliases();
const qs = await import("../src/lib/quickscan.ts");
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

const check = (id, status, severity = "high", extra = {}) => ({
  id,
  pillar: id.startsWith("browser") || id.startsWith("data") || id.startsWith("policy") ? "browser" : id.startsWith("shadow") ? "shadow" : id.startsWith("agent") ? "agent" : null,
  title: id,
  weight: 2,
  status,
  severity,
  summary: "",
  source: { label: "s", connected: status !== "not_checked" },
  evidence: {},
  items: [],
  remediation: {},
  connect: status === "not_checked" ? { label: "connect GitHub", href: "/integrations" } : null,
  fixes: [],
  ...extra,
});

test("statuses map to chips and labels, with not checked never shown as a pass", () => {
  assert.deepEqual(Object.keys(qs.STATUS_LABELS).sort(), ["fail", "not_checked", "pass", "warn"]);
  assert.equal(qs.STATUS_LABELS.not_checked, "Not checked");
  assert.equal(qs.STATUS_CHIP.pass, "ok");
  assert.equal(qs.STATUS_CHIP.fail, "bad");
  assert.notEqual(qs.STATUS_CHIP.not_checked, qs.STATUS_CHIP.pass);
});

test("findings sort worst first and group by pillar", () => {
  const rows = [check("agent.mcp", "pass"), check("agent.github", "not_checked"), check("agent.oauth", "fail", "medium"), check("shadow.apps", "warn"), check("agent.x", "fail", "critical")];
  assert.deepEqual(qs.sortChecks(rows).map((c) => c.id), ["agent.x", "agent.oauth", "shadow.apps", "agent.github", "agent.mcp"]);
  assert.deepEqual(qs.checksOfPillar(rows, "agent").map((c) => c.id), ["agent.x", "agent.oauth", "agent.github", "agent.mcp"]);
  assert.deepEqual(qs.PILLAR_ORDER, ["browser", "shadow", "agent"]);
});

test("score bands and the dial's arc", () => {
  assert.equal(qs.scoreBand(null), "none");
  assert.equal(qs.scoreBand(90), "good");
  assert.equal(qs.scoreBand(60), "fair");
  assert.equal(qs.scoreBand(40), "poor");
  assert.equal(qs.scoreBand(10), "critical");
  const empty = qs.dialDash(null);
  assert.equal(empty.dash, `0 ${empty.circumference}`);
  const half = qs.dialDash(50);
  assert.equal(Number(half.dash.split(" ")[0]), Math.round((half.circumference / 2) * 100) / 100);
  assert.equal(qs.dialDash(140).dash.split(" ")[0], String(qs.dialDash(100).circumference));
});

test("progress text for each run state", () => {
  assert.match(qs.progressText(null), /No scan yet/);
  assert.equal(qs.progressText({ status: "queued", dispatch: "worker", error: "", durationSeconds: null }), "Queued for the worker…");
  assert.equal(qs.progressText({ status: "running", dispatch: "worker", error: "", durationSeconds: null }), "Scanning your sources…");
  assert.equal(qs.progressText({ status: "failed", dispatch: "worker", error: "Boom.", durationSeconds: null }), "Boom.");
  assert.equal(qs.progressText({ status: "completed", dispatch: "inline", error: "", durationSeconds: 0.4 }), "Completed in under a second (ran on the API server).");
  assert.equal(qs.progressText({ status: "completed", dispatch: "worker", error: "", durationSeconds: 12.2 }), "Completed in 12 s.");
  assert.equal(qs.isRunning({ status: "queued" }), true);
  assert.equal(qs.isRunning({ status: "completed" }), false);
});

test("fix bodies: data policies carry a valid mode, apply carries confirm", () => {
  const dlp = check("data.sensitive", "fail", "critical", { fixes: [{ action: "enforce_dlp", target: "credit_card", label: "x", modes: ["block", "redact"] }] });
  assert.deepEqual(qs.fixBody(dlp, dlp.fixes[0], "redact"), { checkId: "data.sensitive", action: "enforce_dlp", target: "credit_card", mode: "redact" });
  assert.equal(qs.fixBody(dlp, dlp.fixes[0], "allow").mode, "block");
  const app = check("shadow.apps", "fail", "high", { fixes: [{ action: "block_app", target: "deepseek", label: "Block" }, { action: "warn_app", target: "deepseek", label: "Warn" }] });
  assert.deepEqual(qs.fixBody(app, app.fixes[0], undefined, true), { checkId: "shadow.apps", action: "block_app", target: "deepseek", confirm: true });
  assert.equal(qs.fixesFor(app, "deepseek").length, 2);
  assert.equal(qs.fixesFor(app, "other").length, 0);
  assert.equal(qs.mutatingFix("block_app"), true);
  assert.equal(qs.mutatingFix("enforce_dlp"), true);
  assert.equal(qs.mutatingFix("show_deploy"), false);
  assert.equal(qs.mutatingFix("open_revoke"), false);
});

test("Approve is a fix that changes something, and applying carries the preview's id", () => {
  const app = check("shadow.apps", "fail", "high", {
    fixes: [
      { action: "approve_app", target: "openai_chatgpt", label: "Approve OpenAI ChatGPT" },
      { action: "warn_app", target: "openai_chatgpt", label: "Warn on OpenAI ChatGPT" },
      { action: "block_app", target: "openai_chatgpt", label: "Block OpenAI ChatGPT" },
    ],
  });
  assert.equal(qs.mutatingFix("approve_app"), true);
  assert.deepEqual(qs.fixBody(app, app.fixes[0]), { checkId: "shadow.apps", action: "approve_app", target: "openai_chatgpt" });
  assert.deepEqual(qs.fixBody(app, app.fixes[0], undefined, true, "p-1"), { checkId: "shadow.apps", action: "approve_app", target: "openai_chatgpt", confirm: true, previewId: "p-1" });
  // A preview call never carries a preview id.
  assert.equal(qs.fixBody(app, app.fixes[0], undefined, false, "p-1").previewId, undefined);
  assert.deepEqual(app.fixes.map((f) => qs.fixTone(f.action)), ["primary", "", "danger"]);
  assert.equal(qs.fixTone("show_deploy"), "ghost");
});

test("before/after lines and the report file name", () => {
  assert.deepEqual(qs.changeLine({ id: "a", title: "a", before: "fail", after: "pass", change: "improved" }), { text: "Fail → Pass", tone: "ok" });
  assert.deepEqual(qs.changeLine({ id: "a", title: "a", before: "pass", after: "warn", change: "regressed" }), { text: "Pass → Warn", tone: "bad" });
  assert.equal(qs.changeLine({ id: "a", title: "a", before: null, after: "pass", change: "new" }).text, "— → Pass");
  assert.equal(qs.reportFileName({ id: "abcdef123456", finishedAt: "2026-11-29T10:15:00Z" }, "html"), "hawk-quickscan-202611291015.html");
  assert.equal(qs.reportFileName({ id: "abcdef123456", finishedAt: null }, "json"), "hawk-quickscan-abcdef12.json");
});

test("item lines never need raw content: keys show fingerprint and location", () => {
  assert.equal(qs.itemLine({ kind: "api_key", provider: "openai", fingerprint: "ab12", location: "acme/api:a.py line 3" }), "openai key #ab12 at acme/api:a.py line 3");
  assert.equal(qs.itemLine({ category: "credit_card", label: "Payment card numbers", hits: 2, blocked: 0, controlled: false }), "Payment card numbers: 2 detections, 0 blocked");
  assert.match(qs.itemLine({ name: "DeepSeek Chat", riskTier: "HIGH", decision: "discovered", accountType: "personal", users: 7 }), /DeepSeek Chat · HIGH · discovered · personal account · 7 users/);
  assert.match(qs.itemLine({ key: "openai_chatgpt", name: "openai_chatgpt", label: "OpenAI ChatGPT", riskTier: "HIGH", decision: "discovered" }), /^OpenAI ChatGPT · HIGH · discovered/);
  assert.equal(qs.itemLine({ category: "credit_card", label: "Payment card numbers", hits: 1, blocked: 1, controlled: false, blockedWithoutPolicy: true }), "Payment card numbers: 1 detections, 1 blocked · by the extension's built-in check, no policy yet");
  assert.equal(qs.itemLine({ category: "credit_card", label: "Payment card numbers", hits: 1, blocked: 1, controlled: true }), "Payment card numbers: 1 detections, 1 blocked · controlled by policy");
  assert.match(qs.itemLine({ device: "laptop-1", state: "stale", lastHeartbeat: "2026-11-26T10:00:00Z" }), /laptop-1: stale, last heartbeat 2026-11-26 10:00/);
  assert.match(qs.itemLine({ kind: "api_host", host: "api.openai.com", provider: "OpenAI", calls: 3, ungoverned: 3 }), /outside the gateway/);
});

test("the QuickScan page: run, progress, dial, pillars, findings, not-checked CTAs, Fix now with preview and confirmation, export", () => {
  assert.ok(existsSync(new URL("../src/app/quickscan/page.tsx", import.meta.url)));
  const page = source("app/quickscan/page.tsx");
  for (const needle of [
    'data-ui="quickscan"',
    'data-ui="quickscan-run"',
    'data-ui="quickscan-progress"',
    'data-ui="quickscan-dial"',
    'data-ui="quickscan-pillars"',
    'data-ui="quickscan-findings"',
    'data-ui="quickscan-connect"',
    'data-ui="quickscan-fix"',
    'data-ui="quickscan-fix-preview"',
    'data-ui="quickscan-fix-confirm"',
    'data-ui="quickscan-compare"',
    'data-ui="quickscan-export"',
    "api.runQuickScan()",
    "api.getQuickScan(",
    "api.compareQuickScan(",
    "api.previewQuickScanFix(",
    "api.applyQuickScanFix(",
    "api.quickScanReport(",
    "Rescan",
    "Evidence source:",
    "Connect:",
  ]) {
    assert.ok(page.includes(needle), needle);
  }
  assert.match(page, /<AppShell>/);
  assert.match(page, /import "\.\.\/settings\/ftr-settings\.css"/);
  // The apply button only exists for fixes that change something, and only enables for those allowed to.
  assert.match(page, /preview\.data\.mutates \? \(\s*<button className="btn primary" type="button" disabled=\{busy \|\| !preview\.data\.mayApply \|\| !preview\.data\.previewId\}/);
  // Confirming sends the id of the dry run the person read.
  assert.match(page, /api\.applyQuickScanFix\(run\.id, fixBody\(preview\.check, preview\.offer, mode\), preview\.data\.previewId\)/);
  // No permission key or other internal name in what the person reads.
  assert.ok(!page.includes("{preview.data.permission} is needed"));
  const css = source("app/quickscan/quickscan.css");
  assert.match(css, /@media \(max-width: 760px\)/);
  assert.match(css, /\.qs-findings thead \{ display: none; \}/);
});

test("the API client, the menu entry and the route ledger", () => {
  const api = source("lib/api.ts");
  for (const needle of ['"/quickscan/run"', '"/quickscan/runs"', "/fixes/preview", "/compare", "/report?format=${format}", "confirm: true, previewId"]) {
    assert.ok(api.includes(needle), needle);
  }
  const navigation = source("lib/navigation.ts");
  assert.match(navigation, /href: "\/quickscan", label: "QuickScan"/);
  const ledger = JSON.parse(readFileSync(new URL("../../../docs/audits/2026-09-28-platform-ux/route-ledger.json", import.meta.url), "utf8"));
  assert.ok(ledger.some((entry) => entry.route === "/quickscan"));
});
