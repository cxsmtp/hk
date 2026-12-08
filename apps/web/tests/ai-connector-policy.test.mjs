import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// Policies → AI connectors (apps/api/app/api/routers/ai_connectors.py; extension/src/ai-connector-guard.ts).
registerProductionAliases();
const lib = await import("../src/lib/ai-connector-policy.ts");
const qs = await import("../src/lib/quickscan.ts");
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const panel = source("components/policies/ai-connector-policy-panel.tsx");
const policies = source("app/policies/page.tsx");
const api = source("lib/api.ts");

test("the Policies page shows the AI connectors panel after the AI use notice, with a link to it", () => {
  assert.match(policies, /<AiConnectorPolicyPanel \/>/);
  assert.match(policies, /\["#ai-connectors", "AI connectors"\]/);
  assert.ok(policies.indexOf("<AiUseNoticePanel />") < policies.indexOf("<AiConnectorPolicyPanel />"));
  assert.match(panel, /id="ai-connectors"/);
});

test("the policy is read and saved, and attempts listed, through /ai-connector-policy", () => {
  assert.match(api, /request<AiConnectorPolicyView>\("\/ai-connector-policy"\)/);
  assert.match(api, /"\/ai-connector-policy", \{ method: "PUT"/);
  assert.match(api, /`\/ai-connector-policy\/attempts\?limit=\$\{limit\}`/);
  assert.match(panel, /api\.saveAiConnectorPolicy\(policyBody\(next\)\)/);
});

test("the panel edits the default, each data source and per-app exceptions, and links to revoking access", () => {
  assert.match(panel, /aria-label="Default AI connector action"/);
  assert.match(panel, /aria-label=\{`AI connector action for \$\{source\.label\}`\}/);
  assert.match(panel, /Add exception/);
  assert.match(panel, /href=\{source\.revoke\.href\}/);
  assert.match(panel, /Sign in with Google/);
  assert.match(panel, /Changes are recorded in the audit log/);
});

test("the action is the AI app's rule, then the data source's, then the default (warn)", () => {
  const policy = {
    enabled: true,
    default_action: "warn",
    source_actions: { google_drive: "block" },
    app_actions: { gemini: { google_drive: "allow" } },
  };
  assert.equal(lib.DEFAULT_CONNECTOR_ACTION, "warn");
  assert.equal(lib.effectiveConnectorAction(policy, "google_drive", "gemini"), "allow");
  assert.equal(lib.effectiveConnectorAction(policy, "google_drive", "chatgpt"), "block");
  assert.equal(lib.effectiveConnectorAction(policy, "gmail", "chatgpt"), "warn");
  assert.equal(lib.effectiveConnectorAction({ ...policy, enabled: false }, "google_drive"), "allow");
});

test("the saved body drops empty exceptions and unknown actions", () => {
  assert.deepEqual(
    lib.policyBody({
      enabled: true,
      default_action: "block",
      source_actions: { gmail: "allow", box: "" },
      app_actions: { claude: {}, chatgpt: { github: "warn", slack: "maybe" } },
    }),
    { enabled: true, default_action: "block", source_actions: { gmail: "allow" }, app_actions: { chatgpt: { github: "warn" } } },
  );
  assert.equal(lib.attemptProceeded("warn_continued"), true);
  assert.equal(lib.attemptProceeded("allow"), true);
  assert.equal(lib.attemptProceeded("block"), false);
  assert.equal(lib.attemptProceeded("warn_cancelled"), false);
});

test("QuickScan names a connector item by data source and AI app", () => {
  assert.equal(
    qs.itemLine({ key: "chatgpt:gmail", aiApp: "ChatGPT", dataSource: "Gmail", connected: 1, blocked: 2, warned: 1, users: 3 }),
    "Gmail → ChatGPT: 1 connected, 3 blocked or stopped at the warning · 3 users",
  );
});
