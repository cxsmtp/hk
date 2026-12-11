import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Protection modes (Monitor / Mask / Block), per-app policies and "Create policy" from traffic in the console.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const lib = source("lib/protection-modes.ts");
const api = source("lib/api.ts");
const general = source("app/settings/general/page.tsx");
const appPanel = source("components/shadow-ai/app-protection-panel.tsx");
const accountPanel = source("components/shadow-ai/account-identity-panel.tsx");
const accountLib = source("lib/account-identity.ts");
const discovery = source("app/discovery/applications/page.tsx");
const guideTopic = source("lib/guide/topics/protection-modes.ts");

test("the mode semantics are stated once and used by the console", () => {
  assert.match(lib, /id: "monitor"[\s\S]*?Record only/);
  assert.match(lib, /id: "mask"[\s\S]*?placeholders/);
  assert.match(lib, /id: "block"[\s\S]*?Full enforcement/);
  assert.match(lib, /The default when the extension is installed/);
  // Monitor never blocks a file; Mask cannot mask one, so a blocked upload stays blocked.
  assert.match(lib, /id: "monitor"[\s\S]*?file uploads are not blocked/);
  assert.match(lib, /id: "mask"[\s\S]*?A file can't be masked, so a file upload a rule blocks is still blocked/);
  assert.match(guideTopic, /\["Mask", [^\n]*A file can't be masked/);
  assert.match(lib, /\{ id: "company_only", label: "Company accounts only" \}/);
  assert.match(lib, /\{ id: "any", label: "Any account" \}/);
  assert.match(lib, /\{ id: "blocked", label: "Block entirely" \}/);
});

test("the protection API client covers the mode, the per-app table, suggestions and creation from traffic", () => {
  for (const call of ['"/protection/mode"', '"/protection/apps"', "/protection/apps/${encodeURIComponent(app)}`", "/suggestion`", "/from-traffic`"]) {
    assert.ok(api.includes(call), call);
  }
  assert.match(api, /updateProtectionMode:[\s\S]*?method: "PUT"/);
  assert.match(api, /updateAppProtection:[\s\S]*?method: "PUT"/);
  assert.match(api, /createAppPolicyFromTraffic:[\s\S]*?method: "POST"/);
});

test("Settings → General chooses Monitor, Mask or Block instead of an enforce switch", () => {
  assert.doesNotMatch(general, /name="enforce"/);
  assert.match(general, /type="radio" name="protection_mode"/);
  assert.match(general, /PROTECTION_MODES\.map/);
  assert.match(general, /wanted === "block" && !\(await askConfirm\(/);
  assert.match(general, /ALWAYS_ENFORCED_NOTE/);
});

test("Shadow AI has one row per AI app with mode, accounts, what was observed and how the account is known", () => {
  assert.match(accountPanel, /<AppProtectionPanel \/>/);
  assert.match(appPanel, /api\.listAppProtection\(\)/);
  assert.match(appPanel, /api\.updateAppProtection\(row\.app, change\)/);
  assert.match(appPanel, /aria-label=\{`Protection mode for \$\{row\.label\}`\}/);
  assert.match(appPanel, /aria-label=\{`Accounts allowed for \$\{row\.label\}`\}/);
  assert.match(appPanel, /<option value="inherit">Company-wide/);
  assert.match(appPanel, /accountDetectionNote\(row\)/);
  assert.match(lib, /Classified by site only: the signed-in account is not visible/);
  assert.match(appPanel, /Create from traffic/);
  assert.match(appPanel, /api\.createAppPolicyFromTraffic\(suggestion\.app, suggestion\.suggested\)/);
  for (const app of ["perplexity", "mistral", "deepseek", "grok", "meta_ai"]) assert.match(accountLib, new RegExp(`id: "${app}"`));
  assert.match(accountLib, /id: "deepseek", label: "DeepSeek", supportsWorkspaceIds: false, hostOnly: true/);
  assert.doesNotMatch(accountPanel, /enforce mode; discovery mode only warns/);
});

test("AI tools counts distinct users and creates a policy from traffic", () => {
  assert.match(discovery, /app\.users_distinct \?\? "-"/);
  assert.doesNotMatch(discovery, /app\.last_seen_at\),\s*app\.findings_total,/);
  assert.match(discovery, /api\.getAppPolicySuggestion\(appKeyForDiscoveryApp\(app\)\)/);
  assert.match(discovery, /api\.createAppPolicyFromTraffic\(policyDraft\.suggestion\.app, \{ mode: policyDraft\.mode, access: policyDraft\.access \}\)/);
  assert.match(discovery, /Create policy from traffic/);
  assert.match(discovery, /policyDraft\.suggestion\.summary/);
});

test("the guide explains the modes, the migration and the per-app policies", () => {
  for (const text of ["Monitor", "Mask", "Block entirely", "Company accounts only", "discovery mode is now in **Monitor**", "enforce mode is in **Block**", "Classified by site only"]) {
    assert.ok(guideTopic.includes(text), text);
  }
});
