import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const panel = readFileSync("src/components/shadow-ai/account-identity-panel.tsx", "utf8");
const shadowPage = readFileSync("src/app/shadow-ai/page.tsx", "utf8");
const lib = readFileSync("src/lib/account-identity.ts", "utf8");
const api = readFileSync("src/lib/api.ts", "utf8");
const surface = readFileSync("src/app/surface-coverage/page.tsx", "utf8");
const discovery = readFileSync("src/components/discovery/discovery-scan-operations.tsx", "utf8");
const interaction = readFileSync("src/app/interaction-security/page.tsx", "utf8");

test("Shadow AI shows the account type per person and app, from the account-identity API", () => {
  assert.match(shadowPage, /<AccountIdentityPanel \/>/);
  assert.match(api, /"\/account-identity\/policy"/);
  assert.match(api, /\/account-identity\/observations/);
  assert.match(panel, /"Person", "App", "Account type", "Account domain", "Plan", "Why", "Detected from", "Action", "Last seen"/);
  assert.match(panel, /never the address, a token or a prompt/);
});

test("the policy UI edits corporate domains, approved workspaces and the per-app personal-account action", () => {
  assert.match(panel, /Corporate email domains/);
  assert.match(panel, /Approved workspace \/ organization ids/);
  assert.match(panel, /<option value="block">Block<\/option>/);
  assert.match(panel, /<option value="warn">Warn<\/option>/);
  assert.match(panel, /api\.saveAccountIdentityPolicy\(body\)/);
  for (const app of ["chatgpt", "claude", "gemini", "copilot", "m365_copilot"]) {
    assert.match(lib, new RegExp(`id: "${app}"`));
  }
});

test("gateway headers are labelled as not enforced by Hawk", () => {
  assert.match(panel, /Not enforced by Hawk/);
  assert.match(panel, /Advisory until applied in your gateway/);
  assert.match(panel, /hawk_proxy_limitation/);
  assert.doesNotMatch(panel, /Enforced by Hawk proxy/);
});

test("surface coverage no longer claims account hints or a blanket Inline now", () => {
  assert.doesNotMatch(surface, /Inline now/);
  assert.doesNotMatch(surface, /account hints/);
  assert.doesNotMatch(discovery, /account hints/);
  assert.match(surface, /Inline in managed browsers/);
  assert.match(surface, /Redact-and-send with typed placeholders/);
  assert.match(surface, /Personal vs corporate account detection/);
});

test("interaction security counts warnings and gateway redactions separately", () => {
  assert.doesNotMatch(interaction, /Warn \/ Redact/);
  assert.match(interaction, /label: "Warned"/);
  assert.match(interaction, /label: "Redacted \(gateway\)"/);
});
