import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

// Deployments → AI sites (app/deploy/ai-sites, lib/extension-ai-sites.ts; apps/api/app/api/routers/extension_ai_sites.py).
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const lib = await load("lib/extension-ai-sites.ts");

const site = (overrides = {}) => ({
  appId: "deepseek", name: "DeepSeek", kind: "builtin", scope: null, enabled: true,
  hostPatterns: ["https://chat.deepseek.com/*"], inputSelectors: [], sendSelectors: [], uploadSelectors: [],
  updatedAt: null, updatedBy: "", ...overrides,
});

test("the status of a site says built in or custom, on or off, and for which workspaces", () => {
  assert.equal(lib.siteStatus(site()), "Built in");
  assert.equal(lib.siteStatus(site({ enabled: false, scope: "workspace" })), "Built in · off (generic profile)");
  assert.equal(lib.siteStatus(site({ kind: "custom", scope: "workspace" })), "Custom · this workspace");
  assert.equal(lib.siteStatus(site({ kind: "custom", scope: "server", enabled: false })), "Custom · off · every workspace");
});

test("hosts read as typed, and the form sends only what was filled in", () => {
  assert.equal(lib.hostLabel("https://chat.deepseek.com/*"), "chat.deepseek.com");
  assert.equal(lib.hostLabel("https://huggingface.co/chat*"), "huggingface.co/chat");
  assert.deepEqual(lib.newSiteBody({ name: " Corp ", hosts: "a.example.com\nb.example.com, c.example.com", input: "", send: "button[aria-label='Send, now']", upload: "", serverWide: false }), {
    name: "Corp",
    host_patterns: ["a.example.com", "b.example.com", "c.example.com"],
    send_selectors: ["button[aria-label='Send, now']"],
  });
  assert.equal(lib.newSiteBody({ name: "X", hosts: "x.example.com", input: "", send: "", upload: "", serverWide: true }).scope, "server");
  assert.deepEqual(JSON.parse(lib.runtimeAllowedHostsSnippet("abc", ["*://chat.deepseek.com"])), { abc: { runtime_allowed_hosts: ["*://chat.deepseek.com"] } });
});

test("the page is under Deployments, admin-only for changes, and calls the API it names", () => {
  const page = source("app/deploy/ai-sites/page.tsx");
  const api = source("lib/api.ts");
  const nav = source("lib/navigation.ts");
  assert.ok(nav.includes('{ href: "/deploy/ai-sites", label: "AI sites"'));
  assert.ok(page.includes("view?.canManage") && page.includes("Manage deployments permission"));
  for (const call of ["api.aiSites()", "api.addAiSite(", "api.updateAiSite(", "api.removeAiSite("]) assert.ok(page.includes(call), call);
  for (const route of ['"/extension/ai-sites"', "`/extension/ai-sites/${encodeURIComponent(appId)}`"]) assert.ok(api.includes(route), route);
  assert.ok(page.includes("https://docs.cyquake.com/t/browser-extension-rollout"));
});
