import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

import { mayOpen, settingsNav } from "../src/lib/settings-menu.mjs";

// The provider console (HK-00.03.78): src/lib/provider.ts, the /provider page, the banner, Settings → Provider access.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLib() {
  const code = source("lib/provider.ts").replace(/^import .*$/m, "const getSession = () => null; const setSession = () => {};");
  const result = ts.transpileModule(code, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("the countdown reads mm:ss, and h:mm:ss past an hour", async () => {
  const { countdown } = await loadLib();
  assert.equal(countdown(0), "00:00");
  assert.equal(countdown(65), "01:05");
  assert.equal(countdown(3599), "59:59");
  assert.equal(countdown(3600), "1:00:00");
  assert.equal(countdown(-5), "00:00");
});

test("a reason is 8 to 500 characters once trimmed", async () => {
  const { validReason } = await loadLib();
  assert.equal(validReason("  short "), false);
  assert.equal(validReason("Ticket CQ-1"), true);
  assert.equal(validReason("x".repeat(501)), false);
});

test("the tenant table filters by name, status and attention", async () => {
  const { filterTenants } = await loadLib();
  const rows = [
    { name: "Alpha Bank", slug: "alpha", active: true, openCritical: 0, connectorErrors: 0, people: 3, seatCap: 10 },
    { name: "Beta", slug: "beta-co", active: false, openCritical: 0, connectorErrors: 0, people: 1, seatCap: 10 },
    { name: "Gamma", slug: "gamma", active: true, openCritical: 2, connectorErrors: 0, people: 1, seatCap: null },
    { name: "Delta", slug: "delta", active: true, openCritical: 0, connectorErrors: 0, people: 10, seatCap: 10 },
  ];
  assert.deepEqual(filterTenants(rows, "alpha", "all").map((r) => r.slug), ["alpha"]);
  assert.deepEqual(filterTenants(rows, "", "suspended").map((r) => r.slug), ["beta-co"]);
  assert.deepEqual(filterTenants(rows, "", "attention").map((r) => r.slug), ["gamma", "delta"]);
  assert.equal(filterTenants(rows, "", "active").length, 3);
});

test("Provider access is a People setting for owners and admins", () => {
  assert.equal(mayOpen("/settings/provider-access", ["settings.manage"]), true);
  assert.equal(mayOpen("/settings/provider-access", ["policies.view"]), false);
  const group = settingsNav(["settings.manage"]).find((g) => g.label === "People");
  assert.ok(group.items.some((item) => item.href === "/settings/provider-access"));
});

test("the provider page calls the provider API, confirms suspending and asks a reason to enter", () => {
  const page = source("app/provider/page.tsx");
  for (const path of ['"/provider/overview"', '"/provider/tenants"', '"/provider/session"', "/provider/audit", "/sessions`", "suspend", "reactivate"]) assert.ok(page.includes(path), path);
  assert.match(page, /askConfirm\(question/);
  assert.match(page, /confirm: true/);
  assert.match(page, /validReason\(reason\)/);
  // Hidden from anyone the API answers 404.
  assert.match(page, /status === 404\) setHidden\(true\)/);
  // Counts only: nothing of a tenant's prompts or evidence is asked for.
  assert.doesNotMatch(page, /prompt_text|\/evidence|\/findings\b/);
});

test("the banner says whose tenant, until when, and offers Leave; the shell shows it", () => {
  const banner = source("components/provider-banner.tsx");
  assert.match(banner, /You are working in <b>\{session\.tenantName\}<\/b> as provider operator — ends in/);
  assert.match(banner, /"\/provider\/session\/leave"/);
  assert.match(banner, /Leave/);
  assert.match(source("components/app-shell.tsx"), /<ProviderBanner \/>/);
});

test("the sidebar shows the provider console only to provider operators", () => {
  const sidebar = source("components/sidebar.tsx");
  assert.match(sidebar, /me\?\.provider_operator === true/);
  assert.match(sidebar, /\{providerOperator \? \(\s*<Link\s+href="\/provider"/);
});

test("Settings → Provider access offers always, approval and never, approve, deny and end", () => {
  const page = source("app/settings/provider-access/page.tsx");
  assert.match(page, /"\/settings\/provider-access"/);
  for (const what of ["/approve", "/deny", "/end"]) assert.ok(page.includes("approve") && page.includes(what.slice(1)), what);
  assert.match(page, /view\.canChange/);
});
