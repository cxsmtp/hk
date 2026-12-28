import assert from "node:assert/strict";
import { readdirSync, statSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// Every console page can be reached from the menu: an area's own entries, the tabs of the section a page belongs to
// (lib/navigation.ts SECTION_TABS), Specialist tools, or Settings. Only sign-in pages and pages of one record are not.
registerProductionAliases();
const nav = await import("../src/lib/navigation.ts");
const { LIFECYCLE_NAV_ITEMS, SECTION_TABS, SPECIALIST_WORKSPACES, isLifecycleItemActive, sectionTabsFor } = nav;

const appDir = new URL("../src/app/", import.meta.url);
function pages(dir = appDir, prefix = "") {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === "page.tsx") out.push(prefix || "/");
    else if (statSync(new URL(name, dir)).isDirectory()) out.push(...pages(new URL(`${name}/`, dir), `${prefix}/${name}`));
  }
  return out;
}

// Not menu destinations: sign-in, a link from an email, the home redirect, a record's own page, the Runtime
// Intelligence pages (their own tabs, components/runtime-intelligence/module-tabs.tsx, from Activity), the
// Microsoft 365 page (opened from Integrations), the older dashboard (Overview's home, /dashboard) and the provider
// console (/provider: its own sidebar entry, shown to provider operators only, components/sidebar.tsx), Deceive
// (/deception: its own sidebar entry, shown only when the licence includes it) and Logs (/logs: its own entry at the
// bottom of the sidebar, shown to those who hold logs.download).
const NOT_IN_MENU = [
  /^\/$/, /^\/login/, /^\/join$/, /^\/hands-off\/confirm$/, /\[/, /^\/settings\//, /^\/settings$/,
  /^\/runtime-intelligence(\/|$)/, /^\/integrations\/microsoft-365$/, /^\/dashboard$/, /^\/provider$/, /^\/deception$/, /^\/logs$/,
];

test("every page is linked from the menu, a section's tabs or Specialist tools", () => {
  const linked = new Set([
    ...LIFECYCLE_NAV_ITEMS.flatMap((item) => [item.href, ...(item.children || []).map((child) => child.href)]),
    ...SECTION_TABS.flatMap((group) => group.tabs.map((tab) => tab.href)),
    ...SPECIALIST_WORKSPACES.flatMap((group) => group.items.map((entry) => entry.href)),
  ]);
  const missing = pages().filter((path) => !NOT_IN_MENU.some((rule) => rule.test(path)) && !linked.has(path));
  assert.deepEqual(missing, []);
  for (const href of linked) assert.ok(pages().includes(href), `${href} is a page`);
});

test("each section's tabs are reached from one menu area, which stays open on all of them", () => {
  for (const group of SECTION_TABS) {
    const children = new Set(LIFECYCLE_NAV_ITEMS.flatMap((item) => (item.children || []).map((child) => child.href)));
    assert.ok(group.tabs.some((tab) => children.has(tab.href)), `${group.label} has an entry in the menu`);
    for (const tab of group.tabs) {
      assert.equal(sectionTabsFor(tab.href), group, `${tab.href} is in one group`);
      const open = LIFECYCLE_NAV_ITEMS.filter((item) => isLifecycleItemActive(tab.href, item)).map((item) => item.label);
      assert.equal(open.length, 1, `${tab.href} opens one area (${open.join(", ")})`);
    }
  }
  assert.equal(sectionTabsFor("/discovery/trends").label, "Discovery");
  assert.deepEqual(LIFECYCLE_NAV_ITEMS.filter((item) => isLifecycleItemActive("/discovery/trends", item)).map((item) => item.label), ["Inventory"]);
  assert.deepEqual(LIFECYCLE_NAV_ITEMS.filter((item) => isLifecycleItemActive("/agui/findings-review", item)).map((item) => item.label), ["Policies"]);
  assert.equal(sectionTabsFor("/observe"), undefined);
});

test("the value report is in Reports and the menu areas stay short", () => {
  const reports = LIFECYCLE_NAV_ITEMS.find((item) => item.label === "Reports");
  assert.ok(reports.children.some((child) => child.href === "/reports/value"));
  for (const item of LIFECYCLE_NAV_ITEMS) assert.ok((item.children || []).length <= 12, `${item.label} has at most 12 entries`);
});
