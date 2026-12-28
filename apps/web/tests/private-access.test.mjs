// Settings → Private access (HK-00.03.83): the page, its menu entry and who may open it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { mayOpen, SETTINGS_GROUPS } from "../src/lib/settings-menu.mjs";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

test("Private access is in Settings → System, for owners and admins", () => {
  const system = SETTINGS_GROUPS.find((group) => group.label === "System");
  assert.ok(system.items.some((item) => item.href === "/settings/private-access" && item.label === "Private access"));
  assert.equal(mayOpen("/settings/private-access", ["settings.manage"]), true);
  assert.equal(mayOpen("/settings/private-access", ["dashboard.view"]), false);
});

test("the page approves and denies by request code, revokes, rotates and opens enrolment windows", () => {
  const page = source("app/settings/private-access/page.tsx");
  assert.match(page, /"\/settings\/private-access"/);
  for (const path of ["\"approve\"", "\"deny\"", "/revoke`", "/settings/private-access/devices/revoke-all", "/settings/private-access/rotate-key", "/settings/private-access/enrolment"]) {
    assert.ok(page.includes(path), path);
  }
  assert.match(page, /askConfirm/);
  // Revoking every other device keeps this one; revoking this one warns first.
  assert.match(page, /include_this_device: false/);
  assert.match(page, /This is the device you are using/);
});

test("enrolment windows are at most 24 hours and are read from seconds", async () => {
  const lib = source("lib/private-access.ts");
  assert.match(lib, /minutes: 1440/);
  assert.doesNotMatch(lib, /minutes: (14[5-9]\d|1[5-9]\d\d|[2-9]\d{3})/);
  assert.match(lib, /seconds \* 1000/);
});

test("the page says whether the gate is really enforced, not only whether it is set", () => {
  const page = source("app/settings/private-access/page.tsx");
  const lib = source("lib/private-access.ts");
  assert.match(page, /gateStatusText\(view\.status\)/);
  for (const status of ['"on"', '"off"', '"not_enforced"', '"not_supported"', '"misconfigured"']) assert.ok(lib.includes(status), status);
  assert.doesNotMatch(page, /view\.enabled \?/);
});
