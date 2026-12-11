import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { mayOpen } from "../src/lib/settings-menu.mjs";

// A workspace's SAML single sign-on and SCIM provisioning in the console (apps/api/app/api/routers/sso.py, scim.py).
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

test("Settings → Single sign-on adds the workspace's SAML: metadata import, Test sign-in, enforcement with a break-glass Owner", () => {
  const page = source("app/settings/sso/page.tsx");
  assert.match(page, /<SamlSettings \/>/);
  const saml = source("components/saml-settings.tsx");
  assert.match(saml, /request<WorkspaceSso>\("\/sso\/settings"\)/);
  assert.match(saml, /"\/sso\/saml\/metadata"/);
  assert.match(saml, /"\/sso\/saml\/test"/);
  assert.match(saml, /\/sso\/saml\/test-result\//);
  // The test result's key is taken out of the address before it is read.
  assert.match(saml, /samlTestKey\(window\.location\.hash\)[\s\S]*window\.history\.replaceState/);
  for (const words of ["Test sign-in", "This service, for the identity provider (SAML)", "Break-glass Owner", "Everyone else signs in with single sign-on", "Add people on their first SAML sign-in"]) assert.ok(saml.includes(words), words);
});

test("Settings → Provisioning (SCIM): tokens shown once and revocable, and group mappings, for owners and admins", () => {
  const page = source("app/settings/provisioning/page.tsx");
  assert.match(page, /it is not shown again/);
  assert.match(page, /"\/sso\/scim-tokens"/);
  assert.match(page, /method: "DELETE"/);
  assert.match(page, /when\(row\.lastUsedAt\)/);
  assert.match(page, /"\/sso\/group-mappings"/);
  // No token is written to the browser's storage.
  assert.doesNotMatch(page, /localStorage|sessionStorage/);
  assert.ok(mayOpen("/settings/provisioning", ["security.sso"]) && !mayOpen("/settings/provisioning", ["dashboard.view", "users.manage"]));
});

test("the sign-in page explains the SAML refusals", () => {
  const signIn = source("lib/sign-in.ts");
  for (const code of ["replay", "unsolicited", "elsewhere", "expired", "token", "unknown", "domain", "setup", "off", "busy", "disabled"]) assert.match(signIn, new RegExp(`\\n  ${code}: "`), code);
});
