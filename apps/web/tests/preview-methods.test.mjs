import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Endpoint Agent and Desktop Guard are advertised but not released: they are labelled as a preview, are not one of
// the working control methods, and nothing implies they are installed (HK-00.03.29).
const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const deploy = read("../src/components/lifecycle/deploy-workspace.tsx");
const policy = read("../src/components/lifecycle/policy-builder.tsx");
const licence = read("../src/components/licence-usage.tsx");

test("deployments list three working methods and show the preview ones apart", () => {
  const methods = deploy.slice(deploy.indexOf("export const DEPLOYMENT_METHODS"), deploy.indexOf("] as const;", deploy.indexOf("export const DEPLOYMENT_METHODS")));
  assert.doesNotMatch(methods, /Endpoint Agent|Desktop Guard/);
  assert.match(deploy, /Connect the three control methods/);
  assert.doesNotMatch(deploy, /four control methods/);
  assert.doesNotMatch(read("../src/lib/navigation.ts"), /four control methods/);
  assert.match(deploy, /export const PREVIEW_NOT_AVAILABLE = "Preview — not yet available for download"/);
  assert.match(deploy, /label: "Endpoint Agent"/);
  assert.match(deploy, /label: "Desktop Guard"/);
  assert.match(deploy, /not counted as installed/);
});

test("the policy builder and licence usage do not present them as available", () => {
  assert.match(policy, /Endpoint Agent \(preview\)/);
  assert.match(policy, /Preview — not yet available for download/);
  assert.match(licence, /desktop guard is in Preview — not yet available for download/);
  assert.doesNotMatch(licence, /the browser extension, the desktop guard or the gateway/);
});
