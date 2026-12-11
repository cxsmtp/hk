import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Modules that are off unless the server turns them on answer 404 while off. Every page that uses one asks
// GET /system/features first and leaves the module's calls out, so it says "not turned on" instead of firing 404s
// and quietly losing a section (D-003, D-014).
const source = (path) => readFileSync(`src/${path}`, "utf8");
const lib = source("lib/system-features.ts");
const api = source("lib/api.ts");

test("the features answer names every default-off module, and a failed call counts them as on", () => {
  for (const key of ["control_coverage", "discovery_scans", "endpoint_metadata_inventory", "evidence_resolution", "maturity_curve", "policy_pack_platform", "native_controls"]) {
    assert.match(lib, new RegExp(`${key}: boolean`), key);
  }
  assert.match(api, /systemFeatures: \(\) => request<Partial<SystemFeatures>>\("\/system\/features"\)\.then\(readSystemFeatures, \(\) => ALL_FEATURES_ON\)/);
  assert.match(lib, /if \(body && body\[key\] === false\) features\[key\] = false;/);
});

const gated = [
  ["components/discovery/discovery-scan-operations.tsx", /features\.discovery_scans \? api\.listHmairScans/, "discovery_scans"],
  ["components/discovery/discovery-scan-operations.tsx", /if \(!features\.endpoint_metadata_inventory\)/, "endpoint_metadata_inventory"],
  ["components/ecosystem/ai-ecosystem-workspace.tsx", /features\.policy_pack_platform \? api\.listPolicyPackPlatformInstances\(\)/, "policy_pack_platform"],
  ["components/ecosystem/ai-ecosystem-workspace.tsx", /features\.control_coverage \? api\.executiveControlCoverage\(\)/, "control_coverage"],
  ["components/ecosystem/ai-ecosystem-workspace.tsx", /features\.maturity_curve \? api\.maturityCurveOverview\(\)/, "maturity_curve"],
  ["components/lifecycle/validate-workspace.tsx", /coverageOn \? api\.controlCoverage\(30\)/, "control_coverage"],
  ["app/control-coverage/source-control/github-repository-boundary/page.tsx", /\.discovery_scans\) \{/, "discovery_scans"],
  ["app/control-coverage/source-control/github-repository-boundary/page.tsx", /nativeControlsOn \? api\.nativeControlPoints\(\)/, "native_controls"],
  ["components/lifecycle/chatgpt-desktop-asset.tsx", /\.native_controls\) \{/, "native_controls"],
  ["components/control-coverage/control-coverage-panel.tsx", /\.control_coverage\) \{/, "control_coverage"],
  ["components/control-coverage/native-control-matrix.tsx", /\.native_controls\) \{/, "native_controls"],
  ["components/discovery/discovery-ecosystem-map.tsx", /resolutionOn \? api\.listResolvedEcosystems\(\)/, "evidence_resolution"],
  ["components/lifecycle/policy-pack-platform-workspace.tsx", /\.policy_pack_platform\) \{/, "policy_pack_platform"],
];

for (const [path, pattern, feature] of gated) {
  test(`${path} asks whether ${feature} is on before calling it`, () => {
    const text = source(path);
    assert.match(text, /api\.systemFeatures\(\)/);
    assert.match(text, pattern);
  });
}

test("a module that is off is named plainly, not shown as a failure", () => {
  assert.match(lib, /is not turned on on this server/);
  assert.match(source("components/discovery/discovery-scan-operations.tsx"), /featureOffMessage\("discovery_scans"\)/);
  assert.doesNotMatch(source("components/discovery/discovery-scan-operations.tsx"), /Endpoint inventory is unavailable here: \{metadataInventoryError\}/);
  assert.match(source("components/ecosystem/ai-ecosystem-workspace.tsx"), /Not turned on on this server, so not shown here/);
});

test("the Maturity Curve reads enabled false from a 200 overview as off", () => {
  const maturity = source("components/lifecycle/maturity-curve-workspace.tsx");
  assert.match(maturity, /if \(nextOverview\.enabled === false\) \{\s*setError\(MATURITY_OFF\);/);
  assert.match(source("lib/types.ts"), /export type MaturityCurveOverview = \{\s*\/\/[^\n]*\n\s*enabled\?: boolean;/);
});
