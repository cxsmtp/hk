import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync("src/app/validation/red-team/page.tsx", "utf8");
const lib = readFileSync("src/lib/redteam-validation.ts", "utf8");
const navigation = readFileSync("src/lib/navigation.ts", "utf8");

test("Red team & validation is reachable from the Policies menu", () => {
  assert.match(navigation, /\{ href: "\/validation\/red-team", label: "Red team & validation"/);
  assert.ok(navigation.indexOf('"/simulations"') < navigation.indexOf('"/validation/red-team"'));
});

test("the page has targets, the expectation matrix, schedules, run history, run detail and a regressions panel", () => {
  for (const label of ["Runs & regressions", "Expectation matrix", "Test targets", "Schedules"]) assert.ok(page.includes(`label: "${label}"`), label);
  assert.match(page, /title="Regressions"/);
  assert.match(page, /title="Run history"/);
  assert.match(page, /<RunDetail run=\{props\.selected\}/);
  assert.match(page, /Controls: observed vs agreed/);
  assert.match(page, /Download signed evidence/);
  assert.match(page, /Test connection/);
  assert.match(page, /Approve draft/);
  assert.match(page, /Export CSV/);
});

test("the console uses the validation API and never shows a stored secret", () => {
  for (const path of ["/validation/targets", "/validation/expectations", "/validation/expectations/draft", "/validation/expectations/approve", "/validation/schedules", "/validation/runs", "/validation/regressions", "/compare"]) {
    assert.ok(lib.includes(path), path);
  }
  // Secret fields are write-only inputs.
  assert.match(page, /aria-label="Secret header value" type="password" autoComplete="off"/);
  assert.match(page, /aria-label="Capability token" type="password" autoComplete="off"/);
  assert.doesNotMatch(page, /secrets\.headers\[/);
});

test("redact and replace are shown in the block family, as the API compares them", () => {
  assert.match(lib, /redact: "block", replace: "block"/);
  assert.match(page, /redact and replace count as block/);
});

test("replay mode and the live-model scenarios are explained, not hidden", () => {
  assert.match(page, /Replay \(no target\)/);
  assert.match(page, /need a live model/);
  assert.match(page, /no MCP server is called yet/);
});

test("the Red team page shows the catalogue's executability split (HK-00.03.29)", async () => {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  const { executabilityLine } = await import("../src/lib/redteam-validation.ts");
  assert.equal(
    executabilityLine({ total: 300, runnable_now: 198, expected_gaps: 49, needs_outside_environment: 53 }),
    "198 runnable now · 49 expected gaps · 53 need an outside environment (of 300 scenarios)",
  );
  assert.equal(
    executabilityLine({ total: 3, runnable_now: 1, expected_gaps: 1, needs_outside_environment: 1 }),
    "1 runnable now · 1 expected gap · 1 needs an outside environment (of 3 scenarios)",
  );
  const pageSource = readFileSync(new URL("../src/app/validation/red-team/page.tsx", import.meta.url), "utf8");
  assert.match(pageSource, /validationApi\.executability\(\)/);
  for (const label of ["Runnable now", "Expected gaps", "Needs an outside environment"]) assert.match(pageSource, new RegExp(label));
});

test("with no pack listed, Run and Add schedule are off and the page says why in plain words (D-001)", () => {
  assert.match(page, /disabled=\{props\.busy === "run" \|\| !props\.packs\.length\}/);
  assert.match(page, /onClick=\{create\} disabled=\{!props\.packs\.length\}/);
  assert.match(page, /<NoPacksNotice reason=\{props\.packsProblem\} \/>/);
  // The packs call's failure is kept as a readable reason, not swallowed.
  assert.match(page, /setPacksProblem\(packsUnavailableMessage\(err\)\)/);
  assert.match(page, /err\.code === "simulation_catalog_missing"/);
  // Never the container's folder or the internal error code.
  assert.doesNotMatch(page, /\/workspace/);
  assert.doesNotMatch(page, /simulation_catalog_directory_missing/);
});
