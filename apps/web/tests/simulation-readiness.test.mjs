import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadReadiness() {
  const result = ts.transpileModule(source("lib/simulation-readiness.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const ready = {
  systemsState: "loaded",
  defsState: "loaded",
  systemCount: 1,
  selectedSystemId: "sys-1",
  definitionCount: 50,
  filteredCount: 50,
  canManage: true,
};

test("the first safe test can run when everything is in place", async () => {
  const { safeTestBlocker } = await loadReadiness();
  assert.equal(safeTestBlocker(ready), null);
});

test("each disabled state says why and offers its one-click remedy", async () => {
  const { safeTestBlocker } = await loadReadiness();
  const systemsError = safeTestBlocker({ ...ready, systemsState: "error", systemsError: "403 Forbidden" });
  assert.equal(systemsError.code, "systems_error");
  assert.match(systemsError.message, /403 Forbidden/);
  assert.deepEqual(systemsError.remedies, ["retry"]);

  const catalogError = safeTestBlocker({ ...ready, defsState: "error", defsError: "Server error" });
  assert.equal(catalogError.code, "catalog_error");
  assert.deepEqual(catalogError.remedies, ["retry"]);

  assert.equal(safeTestBlocker({ ...ready, defsState: "loading" }).code, "loading");

  const noSystem = safeTestBlocker({ ...ready, systemCount: 0, selectedSystemId: "" });
  assert.equal(noSystem.code, "no_system");
  assert.deepEqual(noSystem.remedies, ["use_sample_target", "register_system"]);
  assert.deepEqual(safeTestBlocker({ ...ready, systemCount: 0, selectedSystemId: "", canManage: false }).remedies, ["register_system"]);

  const empty = safeTestBlocker({ ...ready, definitionCount: 0, filteredCount: 0 });
  assert.equal(empty.code, "empty_catalog");
  assert.deepEqual(empty.remedies, ["load_catalog"]);

  const filtered = safeTestBlocker({ ...ready, filteredCount: 0 });
  assert.equal(filtered.code, "filtered_out");
  assert.match(filtered.message, /50 tests/);
  assert.deepEqual(filtered.remedies, ["clear_filters"]);
});

test("an empty catalog is seeded once, only for someone allowed to", async () => {
  const { shouldAutoSeed } = await loadReadiness();
  assert.equal(shouldAutoSeed({ defsState: "loaded", definitionCount: 0, canManage: true, alreadyTried: false }), true);
  assert.equal(shouldAutoSeed({ defsState: "loaded", definitionCount: 0, canManage: true, alreadyTried: true }), false);
  assert.equal(shouldAutoSeed({ defsState: "loaded", definitionCount: 0, canManage: false, alreadyTried: false }), false);
  assert.equal(shouldAutoSeed({ defsState: "loaded", definitionCount: 3, canManage: true, alreadyTried: false }), false);
  assert.equal(shouldAutoSeed({ defsState: "error", definitionCount: 0, canManage: true, alreadyTried: false }), false);
});

test("the button prefers a test Hawk runs entirely in-process", async () => {
  const { pickFirstSafeTest } = await loadReadiness();
  const defs = [
    { id: "b", dsl_json: { target_surface: "browser" } },
    { id: "g", dsl_json: { target_surface: "gateway" } },
  ];
  assert.equal(pickFirstSafeTest(defs, defs).id, "g");
  assert.equal(pickFirstSafeTest([defs[0]], defs).id, "b");
  assert.equal(pickFirstSafeTest([], defs).id, "g");
  assert.equal(pickFirstSafeTest([], []), undefined);
});

test("every pre-run policy reason reads in plain words with a remedy", async () => {
  const { explainPreRunPolicy } = await loadReadiness();
  assert.equal(explainPreRunPolicy(null), null);
  assert.equal(explainPreRunPolicy({ status: "approved_to_run", reasons: [] }), null);

  const parallel = explainPreRunPolicy({ status: "blocked_by_policy", reasons: ["max_parallel_runs_exceeded"], runs_in_flight: 2 });
  assert.equal(parallel.title, "Blocked by your simulation policy");
  assert.match(parallel.reasons[0], /2 runs are still in progress/);
  assert.match(parallel.remedy, /Max parallel runs/);

  const cases = {
    tenant_isolation_mismatch: /different tenant/,
    policy_disabled: /turned off/,
    "category_blocked:injection": /blocks this test's category/,
    "category_not_enabled:injection": /doesn't allow this test's category/,
    "surface_not_enabled:browser": /surface/,
    "execution_mode_not_allowed:manual": /way of running/,
    "environment_not_allowed:prod": /environment/,
    "severity_below_policy_threshold:low": /severity/,
    control_filter_excluded: /control filter/,
    framework_filter_excluded: /framework filter/,
  };
  for (const [reason, pattern] of Object.entries(cases)) {
    const explained = explainPreRunPolicy({ status: "blocked_by_policy", reasons: [reason] });
    assert.match(explained.reasons[0], pattern, reason);
    assert.notEqual(explained.remedy, "Open the simulation policy and check its settings.", reason);
  }

  const approval = explainPreRunPolicy({ status: "approval_required", reasons: ["policy_requires_approval"] });
  assert.equal(approval.title, "Waiting for approval");
  assert.match(approval.remedy, /Approval granted/);

  const executor = explainPreRunPolicy({ status: "not_executable", reasons: ["Executor 'browser_executor' is inactive."] });
  assert.equal(executor.title, "Can't run here yet");
  assert.match(executor.reasons[0], /browser_executor/);
  assert.match(executor.remedy, /gateway or API test/);

  const unknown = explainPreRunPolicy({ status: "blocked_by_policy", reasons: ["something_new"] });
  assert.deepEqual(unknown.reasons, ["something_new"]);
});

test("the stream stops once the run has answered, and a governance refusal is explained", async () => {
  const { shouldStream, runErrorMessage } = await loadReadiness();
  assert.equal(shouldStream(true, "initializing"), true);
  assert.equal(shouldStream(true, "running"), true);
  assert.equal(shouldStream(true, "completed"), false);
  assert.equal(shouldStream(true, "failed"), false);
  assert.equal(shouldStream(false, "running"), false);
  assert.match(runErrorMessage("Governance context blocked"), /isn't approved yet/);
  assert.equal(runErrorMessage("Boom"), "Boom");
});

test("the simulations page wires the reasons, remedies and auto-seed", () => {
  const page = source("app/simulations/page.tsx");
  assert.match(page, /data-ui="safe-test-blocker"/);
  assert.match(page, /safeTestBlocker\(/);
  assert.match(page, /shouldAutoSeed\(/);
  assert.match(page, /enabled: shouldStream\(liveRunnerOpen, liveRunStatus\)/);
  assert.match(page, /explainPreRunPolicy\(/);
  assert.doesNotMatch(page, /Simulation did not execute due to active simulation policy or executor support/);
  assert.doesNotMatch(page, /"Reconnecting Stream"/);
});

test("a run with skipped steps is reported as partial, never as executed", async () => {
  const { runOutcomeMessage, explainPreRunPolicy } = await load("lib/simulation-readiness.ts");
  assert.equal(runOutcomeMessage({ non_executable_steps: [] , execution_status: "executable_now" }, "deterministic").tone, "success");
  const partial = runOutcomeMessage({ non_executable_steps: [{ step_id: "s1" }, { step_id: "s2" }] }, "deterministic");
  assert.equal(partial.tone, "warning");
  assert.match(partial.text, /partially/);
  assert.match(partial.text, /2 steps were skipped/);
  assert.doesNotMatch(partial.text, /executed/);
  const explained = explainPreRunPolicy({ status: "not_executable", reasons: ["no_step_can_run_here: Browser automation runner disabled"] });
  assert.match(explained.reasons[0], /browser runner/);
  assert.match(explained.remedy, /gateway or API test/);
});
