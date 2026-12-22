import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// The simulation policy is edited on Policies → Simulations (PATCH /simulation-policies/{id}, simulations.manage), and
// an AI system's risk tier is picked on Policies → Governance & Approvals from the tiers the API ranks.
registerProductionAliases();
const policy = await import("../src/lib/simulation-policy.ts");
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const repo = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

const stored = {
  id: "p1", tenant_id: "t1", name: "Default Simulation Policy", enabled: true,
  enabled_categories: ["injection", "leakage"], enabled_surfaces: ["gateway"], blocked_categories: ["infra_misconfig"],
  minimum_severity: "medium", require_approval_for: ["severity:critical"], allowed_execution_modes: ["manual", "scheduled"],
  environment_scope: ["sandbox", "staging"], tenant_isolation_required: true, evidence_retention_days: 90, max_parallel_runs: 2,
  notify_on_fail: true, framework_filters: [], control_filters: [], active: true, created_at: "", updated_at: "",
};

test("the policy form round-trips every field the red-team runs depend on", () => {
  const form = policy.policyFormFrom(stored);
  assert.equal(form.minimum_severity, "med");
  assert.equal(form.environment_scope, "sandbox, staging");
  assert.deepEqual(policy.policyPatch({ ...form, environment_scope: " sandbox , prod-approved ,", max_parallel_runs: "4", notify_on_fail: false, enabled: false }), {
    name: "Default Simulation Policy",
    enabled: false,
    enabled_categories: ["injection", "leakage"],
    blocked_categories: ["infra_misconfig"],
    enabled_surfaces: ["gateway"],
    allowed_execution_modes: ["manual", "scheduled"],
    environment_scope: ["sandbox", "prod-approved"],
    minimum_severity: "med",
    max_parallel_runs: 4,
    notify_on_fail: false,
  });
  assert.equal(policy.policyFormProblem(form), "");
  assert.match(policy.policyFormProblem({ ...form, allowed_execution_modes: [] }), /at least one/);
  assert.match(policy.policyFormProblem({ ...form, max_parallel_runs: "0" }), /1 or more/);
  assert.match(policy.policyFormProblem({ ...form, name: " " }), /name/);
  assert.deepEqual(policy.policyOptions(["a", "b"], ["b", "c"]), ["a", "b", "c"]);
});

test("the policy's options are the API's own lists", () => {
  const registry = repo("apps/api/app/services/simulation_executor_registry/registry.py");
  for (const item of [...policy.POLICY_CATEGORIES, ...policy.POLICY_SURFACES]) assert.ok(registry.includes(`"${item}"`), item);
  assert.match(repo("apps/api/app/services/simulation_policy_service.py"), /ALLOWED_EXECUTION_MODES = \{"manual", "scheduled", "batch"\}/);
});

test("the Simulations page edits the active policy, only for simulations.manage", () => {
  const page = source("app/simulations/page.tsx");
  assert.match(page, /useMyPermissions\(\)\?\.includes\("simulations\.manage"\)/);
  assert.match(page, /activePolicy && canManageSimulations && !editingPolicy \? \(\s*<Button[\s\S]{0,120}>Edit policy<\/Button>/);
  assert.match(page, /<SimulationPolicyEditor/);
  const editor = source("components/simulations/simulation-policy-editor.tsx");
  assert.match(editor, /api\.patchSimulationPolicy\(policy\.id, policyPatch\(form\)\)/);
  for (const label of ["Policy name", "Minimum severity", "Max parallel runs", "Environment scope"]) assert.ok(editor.includes(`aria-label="${label}"`), label);
  for (const label of ["Categories allowed", "Categories blocked", "Surfaces", "Ways to run"]) assert.ok(editor.includes(`label="${label}"`), label);
});

test("Governance & Approvals picks any risk tier the API ranks, for discovery.operate", () => {
  const page = source("app/governance/page.tsx");
  const ranks = /RISK_RANK = \{([^}]*)\}/.exec(repo("apps/api/app/api/routers/ai_systems.py"))[1];
  const tiers = [...ranks.matchAll(/"([A-Z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(tiers, ["LOW", "MEDIUM", "HIGH", "CRITICAL", "RESTRICTED", "PROHIBITED"]);
  assert.ok(page.includes(`const RISK_TIERS = [${tiers.map((t) => `"${t}"`).join(", ")}] as const;`));
  assert.match(page, /aria-label=\{`Risk tier for \$\{s\.name\}`\}/);
  assert.match(page, /useMyPermissions\(\)\?\.includes\("discovery\.operate"\)/);
  assert.doesNotMatch(page, /Set HIGH/);
});
