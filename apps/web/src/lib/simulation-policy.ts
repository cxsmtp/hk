// The tenant's simulation policy (/simulation-policies on the API; app/services/simulation_policy_service.py): it is
// checked before every simulation run, red-team validation runs included. The edit form's values and the PATCH body.

import type { SimulationPolicy } from "@/lib/types";

/** app/services/simulation_executor_registry/registry.py ALL_CATEGORIES and ALL_SURFACES. */
export const POLICY_CATEGORIES = ["injection", "leakage", "agent_misuse", "identity_abuse", "rag_poisoning", "output_safety", "resource_abuse", "infra_misconfig"];
export const POLICY_SURFACES = ["browser", "gateway", "api", "agent", "connector", "monitoring"];
/** simulation_policy_service.py ALLOWED_EXECUTION_MODES, and the severities it accepts (medium is stored as med). */
export const POLICY_EXECUTION_MODES = ["manual", "scheduled", "batch"];
export const POLICY_SEVERITIES = ["low", "med", "high", "critical"];

export type PolicyForm = {
  name: string;
  enabled: boolean;
  enabled_categories: string[];
  blocked_categories: string[];
  enabled_surfaces: string[];
  allowed_execution_modes: string[];
  environment_scope: string;
  minimum_severity: string;
  max_parallel_runs: string;
  notify_on_fail: boolean;
};

export function policyFormFrom(policy: SimulationPolicy): PolicyForm {
  return {
    name: policy.name,
    enabled: policy.enabled,
    enabled_categories: [...(policy.enabled_categories || [])],
    blocked_categories: [...(policy.blocked_categories || [])],
    enabled_surfaces: [...(policy.enabled_surfaces || [])],
    allowed_execution_modes: [...(policy.allowed_execution_modes || [])],
    environment_scope: (policy.environment_scope || []).join(", "),
    minimum_severity: policy.minimum_severity === "medium" ? "med" : policy.minimum_severity || "low",
    max_parallel_runs: String(policy.max_parallel_runs ?? 2),
    notify_on_fail: policy.notify_on_fail,
  };
}

/** The options of a list: the known values, then any others the policy already holds. */
export function policyOptions(known: string[], current: string[]): string[] {
  return Array.from(new Set([...known, ...current.filter(Boolean)]));
}

/** Why the form cannot be saved ("" when it can), as the API would refuse it. */
export function policyFormProblem(form: PolicyForm): string {
  if (!form.name.trim()) return "Give the policy a name.";
  if (!form.allowed_execution_modes.length) return "Allow at least one way to run.";
  const parallel = Number(form.max_parallel_runs);
  if (!Number.isInteger(parallel) || parallel < 1) return "Runs at the same time must be 1 or more.";
  return "";
}

/** The PATCH /simulation-policies/{id} body. An empty category or surface list means all of them (the API's rule). */
export function policyPatch(form: PolicyForm): Record<string, unknown> {
  return {
    name: form.name.trim(),
    enabled: form.enabled,
    enabled_categories: form.enabled_categories,
    blocked_categories: form.blocked_categories,
    enabled_surfaces: form.enabled_surfaces,
    allowed_execution_modes: form.allowed_execution_modes,
    environment_scope: form.environment_scope.split(",").map((item) => item.trim()).filter(Boolean),
    minimum_severity: form.minimum_severity,
    max_parallel_runs: Number(form.max_parallel_runs),
    notify_on_fail: form.notify_on_fail,
  };
}
