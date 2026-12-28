// Why "Run first safe test" can't run yet, in plain words, with the one click that fixes it; and what a pre-run
// policy refusal means. Kept free of React so the node tests can check every case.

export type LoadState = "idle" | "loading" | "loaded" | "error";

export type SafeTestBlockerCode = "loading" | "systems_error" | "catalog_error" | "no_system" | "empty_catalog" | "filtered_out";

export type SafeTestRemedy = "retry" | "register_system" | "use_sample_target" | "load_catalog" | "clear_filters" | null;

export type SafeTestBlocker = {
  code: SafeTestBlockerCode;
  message: string;
  remedies: SafeTestRemedy[];
};

export type SafeTestReadinessInput = {
  systemsState: LoadState;
  defsState: LoadState;
  systemsError?: string;
  defsError?: string;
  systemCount: number;
  selectedSystemId: string;
  definitionCount: number;
  filteredCount: number;
  canManage?: boolean;
};

/** Null when the button can run; otherwise the first thing in the way, in the order a person has to fix them. */
export function safeTestBlocker(input: SafeTestReadinessInput): SafeTestBlocker | null {
  if (input.systemsState === "error") {
    return {
      code: "systems_error",
      message: `The AI systems list didn't load: ${input.systemsError || "the server didn't answer"}.`,
      remedies: ["retry"],
    };
  }
  if (input.defsState === "error") {
    return {
      code: "catalog_error",
      message: `The safe test catalog didn't load: ${input.defsError || "the server didn't answer"}.`,
      remedies: ["retry"],
    };
  }
  if (input.systemsState !== "loaded" || input.defsState !== "loaded") {
    return { code: "loading", message: "Loading the AI systems and the safe test catalog…", remedies: [] };
  }
  if (!input.systemCount || !input.selectedSystemId) {
    return {
      code: "no_system",
      message: "There is no AI system to test yet. Register one, or use the built-in sample test target.",
      remedies: input.canManage === false ? ["register_system"] : ["use_sample_target", "register_system"],
    };
  }
  if (!input.definitionCount) {
    return {
      code: "empty_catalog",
      message: "The safe test catalog is empty.",
      remedies: input.canManage === false ? [] : ["load_catalog"],
    };
  }
  if (!input.filteredCount) {
    return {
      code: "filtered_out",
      message: `Your filters hide all ${input.definitionCount} tests.`,
      remedies: ["clear_filters"],
    };
  }
  return null;
}

export const REMEDY_LABELS: Record<Exclude<SafeTestRemedy, null>, string> = {
  retry: "Retry",
  register_system: "Register an AI system",
  use_sample_target: "Use the built-in sample test target",
  load_catalog: "Load the safe test catalog",
  clear_filters: "Clear filters",
};

/** First visit, empty catalog, and allowed to fill it: load the safe pack once (the API is idempotent and audited). */
export function shouldAutoSeed(input: { defsState: LoadState; definitionCount: number; canManage: boolean; alreadyTried: boolean }): boolean {
  return input.defsState === "loaded" && input.definitionCount === 0 && input.canManage && !input.alreadyTried;
}

type DefinitionLike = { id: string; dsl_json?: Record<string, unknown> | null; category?: string | null };

const FULLY_IN_PROCESS_SURFACES = ["gateway", "api", "agent"];

/** The test the button runs: the first one Hawk can run entirely in-process (gateway, API or agent), else the first. */
export function pickFirstSafeTest<T extends DefinitionLike>(filtered: T[], all: T[]): T | undefined {
  const pool = filtered.length ? filtered : all;
  const surface = (item: T) => String((item.dsl_json || {}).target_surface || "").toLowerCase();
  return pool.find((item) => FULLY_IN_PROCESS_SURFACES.includes(surface(item))) || pool[0];
}

export type PolicyExplanation = {
  blocked: boolean;
  title: string;
  reasons: string[];
  remedy: string;
};

const REASON_TEXT: Record<string, (ctx: Record<string, unknown>) => string> = {
  max_parallel_runs_exceeded: (ctx) => {
    const n = Number(ctx.runs_in_flight || 0);
    return n ? `${n} run${n === 1 ? " is" : "s are"} still in progress, the most your policy allows at once.` : "The most runs your policy allows at once are already in progress.";
  },
  tenant_isolation_mismatch: () => "The test belongs to a different tenant than the one you are signed in to.",
  policy_disabled: () => "The active simulation policy is turned off.",
  category_not_enabled: () => "Your simulation policy doesn't allow this test's category.",
  category_blocked: () => "Your simulation policy blocks this test's category.",
  surface_not_enabled: () => "Your simulation policy doesn't allow this test's surface.",
  severity_below_policy_threshold: () => "The test's severity is below your policy's minimum.",
  control_filter_excluded: () => "Your policy's control filter leaves this test out.",
  framework_filter_excluded: () => "Your policy's framework filter leaves this test out.",
  execution_mode_not_allowed: () => "Your policy doesn't allow this way of running tests.",
  environment_not_allowed: () => "Your policy doesn't allow tests in this environment.",
  policy_requires_approval: () => "Your policy needs an approval before this test runs.",
  no_step_can_run_here: () => "Every step of this test needs the browser runner (Playwright), which isn't set up here.",
};

const REMEDY_TEXT: Record<string, string> = {
  max_parallel_runs_exceeded: "Wait a few seconds for them to finish, or raise “Max parallel runs” in the simulation policy. Runs left open for 15 minutes are closed automatically.",
  tenant_isolation_mismatch: "Switch to the tenant the test belongs to, or load the safe test catalog for this tenant.",
  policy_disabled: "Turn the simulation policy on (Policy → Edit).",
  category_not_enabled: "Add the category to the policy's enabled categories.",
  category_blocked: "Remove the category from the policy's blocked categories.",
  surface_not_enabled: "Add the surface to the policy's enabled surfaces.",
  severity_below_policy_threshold: "Lower the policy's minimum severity.",
  control_filter_excluded: "Clear the policy's control filters.",
  framework_filter_excluded: "Clear the policy's framework filters.",
  execution_mode_not_allowed: "Add “manual” to the policy's allowed execution modes.",
  environment_not_allowed: "Add the environment to the policy's environment scope.",
  policy_requires_approval: "Tick “Approval granted” when you run it, or change the policy's approval rules.",
  no_step_can_run_here: "Pick a gateway or API test, or set up the browser runner (Playwright).",
};

function reasonKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/^pre_run_policy:/, "").split(":")[0];
}

/** A pre-run policy result in plain words. Unknown reasons are shown as the server wrote them. */
export function explainPreRunPolicy(policy: Record<string, unknown> | null | undefined): PolicyExplanation | null {
  if (!policy) return null;
  const status = String(policy.status || "").toLowerCase();
  if (!status || status === "approved_to_run") return null;
  const raw = Array.isArray(policy.reasons) ? policy.reasons.map((item) => String(item)) : policy.reasons ? [String(policy.reasons)] : [];
  const reasons: string[] = [];
  const remedies: string[] = [];
  for (const item of raw) {
    const key = reasonKey(item);
    const text = REASON_TEXT[key];
    reasons.push(text ? text(policy) : item);
    if (REMEDY_TEXT[key]) remedies.push(REMEDY_TEXT[key]);
    else if (/executor .* (inactive|not registered|does not support)/i.test(item)) {
      remedies.push("This test needs a runner that isn't set up here. Pick a gateway or API test, or set up the browser runner (Playwright).");
    }
  }
  const titles: Record<string, string> = {
    blocked_by_policy: "Blocked by your simulation policy",
    approval_required: "Waiting for approval",
    not_executable: "Can't run here yet",
  };
  return {
    blocked: true,
    title: titles[status] || `Not run (${status.replace(/_/g, " ")})`,
    reasons: reasons.length ? reasons : ["The server gave no reason."],
    remedy: remedies[0] || "Open the simulation policy and check its settings.",
  };
}

/** A run that answered synchronously is over: there is nothing left to stream. */
export function shouldStream(runnerOpen: boolean, status: string): boolean {
  return runnerOpen && (status === "initializing" || status === "running");
}

/** The run endpoint's refusal of an AI system that isn't approved, in plain words. */
export function runErrorMessage(message: string): string {
  if (/governance_context_blocked|governance context blocked|governance_state_unknown/i.test(message)) {
    return "This AI system isn't approved yet, so Hawk won't test it. Approve it on its AI system page, or use the built-in sample test target.";
  }
  return message;
}

/** What the toast says once a run is back: "executed" only when every step ran; "partial" when some were skipped. */
export function runOutcomeMessage(results: Record<string, unknown> | null | undefined, mode: string): { tone: "success" | "warning"; text: string } {
  const skipped = Array.isArray(results?.non_executable_steps) ? (results?.non_executable_steps as unknown[]).length : 0;
  const status = String(results?.execution_status || "").toLowerCase();
  if (skipped > 0 || status === "partially_executable" || status === "not_yet_executable") {
    const what = skipped ? `${skipped} step${skipped === 1 ? " was" : "s were"} skipped (no runner here)` : "some steps could not run here";
    return { tone: "warning", text: `Simulation ran partially (${mode}): ${what}.` };
  }
  return { tone: "success", text: `Simulation executed (${mode})` };
}
