// Ready-made topic policies (API: /policies/topic-policies; enforced on the browser extension's server confirmation
// path, /gateway/llm/intercept, /llm-gateway and, with "check answers" on, the output guardrails scope check).

export const TOPIC_ACTIONS = ["off", "warn", "block"] as const;
export type TopicAction = (typeof TOPIC_ACTIONS)[number];
export const MAX_TOPIC_MESSAGE_CHARS = 1000;
export const SELF_HARM_CATEGORY_ID = "self_harm";

export type TopicCategory = {
  id: string;
  name: string;
  description: string;
  default_action: TopicAction;
  severity: string;
  special: string | null;
  examples: { match?: string; no_match?: string };
  action: TopicAction;
  message: string;
  effective_message: string;
};

export type TopicPolicySettings = {
  tenant_id: string;
  version: string;
  uses_defaults: boolean;
  apply_to_answers: boolean;
  categories: TopicCategory[];
  ai_systems: Record<string, Record<string, TopicAction>>;
  updated_by_email: string;
  updated_at: string | null;
};

export type TopicPolicyBody = {
  categories?: Record<string, { action?: TopicAction; message?: string }>;
  apply_to_answers?: boolean;
  ai_systems?: Record<string, Record<string, TopicAction>>;
};

export type TopicScore = {
  category_id: string;
  name: string;
  score: number;
  matched: boolean;
  signals?: string[];
  cues?: string[];
  defensive?: string[];
  pretexts?: string[];
  action?: TopicAction;
};

export type TopicPolicyTestResult = {
  decision: "allow" | "warn" | "block";
  categories: string[];
  reason_codes: string[];
  user_message: string | null;
  category: TopicScore | null;
  scores: TopicScore[];
  version: string;
};

/** The categories whose action or message differ from what was saved (the body of a save). */
export function changedCategories(
  saved: TopicCategory[],
  edited: Record<string, { action: TopicAction; message: string }>,
): Record<string, { action: TopicAction; message: string }> {
  const out: Record<string, { action: TopicAction; message: string }> = {};
  for (const category of saved) {
    const next = edited[category.id];
    if (!next) continue;
    if (next.action !== category.action || next.message.trim() !== category.message.trim()) {
      out[category.id] = { action: next.action, message: next.message.trim() };
    }
  }
  return out;
}

export function decisionLabel(decision: string): string {
  if (decision === "block") return "Blocked";
  if (decision === "warn") return "Warned";
  return "Allowed";
}
