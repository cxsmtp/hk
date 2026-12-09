// Personal vs corporate AI accounts (API: /account-identity/*; extension: extension/src/account-identity.ts).

export type AccountApp =
  | "chatgpt"
  | "claude"
  | "gemini"
  | "copilot"
  | "m365_copilot"
  | "perplexity"
  | "mistral"
  | "deepseek"
  | "grok"
  | "meta_ai";
export type PersonalAccountAction = "allow" | "warn" | "block";
export type AccountClassification = "corporate" | "personal" | "unknown";

export type NetworkEnforcementSettings = {
  microsoft_allowed_tenants: string[];
  microsoft_tenant_id: string;
  microsoft_trv2_policy_id: string;
  microsoft_block_consumer_accounts: boolean;
  google_allowed_domains: string[];
  google_allow_consumer_accounts: boolean;
};

export type AccountPolicy = {
  tenant_id: string;
  detection_enabled: boolean;
  corporate_domains: string[];
  allowed_workspace_ids: Partial<Record<AccountApp, string[]>>;
  personal_account_actions: Partial<Record<AccountApp, PersonalAccountAction>>;
  corporate_account_hints: Partial<Record<AccountApp, string>>;
  unknown_account_action: "allow" | "warn";
  network_enforcement: Partial<NetworkEnforcementSettings>;
  updated_by_email: string;
  updated_at: string | null;
};

export type NetworkHeaderEntry = {
  vendor: string;
  app: AccountApp;
  control: string;
  hosts: string[];
  headers: Array<{ name: string; value: string }>;
  status: "ready" | "needs_input";
  missing: string[];
  enforced_by: "customer_gateway";
  hawk_enforced: boolean;
  doc_url: string;
  notes: string;
};

export type NetworkEnforcementConfig = {
  hawk_proxy_can_inject: boolean;
  hawk_proxy_limitation: string;
  entries: NetworkHeaderEntry[];
};

export type DetectionCoverageRow = { app: AccountApp; method: string; detects: string; basis: string; confidence: string };

export type AccountPolicyResponse = {
  policy: AccountPolicy;
  apps: Array<{ id: AccountApp; label: string }>;
  detection_coverage: DetectionCoverageRow[];
  network: NetworkEnforcementConfig;
};

export type AccountObservation = {
  id: string;
  user_id: string | null;
  user_email: string;
  app: AccountApp;
  app_label: string;
  domain: string;
  account_email_domain: string;
  account_ref: string;
  workspace_type: "personal" | "team" | "enterprise" | "unknown";
  workspace_match: "allowed" | "not_allowed" | "unknown";
  detection_method: string;
  classification: AccountClassification;
  classification_reason: string;
  policy_action: PersonalAccountAction;
  seen_count: number;
  first_seen: string | null;
  last_seen: string | null;
};

export type AccountObservationList = {
  items: AccountObservation[];
  summary: {
    total: number;
    corporate: number;
    personal: number;
    unknown: number;
    people_with_personal_accounts: number;
    by_app: Record<string, Record<AccountClassification, number>>;
  };
};

export const ACCOUNT_APPS: Array<{ id: AccountApp; label: string; supportsWorkspaceIds: boolean; hostOnly?: boolean }> = [
  { id: "chatgpt", label: "ChatGPT", supportsWorkspaceIds: true },
  { id: "claude", label: "Claude", supportsWorkspaceIds: true },
  { id: "gemini", label: "Gemini", supportsWorkspaceIds: false },
  { id: "copilot", label: "Microsoft Copilot (consumer)", supportsWorkspaceIds: false },
  { id: "m365_copilot", label: "Microsoft 365 Copilot", supportsWorkspaceIds: false },
  { id: "perplexity", label: "Perplexity", supportsWorkspaceIds: false },
  // Mistral, DeepSeek, Grok and Meta AI: the signed-in account is not visible to the page, so they are classified
  // by site only (DeepSeek and Meta AI have no company accounts: always personal).
  { id: "mistral", label: "Mistral Le Chat", supportsWorkspaceIds: false, hostOnly: true },
  { id: "deepseek", label: "DeepSeek", supportsWorkspaceIds: false, hostOnly: true },
  { id: "grok", label: "Grok", supportsWorkspaceIds: false, hostOnly: true },
  { id: "meta_ai", label: "Meta AI", supportsWorkspaceIds: false, hostOnly: true },
];

const REASON_LABELS: Record<string, string> = {
  allowed_workspace: "Approved workspace",
  corporate_email_domain: "Corporate email domain",
  personal_plan: "Personal plan",
  personal_plan_with_corporate_email: "Personal plan with a work email",
  consumer_email_domain: "Consumer email (e.g. gmail.com)",
  workspace_not_allowed: "Workspace not on the approved list",
  non_corporate_email_domain: "Email domain is not a corporate domain",
  no_corporate_domains_configured: "No corporate domains configured",
  account_not_visible: "Account not visible to the page",
};

const METHOD_LABELS: Record<string, string> = {
  session_endpoint: "App session data",
  account_endpoint: "App account data",
  dom_account_label: "Account label on the page",
  host_surface: "Which site (product), not the account",
  none: "Not detected",
};

export function classificationReasonLabel(reason: string): string {
  return REASON_LABELS[reason] || reason || "-";
}

export function detectionMethodLabel(method: string): string {
  return METHOD_LABELS[method] || method || "-";
}

/** Comma / newline separated list to a clean, de-duplicated list. */
export function parseList(value: string, lower = true): string[] {
  return Array.from(
    new Set(
      String(value || "")
        .split(/[\s,;]+/)
        .map((item) => (lower ? item.trim().toLowerCase() : item.trim()))
        .filter(Boolean),
    ),
  );
}
