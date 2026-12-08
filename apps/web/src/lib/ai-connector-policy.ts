// AI connector connections policy (API: /ai-connector-policy; extension: extension/src/ai-connector-guard.ts): allow,
// warn or block an employee connecting a company data source (Google Drive, Gmail, OneDrive / SharePoint, ...) to an
// AI assistant in the browser. The AI app's own rule wins over the data source's, which wins over the default.

export type ConnectorAction = "allow" | "warn" | "block";

export const CONNECTOR_ACTIONS: ConnectorAction[] = ["allow", "warn", "block"];
export const DEFAULT_CONNECTOR_ACTION: ConnectorAction = "warn";

export const CONNECTOR_ACTION_LABELS: Record<ConnectorAction, string> = {
  allow: "Allow (record only)",
  warn: "Warn (employee may continue)",
  block: "Block",
};

export type AiConnectorPolicy = {
  tenant_id: string;
  enabled: boolean;
  default_action: ConnectorAction;
  source_actions: Record<string, ConnectorAction>;
  app_actions: Record<string, Record<string, ConnectorAction>>;
  updated_by_email: string;
  updated_at: string | null;
};

export type AiConnectorPolicyView = {
  policy: AiConnectorPolicy;
  data_sources: Array<{ id: string; label: string; revoke: { href: string; label: string } }>;
  ai_apps: Array<{ id: string; label: string }>;
  actions: ConnectorAction[];
};

export type AiConnectorPolicyBody = Pick<AiConnectorPolicy, "enabled" | "default_action" | "source_actions" | "app_actions">;

export type AiConnectorAttempt = {
  id: string;
  at: string | null;
  title: string | null;
  data_source: string | null;
  ai_app: string | null;
  ai_app_name: string | null;
  provider: string | null;
  decision: "allow" | "warn" | "warn_continued" | "warn_cancelled" | "block" | null;
  matched_by: string | null;
  user_id: string | null;
  endpoint_id: string | null;
  revoke_href: string | null;
  revoke_label: string | null;
};

export const ATTEMPT_DECISION_LABELS: Record<string, string> = {
  allow: "Connected (allowed)",
  warn: "Warned",
  warn_continued: "Connected after the warning",
  warn_cancelled: "Cancelled at the warning",
  block: "Blocked",
};

/** The action for one data source and AI app, in the extension's order: app rule, source rule, default. */
export function effectiveConnectorAction(policy: AiConnectorPolicyBody, source: string, appId?: string): ConnectorAction {
  if (!policy.enabled) return "allow";
  const appRule = appId ? policy.app_actions[appId]?.[source] : undefined;
  if (appRule) return appRule;
  return policy.source_actions[source] || policy.default_action || DEFAULT_CONNECTOR_ACTION;
}

/** Whether the connection went ahead (allowed, or continued at the warning): its grant may need revoking. */
export function attemptProceeded(decision: string | null | undefined): boolean {
  return decision === "allow" || decision === "warn_continued";
}

/** The body to save: empty per-app rows dropped. */
export function policyBody(form: AiConnectorPolicyBody): AiConnectorPolicyBody {
  const app_actions: Record<string, Record<string, ConnectorAction>> = {};
  for (const [app, actions] of Object.entries(form.app_actions)) {
    const cleaned = Object.fromEntries(Object.entries(actions).filter(([, action]) => CONNECTOR_ACTIONS.includes(action)));
    if (Object.keys(cleaned).length) app_actions[app] = cleaned as Record<string, ConnectorAction>;
  }
  const source_actions = Object.fromEntries(
    Object.entries(form.source_actions).filter(([, action]) => CONNECTOR_ACTIONS.includes(action)),
  ) as Record<string, ConnectorAction>;
  return { enabled: form.enabled, default_action: form.default_action, source_actions, app_actions };
}
