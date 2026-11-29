/**
 * Integrations → Microsoft 365: agent access & permission controls for OneDrive / SharePoint
 * (apps/api/app/api/routers/integrations_m365.py, app/services/m365_agent_access_service.py).
 * Used by app/integrations/microsoft-365/page.tsx and components/integrations/m365-agent-access.tsx.
 */

export type RiskLevel = "critical" | "high" | "medium" | "low";
export type GrantType = "delegated" | "application";
export type GrantStatus = "active" | "revoked" | "gone";
export type AgentAccessAction = "revoke_delegated_grant" | "remove_app_role_assignment" | "disable_service_principal";

export type M365Connection = {
  id: string;
  display_name: string;
  directory_tenant_id: string;
  client_id: string;
  credential_type: "client_secret" | "certificate";
  credential_hint: string;
  has_credential: boolean;
  enabled: boolean;
  status: "pending" | "connected" | "error";
  granted_permissions: string[];
  last_test_at: string | null;
  last_test_result: Partial<M365TestResult>;
  last_sync_at: string | null;
  last_sync_status: "never" | "ok" | "partial" | "error";
  last_sync_error: string;
  last_sync_summary: Partial<M365SyncResult>;
  sync_interval_minutes: number;
  unused_days: number;
  created_at: string | null;
};

export type M365TestResult = {
  ok: boolean;
  checked_at: string;
  granted_permissions: string[];
  missing_required: string[];
  missing_optional: string[];
  actions_available: Record<AgentAccessAction, boolean>;
  checks: { check: string; ok: boolean; detail: string }[];
  error: string;
};

export type M365SyncResult = {
  status: "ok" | "partial" | "error";
  grants_seen: number;
  file_grants: number;
  ai_grants: number;
  gone: number;
  warnings: string[];
  retries: number;
};

export type RiskReason = { code: string; label: string; points: number };
export type ConsentedBy = { kind: "admin" | "user"; label: string; id?: string; display_name?: string };

export type AgentAccessGrant = {
  id: string;
  provider: string;
  connection_id: string | null;
  external_id: string;
  grant_type: GrantType;
  principal_id: string;
  principal_app_id: string;
  principal_name: string;
  principal_type: string;
  resource_name: string;
  publisher_name: string;
  publisher_verified: boolean;
  is_ai: boolean;
  ai_app_id: string | null;
  ai_app_name: string;
  is_copilot: boolean;
  scopes: string[];
  consent_type: string;
  consented_by: ConsentedBy[];
  risk_score: number;
  risk_level: RiskLevel;
  risk_reasons: RiskReason[];
  account_enabled: boolean | null;
  last_sign_in_at: string | null;
  sign_in_known: boolean;
  status: GrantStatus;
  first_seen_at: string | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  available_actions: AgentAccessAction[];
};

export type InventorySummary = {
  total: number;
  ai: number;
  copilot: number;
  principals: number;
  tenant_wide_write: number;
  by_risk: Record<RiskLevel, number>;
};

export type GrantList = { items: AgentAccessGrant[]; summary: InventorySummary };

export type ActionPreview = {
  preview_id: string;
  action: AgentAccessAction;
  action_label: string;
  dry_run: true;
  request: { method: string; path: string; body: unknown };
  effect: string;
  required_permission: string;
  warnings: string[];
  expires_at: string;
  grant: AgentAccessGrant;
};

export type ActionRecord = {
  id: string;
  grant_id: string | null;
  action: AgentAccessAction;
  action_label: string;
  mode: "preview" | "execute";
  status: "previewed" | "succeeded" | "failed" | "refused";
  target: { method?: string; path?: string; grant?: { principal_name?: string; scopes?: string[] } };
  response: { status_code?: number | null; body?: unknown; code?: string; note?: string };
  error: string;
  actor_email: string;
  created_at: string | null;
};

export type SetupPermission = { permission: string; type: string; why: string };
export type SetupGuide = {
  required_permissions: SetupPermission[];
  action_permissions: SetupPermission[];
  optional_permissions: SetupPermission[];
  steps: string[];
  notes: string[];
};

export type ConnectForm = {
  displayName: string;
  directoryTenantId: string;
  clientId: string;
  credentialType: "client_secret" | "certificate";
  clientSecret: string;
  certificatePem: string;
  privateKeyPem: string;
};

export type GrantFilters = {
  aiOnly: boolean;
  risk: RiskLevel | "";
  grantType: GrantType | "";
  status: GrantStatus | "all";
  q: string;
};

export const EMPTY_FILTERS: GrantFilters = { aiOnly: false, risk: "", grantType: "", status: "active", q: "" };

/** Least-privilege Microsoft Graph application permissions (checked against the Graph API reference). */
export const REQUIRED_PERMISSIONS = ["Application.Read.All", "Directory.Read.All"] as const;
export const ACTION_PERMISSIONS: Record<AgentAccessAction, string> = {
  revoke_delegated_grant: "DelegatedPermissionGrant.ReadWrite.All",
  remove_app_role_assignment: "AppRoleAssignment.ReadWrite.All",
  disable_service_principal: "Application.ReadWrite.All",
};

export const ACTION_LABELS: Record<AgentAccessAction, string> = {
  revoke_delegated_grant: "Revoke grant",
  remove_app_role_assignment: "Remove permission",
  disable_service_principal: "Disable app",
};

export const RISK_LABELS: Record<RiskLevel, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

/** Light-theme-first chip colours (globals.css maps them for dark). */
export const RISK_CHIP: Record<RiskLevel, string> = {
  critical: "border-rose-300 bg-rose-50 text-rose-700",
  high: "border-orange-300 bg-orange-50 text-orange-700",
  medium: "border-amber-300 bg-amber-50 text-amber-800",
  low: "border-slate-200 bg-slate-50 text-slate-600",
};

export function grantQuery(filters: GrantFilters, connectionId?: string): string {
  const params = new URLSearchParams();
  if (connectionId) params.set("connection_id", connectionId);
  if (filters.aiOnly) params.set("ai_only", "true");
  if (filters.risk) params.set("risk", filters.risk);
  if (filters.grantType) params.set("grant_type", filters.grantType);
  if (filters.status !== "active") params.set("status", filters.status);
  const q = filters.q.trim();
  if (q) params.set("q", q.slice(0, 200));
  const text = params.toString();
  return text ? `?${text}` : "";
}

export function connectFormProblem(form: ConnectForm, hasStoredCredential = false): string {
  if (!form.directoryTenantId.trim()) return "Enter the Directory (tenant) ID.";
  if (!form.clientId.trim()) return "Enter the Application (client) ID.";
  if (form.directoryTenantId.includes("/")) return "The Directory (tenant) ID is a GUID or a domain, not a URL.";
  if (form.credentialType === "client_secret") {
    if (!form.clientSecret.trim() && !hasStoredCredential) return "Enter the client secret value (not its ID).";
  } else if (!hasStoredCredential || form.certificatePem.trim() || form.privateKeyPem.trim()) {
    if (!form.certificatePem.includes("BEGIN CERTIFICATE")) return "Paste the certificate in PEM format (-----BEGIN CERTIFICATE-----).";
    if (!/BEGIN (RSA |EC )?PRIVATE KEY/.test(form.privateKeyPem)) return "Paste the certificate's private key in PEM format.";
  }
  return "";
}

/** The body sent to POST/PUT /integrations/m365/connections: only the credential the admin chose, and only if typed. */
export function connectPayload(form: ConnectForm) {
  const base = {
    display_name: form.displayName.trim(),
    directory_tenant_id: form.directoryTenantId.trim(),
    client_id: form.clientId.trim(),
    credential_type: form.credentialType,
  };
  if (form.credentialType === "client_secret") {
    return form.clientSecret.trim() ? { ...base, client_secret: form.clientSecret.trim() } : base;
  }
  return form.certificatePem.trim() && form.privateKeyPem.trim()
    ? { ...base, certificate_pem: form.certificatePem.trim(), private_key_pem: form.privateKeyPem.trim() }
    : base;
}

export function consentWords(grant: Pick<AgentAccessGrant, "consented_by">): string {
  const parts = (grant.consented_by || []).map((item) => item.label).filter(Boolean);
  return parts.length ? parts.join(", ") : "Unknown";
}

export function lastSignInWords(grant: Pick<AgentAccessGrant, "last_sign_in_at" | "sign_in_known">, now: Date = new Date()): string {
  if (!grant.sign_in_known) return "Not available";
  if (!grant.last_sign_in_at) return "No sign-in recorded";
  const days = Math.floor((now.getTime() - new Date(grant.last_sign_in_at).getTime()) / 86_400_000);
  if (days <= 0) return "Today";
  if (days === 1) return "1 day ago";
  return `${days} days ago`;
}

export function permissionHeld(permission: string, granted: string[]): boolean {
  const covering: Record<string, string[]> = {
    "Application.Read.All": ["Application.ReadWrite.All", "Directory.Read.All", "Directory.ReadWrite.All"],
    "Directory.Read.All": ["Directory.ReadWrite.All"],
    "DelegatedPermissionGrant.ReadWrite.All": ["Directory.ReadWrite.All"],
    "AppRoleAssignment.ReadWrite.All": ["Application.ReadWrite.All"],
    "Application.ReadWrite.All": ["Directory.ReadWrite.All"],
  };
  return granted.includes(permission) || (covering[permission] || []).some((other) => granted.includes(other));
}

/** What a confirm dialog asks for: a ticked box, and for disabling an app, its name typed out. */
export function confirmReady(action: AgentAccessAction, grant: Pick<AgentAccessGrant, "principal_name">, acknowledged: boolean, typedName: string): boolean {
  if (!acknowledged) return false;
  if (action !== "disable_service_principal") return true;
  return typedName.trim().toLowerCase() === grant.principal_name.trim().toLowerCase();
}

export function grantKindWords(grant: Pick<AgentAccessGrant, "grant_type" | "consent_type">): string {
  if (grant.grant_type === "application") return "Application permission (no user needed)";
  return grant.consent_type === "AllPrincipals" ? "Delegated, all users" : "Delegated, one user";
}

export function syncWords(connection: Pick<M365Connection, "last_sync_at" | "last_sync_status" | "last_sync_summary">): string {
  if (!connection.last_sync_at || connection.last_sync_status === "never") return "Never synced";
  const when = connection.last_sync_at.replace("T", " ").slice(0, 16) + " UTC";
  if (connection.last_sync_status === "error") return `Last sync failed (${when})`;
  const found = connection.last_sync_summary?.file_grants ?? 0;
  return `${found} file access grant${found === 1 ? "" : "s"} found, ${when}${connection.last_sync_status === "partial" ? " (partial)" : ""}`;
}
