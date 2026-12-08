/**
 * An AI system's model endpoint and application keys (API: app/api/routers/ai_system_connectivity.py).
 *
 * The model endpoint is where the gateway sends that system's model calls; the application keys let an app call the
 * gateway as that system. Owners and admins manage both; the credential and the whole key never come back from the
 * API (only the credential's last four characters, and the key's prefix).
 */

export type ProviderKind = "openai" | "anthropic" | "azure_openai" | "gemini" | "openai_compatible";

export type ModelEndpoint = {
  id: string;
  ai_system_id: string;
  provider_kind: ProviderKind;
  gateway_provider: string;
  base_url: string;
  effective_base_url: string;
  model_name: string;
  model_version_label: string;
  azure_deployment: string;
  azure_api_version: string;
  has_credential: boolean;
  credential_last4: string;
  timeout_secs: number;
  allow_plain_http: boolean;
  enabled: boolean;
  last_test_at: string | null;
  last_test_ok: boolean | null;
  last_test_summary: { ok?: boolean; latency_ms?: number; model_reported?: string; error?: string | null };
};

export type ModelEndpointResponse = { ai_system_id: string; endpoint: ModelEndpoint | null; provider_kinds: ProviderKind[] };

export type ModelEndpointInput = {
  provider_kind: ProviderKind;
  base_url: string;
  model_name: string;
  model_version_label: string;
  azure_deployment: string;
  azure_api_version: string;
  timeout_secs: number;
  allow_plain_http: boolean;
  enabled: boolean;
  credential?: string;
  clear_credential?: boolean;
};

export type ConnectionTestResult = {
  ok: boolean;
  latency_ms: number;
  model_configured: string;
  model_reported: string;
  provider_kind: string;
  error: string | null;
  tested_at: string;
};

export type AppKeyScope = "chat_completions" | "llm_gateway" | "output_guardrails" | "mcp";

export type AppKey = {
  id: string;
  name: string;
  key_prefix: string;
  ai_system_id: string;
  policy_version_id: string | null;
  scopes: AppKeyScope[];
  rate_limit_per_minute: number;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string | null;
  state: "active" | "expired" | "revoked";
  /** The key's own service identity: what its calls act as and the audit log names (not the person who made it). */
  service_principal?: AppKeyServicePrincipal | null;
};

export type AppKeyServicePrincipal = { user_id: string | null; actor: string; display_name: string; kind: "application_key" };

export type AppKeyList = { ai_system_id: string; items: AppKey[]; scopes: AppKeyScope[] };
export type AppKeyCreated = { key: AppKey; secret: string };

export const PROVIDER_KIND_LABELS: Record<ProviderKind, string> = {
  openai: "OpenAI",
  anthropic: "Anthropic",
  azure_openai: "Azure OpenAI",
  gemini: "Google Gemini",
  openai_compatible: "OpenAI-compatible (vLLM, Ollama, TGI, LM Studio, fine-tuned)",
};

export const SCOPE_LABELS: Record<AppKeyScope, string> = {
  chat_completions: "Chat completions (/openai-compatible/v1/chat/completions)",
  llm_gateway: "Gateway calls (/llm-gateway/chat/complete, /request, /response)",
  output_guardrails: "Output checks (/output-guardrails/check)",
  mcp: "MCP proxy for Claude Desktop / Cursor (/gateway/mcp/sessions/open, /tools/scan, /authorize)",
};

/** The scopes a new key starts with: the model routes. The MCP proxy's scope is asked for by name (as the API does). */
export const DEFAULT_APP_KEY_SCOPES: AppKeyScope[] = ["chat_completions", "llm_gateway", "output_guardrails"];

/** Which fields a provider kind needs in the form. */
export function providerNeeds(kind: ProviderKind): { baseUrl: "required" | "optional"; credential: "required" | "optional"; azure: boolean } {
  return {
    baseUrl: kind === "azure_openai" || kind === "openai_compatible" ? "required" : "optional",
    credential: kind === "openai_compatible" ? "optional" : "required",
    azure: kind === "azure_openai",
  };
}

export function emptyEndpointInput(): ModelEndpointInput {
  return {
    provider_kind: "openai_compatible",
    base_url: "",
    model_name: "",
    model_version_label: "",
    azure_deployment: "",
    azure_api_version: "",
    timeout_secs: 30,
    allow_plain_http: false,
    enabled: true,
  };
}

export function endpointInputFrom(endpoint: ModelEndpoint): ModelEndpointInput {
  return {
    provider_kind: endpoint.provider_kind,
    base_url: endpoint.base_url,
    model_name: endpoint.model_name,
    model_version_label: endpoint.model_version_label,
    azure_deployment: endpoint.azure_deployment,
    azure_api_version: endpoint.azure_api_version,
    timeout_secs: endpoint.timeout_secs,
    allow_plain_http: endpoint.allow_plain_http,
    enabled: endpoint.enabled,
  };
}

/** The credential as the console shows it: never the value, at most its last four characters. */
export function credentialLabel(endpoint: Pick<ModelEndpoint, "has_credential" | "credential_last4"> | null): string {
  if (!endpoint?.has_credential) return "No credential stored";
  return endpoint.credential_last4 ? `Stored, ending …${endpoint.credential_last4}` : "Stored";
}

/** One line about the last connection test. */
export function connectionTestSummary(result: Pick<ConnectionTestResult, "ok" | "latency_ms" | "model_reported" | "error"> | null): string {
  if (!result) return "Not tested yet";
  if (result.ok) {
    return `Connected in ${Math.round(result.latency_ms)} ms${result.model_reported ? ` · model ${result.model_reported}` : ""}`;
  }
  return `Failed after ${Math.round(result.latency_ms)} ms: ${result.error || "unknown error"}`;
}

export function keyStateLabel(key: Pick<AppKey, "state" | "expires_at">): string {
  if (key.state === "revoked") return "Revoked";
  if (key.state === "expired") return "Expired";
  return key.expires_at ? `Active until ${new Date(key.expires_at).toLocaleDateString()}` : "Active";
}

/** What a key's calls act as, as the audit log and evidence name it: service:app-key:<prefix>. */
export function keyActorLabel(key: Pick<AppKey, "key_prefix" | "service_principal">): string {
  return key.service_principal?.actor || `service:app-key:${key.key_prefix}`;
}

/** An ISO expiry a number of days from now, or null for a key that does not expire. */
export function expiryFromDays(days: string | number, now: Date = new Date()): string | null {
  const value = Number(days);
  if (!Number.isFinite(value) || value <= 0) return null;
  return new Date(now.getTime() + Math.round(value) * 86_400_000).toISOString();
}
