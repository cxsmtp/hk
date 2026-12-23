import type { Connector, ConnectorSetupField, ConnectorUpdatePayload } from "./types";

/** CyberArk saved before the variant choice existed: Privilege Cloud only with an Identity tenant under
 * cyberark.cloud; a PVWA address (with or without /PasswordVault) is self-hosted. Same rule as the API's
 * cyberark_variant (app/services/integration_connector_service.py). */
export function inferCyberarkVariant(config: Record<string, unknown> | null | undefined): "privilege_cloud" | "self_hosted" {
  const stored = String(config?.cyberark_variant ?? "").trim().toLowerCase();
  if (stored === "privilege_cloud" || stored === "self_hosted") return stored;
  const raw = String(config?.identity_tenant_url ?? "").trim().toLowerCase().replace(/^https:\/\//, "").split("/")[0];
  if (!raw) return "self_hosted";
  const host = raw.includes(".") ? raw : `${raw}.id.cyberark.cloud`;
  return /^[a-z0-9-]+(\.[a-z0-9-]+)*\.cyberark\.cloud$/.test(host) ? "privilege_cloud" : "self_hosted";
}

/** The select fields of a connector being repaired, as it is saved: a select left untouched then sends the stored
 * choice, not its first option. */
export function repairSetupValues(
  providerKey: string,
  fields: ConnectorSetupField[],
  config: Record<string, unknown> | null | undefined,
): Record<string, string> {
  const values: Record<string, string> = {};
  for (const field of fields) {
    if (field.kind !== "select" || field.target !== "config") continue;
    const options = new Set((field.options ?? []).map((option) => option.value));
    let value = String(config?.[field.key] ?? "").trim();
    if (providerKey === "cyberark" && field.key === "cyberark_variant") value = inferCyberarkVariant(config);
    if (value && options.has(value)) values[field.key] = value;
  }
  return values;
}

/** A select's value as the form shows it: what was typed or chosen, else the repaired default, else the first option. */
function shownValue(field: ConnectorSetupField, values: Record<string, string>, defaults: Record<string, string>): string {
  const typed = values[field.key];
  if (typed !== undefined) return typed.trim();
  if (field.kind === "select") return (defaults[field.key] ?? field.options?.[0]?.value ?? "").trim();
  return "";
}

/** The fields the form shows now: one with ``show_when`` ({other field: value}) only while that field has that value
 * (Okta's API token or service app, GitHub's token or App, Vertex AI's key or workload identity). */
export function visibleSetupFields(
  fields: ConnectorSetupField[],
  values: Record<string, string>,
  defaults: Record<string, string> = {},
): ConnectorSetupField[] {
  const byKey = new Map(fields.map((field) => [field.key, field]));
  return fields.filter((field) => Object.entries(field.show_when ?? {}).every(([key, expected]) => {
    const other = byKey.get(key);
    return other ? shownValue(other, values, defaults) === expected : true;
  }));
}

/** What is wrong with the values of the shown fields, in the words the API gives (each field's ``pattern_message``):
 * a required field left empty (except when repairing, where empty keeps what is saved) or a value that does not have
 * the field's form. The API checks the same again. */
export function setupFieldProblems(
  fields: ConnectorSetupField[],
  values: Record<string, string>,
  { repairing = false, defaults = {} }: { repairing?: boolean; defaults?: Record<string, string> } = {},
): string[] {
  const problems: string[] = [];
  for (const field of visibleSetupFields(fields, values, defaults)) {
    const value = shownValue(field, values, defaults);
    if (!value) {
      if (field.required && !repairing) problems.push(`${field.label}: required`);
      continue;
    }
    if (field.pattern) {
      let matches = true;
      try {
        matches = new RegExp(field.pattern).test(value);
      } catch {
        matches = true;
      }
      if (!matches) problems.push(`${field.label}: ${field.pattern_message || "not in the expected form"}`);
    }
  }
  return problems;
}

function filled(values: Record<string, unknown>, ...keys: string[]): boolean {
  return keys.some((key) => String(values[key] ?? "").trim() !== "");
}

/** What the sign-in still lacks when the provider takes one of several credentials (each field is optional on its own),
 * in the API's words: the same rules as connector_setup_problems (app/services/integration_connector_service.py), which
 * refuses such a connector with 422. Empty when nothing is missing. */
export function setupCredentialProblems(
  providerKey: string,
  config: Record<string, unknown>,
  secrets: Record<string, unknown>,
): string[] {
  const choice = (key: string, fallback: string) => String(config[key] ?? "").trim() || fallback;
  switch (providerKey) {
    case "okta":
      return filled(secrets, "api_token") || (filled(secrets, "client_id") && filled(secrets, "private_key")) ? [] : ["Okta API token (or the service app's client ID and private key)"];
    case "github_copilot":
      return filled(secrets, "access_token") || (filled(config, "app_id") && filled(secrets, "private_key")) ? [] : ["GitHub token (or the App ID and private key)"];
    case "vertex_ai":
      return choice("auth_method", "service_account_key") === "workload_identity" || filled(secrets, "service_account_json") ? [] : ["Service account JSON key"];
    case "checkmarx":
      return filled(secrets, "api_key") || (filled(secrets, "client_id") && filled(secrets, "client_secret")) ? [] : ["API key (or OAuth client ID and secret)"];
    case "cyberark":
      if (filled(secrets, "access_token")) return [];
      if (choice("cyberark_variant", "privilege_cloud") === "privilege_cloud") {
        return filled(secrets, "client_id") && filled(secrets, "client_secret") ? [] : ["Service user and its password (or a session token)"];
      }
      return filled(secrets, "username") && filled(secrets, "password") ? [] : ["CyberArk user and password (or a session token)"];
    case "sailpoint":
      if (choice("api_variant", "identitynow_v3") === "iiq_scim") {
        return filled(secrets, "username") && filled(secrets, "password") ? [] : ["IdentityIQ user and password"];
      }
      return filled(secrets, "client_id") && filled(secrets, "client_secret") ? [] : ["Personal access token client ID and secret"];
    default:
      return [];
  }
}

/** A Directory (tenant) ID or Application (client) ID as Entra shows it on the app registration's Overview page. */
export const MICROSOFT_GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** The Microsoft Graph form, checked before anything is sent (Microsoft answers a malformed ID with AADSTS90013). The
 * API checks the same (build_microsoft_admin_consent_url). */
export function microsoftGraphFormProblems(values: {
  tenantId: string;
  clientId: string;
  redirectUri: string;
  clientSecret?: string;
  needSecret?: boolean;
  /** Certificate sign-in (HK-00.03.71): the PEM certificate and its PEM private key instead of a client secret. */
  credentialMode?: "client_secret" | "certificate";
  certificatePem?: string;
  privateKeyPem?: string;
}): string[] {
  const problems: string[] = [];
  const tenant = values.tenantId.trim();
  const client = values.clientId.trim();
  const redirect = values.redirectUri.trim();
  if (!tenant) problems.push("Directory tenant ID: required");
  else if (!MICROSOFT_GUID.test(tenant)) problems.push("Directory tenant ID: a GUID such as 00000000-0000-0000-0000-000000000000, from the app registration's Overview page");
  if (!client) problems.push("Application client ID: required");
  else if (!MICROSOFT_GUID.test(client)) problems.push("Application client ID: a GUID such as 00000000-0000-0000-0000-000000000000, from the app registration's Overview page");
  if (!redirect) problems.push("Registered redirect URI: required");
  else if (!/^https:\/\//i.test(redirect) && !/^http:\/\/(localhost|127\.0\.0\.1)([:/]|$)/i.test(redirect)) problems.push("Registered redirect URI: must start with https://");
  if (values.needSecret && values.credentialMode === "certificate") {
    const certificate = String(values.certificatePem ?? "").trim();
    const key = String(values.privateKeyPem ?? "").trim();
    if (!certificate) problems.push("Certificate: required (PEM, -----BEGIN CERTIFICATE-----)");
    else if (!certificate.includes("-----BEGIN CERTIFICATE-----")) problems.push("Certificate: paste the PEM certificate (-----BEGIN CERTIFICATE-----), not the .cer file's bytes or its thumbprint");
    if (!key) problems.push("Private key: required (the PEM text that starts with BEGIN PRIVATE KEY)");
    else if (!/-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(key)) problems.push("Private key: paste the unencrypted PEM private key (the text that starts with BEGIN PRIVATE KEY)");
  } else if (values.needSecret && !String(values.clientSecret ?? "").trim()) problems.push("Client secret: required");
  return problems;
}

/** Where Microsoft sends the admin back after consent: this console's own Integrations page (the address it is opened
 * at), never a fixed host. */
export function defaultMicrosoftRedirectUri(origin: string | null | undefined): string {
  const base = String(origin ?? "").trim().replace(/\/+$/, "");
  return base && base !== "null" ? `${base}/integrations` : "";
}

/** Provider names as the vendors write them (AWS, not Aws): the catalog's display name unless it is a raw key. */
const PROVIDER_LABELS: Record<string, string> = {
  entra_id: "Microsoft Entra ID",
  hmair_microsoft365_copilot: "Microsoft 365 Copilot",
  hmair_github_cloud: "GitHub Cloud",
  github: "GitHub Cloud",
  hmair_github_ghes: "GitHub Enterprise Server",
  microsoft_365: "Microsoft 365",
  azure_openai: "Azure OpenAI",
  chatgpt_enterprise: "ChatGPT Enterprise",
  github_copilot: "GitHub Copilot",
  vertex_ai: "Google Vertex AI",
  google_workspace: "Google Workspace",
  aws: "AWS",
  openai: "OpenAI",
};

export function providerLabel(providerKey: string | null | undefined, displayName?: string | null): string {
  const key = String(providerKey ?? "").trim().toLowerCase();
  if (PROVIDER_LABELS[key]) return PROVIDER_LABELS[key];
  const display = String(displayName ?? "").trim();
  // A display name is used as given (acronyms such as AWS stay upper case), unless it looks like a raw key
  // (snake_case or all lower case).
  if (display && !display.includes("_") && display !== display.toLowerCase()) return display;
  const words = (display || key || "Integration").replaceAll("_", " ");
  return words.replace(/\b\w/g, (letter) => letter.toUpperCase());
}

/** The name a new connector gets until someone types their own: it follows the provider chosen. */
export function defaultConnectorName(providerKey: string, displayName?: string | null): string {
  return `${providerLabel(providerKey, displayName)} Connector`;
}

/** Microsoft Graph providers: one app registration (tenant, client, secret), set up by the bootstrap form. */
export const MICROSOFT_GRAPH_PROVIDERS = new Set(["entra_id", "microsoft_365", "outlook", "teams", "onedrive_sharepoint", "office_apps", "microsoft_defender", "power_platform"]);

export function savedText(config: Record<string, unknown> | undefined, key: string): string {
  const value = config?.[key];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

/** What changes when the edit form is saved: the name if it changed, each shown setting that differs from what is
 * saved (an emptied optional one is removed), and each secret typed (an empty secret keeps what is saved). */
export function connectorEditPayload(
  connector: Pick<Connector, "name" | "provider_key" | "config">,
  fields: ConnectorSetupField[],
  name: string,
  values: Record<string, string>,
): ConnectorUpdatePayload {
  const payload: ConnectorUpdatePayload = {};
  if (name.trim() && name.trim() !== connector.name) payload.name = name.trim();
  const config: Record<string, unknown> = {};
  const secrets: Record<string, string> = {};
  for (const field of fields) {
    const value = values[field.key];
    if (value === undefined) continue;
    if (field.target === "secrets") {
      if (value.trim()) secrets[field.key] = value.trim();
    } else if (value.trim() !== savedText(connector.config, field.key)) {
      config[field.key] = value.trim();
    }
  }
  if (MICROSOFT_GRAPH_PROVIDERS.has(connector.provider_key)) {
    for (const key of ["tenant_id", "client_id"]) if (typeof config[key] === "string" && config[key]) secrets[key] = String(config[key]);
  }
  if (Object.keys(config).length) payload.config = config;
  if (Object.keys(secrets).length) payload.secrets = secrets;
  return payload;
}
