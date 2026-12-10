import type { ConnectorSetupField } from "./types";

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
