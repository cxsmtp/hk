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
