/** Microsoft Defender's permissions and their status (HK-00.03.71): the catalog lists every permission the connector
 * uses once (GET /monitoring/connectors/providers → permissions), and each pull keeps what it found (the connector's
 * defender_status: granted or not, from the tokens; what became of the part it serves). */

export type DefenderPermission = {
  part: string;
  label: string;
  api: "Microsoft Graph" | "WindowsDefenderATP" | string;
  permission: string;
  also?: string[];
  required: boolean;
};

export type DefenderPermissionStatusRow = {
  part: string;
  label: string;
  api: string;
  permission: string;
  required: boolean;
  granted: boolean | null;
  status: string;
};

export type DefenderStatus = {
  cloud: string;
  cloud_label: string;
  portal: string;
  endpoint_api: "on" | "off" | string;
  admin_consent_url: string;
  permissions: DefenderPermissionStatusRow[];
};

/** The permissions of one API, required first, in the catalog's order. */
export function defenderPermissionsByApi(permissions: DefenderPermission[] | undefined | null): Array<{ api: string; required: string[]; optional: string[] }> {
  const groups = new Map<string, { api: string; required: string[]; optional: string[] }>();
  for (const row of permissions ?? []) {
    const group = groups.get(row.api) ?? { api: row.api, required: [], optional: [] };
    const list = row.required ? group.required : group.optional;
    if (!list.includes(row.permission)) list.push(row.permission);
    groups.set(row.api, group);
  }
  return [...groups.values()];
}

/** The status the last pull kept on the connector (its defender_status), or null when it has none yet (never
 * pulled, or last pulled before 0.3.71). */
export function defenderStatusOf(connector: { defender_status?: DefenderStatus | null } | null | undefined): DefenderStatus | null {
  const status = connector?.defender_status ?? null;
  return status && Array.isArray(status.permissions) ? status : null;
}

export type DefenderRowTone = "ok" | "missing" | "partial" | "off" | "unknown";

/** One row of the status block in plain words. */
export function defenderRowState(row: DefenderPermissionStatusRow, endpointApi: string): { tone: DefenderRowTone; text: string } {
  if (row.api === "WindowsDefenderATP" && endpointApi === "off") return { tone: "off", text: "Off (API region set to Off)" };
  // HK-00.03.72: Ti.ReadWrite.All is only needed once "Send Hawk AI blocks to Defender" is on.
  if (row.part === "indicators" && row.status === "off") {
    return { tone: "off", text: row.granted === true ? "Granted; sending Hawk AI blocks to Defender is off" : "Needed only to send Hawk AI blocks to Defender (off)" };
  }
  if (row.part === "indicators" && row.status === "on" && row.granted === true) return { tone: "ok", text: "Granted; Hawk AI blocks are sent to Defender" };
  if (row.granted === false) return { tone: "missing", text: row.required ? "Not granted: add it and grant admin consent" : "Not granted (optional)" };
  if (row.status === "failed") return { tone: "missing", text: "Granted, but the last read failed (see the pull message)" };
  if (row.status === "partial") return { tone: "partial", text: "Read in part: the rest follows on the next pulls" };
  if (row.status === "skipped") return { tone: "unknown", text: "Skipped this pull" };
  if (row.status === "not_due") return { tone: "ok", text: "Granted; read on its own schedule" };
  if (row.granted === true) return { tone: "ok", text: row.status === "ok" ? "Granted and read" : "Granted" };
  return { tone: "unknown", text: "Not known yet (the token's permissions could not be read)" };
}

/** What the next step is, when there is one: the permissions to add before admin consent. */
export function defenderMissing(status: DefenderStatus | null): string[] {
  if (!status) return [];
  return status.permissions
    .filter((row) => row.granted === false && row.required && !(row.api === "WindowsDefenderATP" && status.endpoint_api === "off"))
    .map((row) => row.permission);
}
