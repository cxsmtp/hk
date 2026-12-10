/** A guardian's follow-up on an enforcement event (notify a channel, open a ticket) and what really happened to it. */
export type GuardianActionRow = {
  guardian_id: string;
  action: "notify" | "create_ticket" | string;
  target: string;
  status: "queued" | "not_delivered" | string;
  reason?: string;
};

const TARGETS: Record<string, string> = {
  email: "email",
  slack: "Slack",
  teams: "Microsoft Teams",
  jira: "Jira ticket",
  servicenow: "ServiceNow ticket",
};

/** "Email: queued for sending" or "Slack: not delivered: Hawk AI has no Slack connection to send to". Never reads as
 * delivered unless the worker reported it (the audit log has the outcome of queued items). */
export function guardianActionLabel(row: GuardianActionRow): string {
  const target = TARGETS[row.target] || row.target || (row.action === "create_ticket" ? "ticket" : "notification");
  const head = target.charAt(0).toUpperCase() + target.slice(1);
  if (row.status === "queued") return `${head}: queued for sending (the outcome is in the audit log)`;
  return `${head}: not delivered${row.reason ? `: ${row.reason}` : ""}`;
}
