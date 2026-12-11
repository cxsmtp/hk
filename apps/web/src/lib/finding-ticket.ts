import type { FindingTicketResponse } from "@/lib/types";

/** What the console says when a ticket was only kept in Hawk AI (no Jira/ServiceNow connected). */
export const LOCAL_TICKET_NOTE_MESSAGE =
  "Saved as a local note — to create real tickets, an administrator sets the JIRA_ or SERVICENOW_ settings in deploy/.env";

/** The toast after Findings → Create ticket: a real ticket key only when one was created. */
export function ticketResultMessage(result: Pick<FindingTicketResponse, "delivery" | "ticket_id" | "ticket_system" | "message">): string {
  const system = result.ticket_system === "servicenow" ? "ServiceNow" : "Jira";
  if (result.delivery === "created" && result.ticket_id) {
    return `Ticket ${result.ticket_id} created in ${system}`;
  }
  if (result.delivery === "failed") {
    return result.message || `Not sent to ${system}. Saved as a local note.`;
  }
  return LOCAL_TICKET_NOTE_MESSAGE;
}
