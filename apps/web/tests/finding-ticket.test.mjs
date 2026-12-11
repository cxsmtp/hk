import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// Findings → Create ticket shows a real ticket key only when one was created in Jira or ServiceNow (HK-00.03.29).
registerProductionAliases();
const { ticketResultMessage, LOCAL_TICKET_NOTE_MESSAGE } = await import("../src/lib/finding-ticket.ts");

test("a local note says so and points at the server settings", () => {
  assert.equal(
    ticketResultMessage({ delivery: "local_note", ticket_id: "", ticket_system: "jira", message: "" }),
    "Saved as a local note — to create real tickets, an administrator sets the JIRA_ or SERVICENOW_ settings in deploy/.env",
  );
  assert.equal(ticketResultMessage({ ticket_id: "", ticket_system: "jira" }), LOCAL_TICKET_NOTE_MESSAGE);
});

test("a created ticket shows its real key", () => {
  assert.equal(
    ticketResultMessage({ delivery: "created", ticket_id: "SEC-42", ticket_system: "jira" }),
    "Ticket SEC-42 created in Jira",
  );
  assert.equal(
    ticketResultMessage({ delivery: "created", ticket_id: "INC0012", ticket_system: "servicenow" }),
    "Ticket INC0012 created in ServiceNow",
  );
});

test("a failed send is reported, not shown as created", () => {
  assert.match(
    ticketResultMessage({ delivery: "failed", ticket_id: "", ticket_system: "jira", message: "Not sent to Jira: HTTP 503. Saved as a local note." }),
    /Not sent to Jira/,
  );
});

test("the findings page and demo data no longer invent ticket ids", () => {
  const page = readFileSync(new URL("../src/app/discovery/findings/page.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(page, /Ticket created: \$\{result\.ticket_id\}/);
  assert.match(page, /ticketResultMessage\(result\)/);
  const fallback = readFileSync(new URL("../src/lib/demo-fallback.ts", import.meta.url), "utf8");
  assert.doesNotMatch(fallback, /ticket_id: nextId\("jira"\)/);
});
