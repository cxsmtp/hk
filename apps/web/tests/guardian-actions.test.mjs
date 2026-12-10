import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { registerProductionAliases } from "./fixtures/ts-alias-hooks.mjs";

// Guardian notify / create_ticket are shown as queued or "not delivered: <reason>", never as done (HK-00.03.29).
registerProductionAliases();
const { guardianActionLabel } = await import("../src/lib/guardian-actions.ts");

test("not delivered says why", () => {
  assert.equal(
    guardianActionLabel({ guardian_id: "g", action: "notify", target: "slack", status: "not_delivered", reason: "Hawk AI has no Slack connection to send to" }),
    "Slack: not delivered: Hawk AI has no Slack connection to send to",
  );
  assert.equal(
    guardianActionLabel({ guardian_id: "g", action: "create_ticket", target: "jira", status: "not_delivered", reason: "Jira is not connected (Integrations)" }),
    "Jira ticket: not delivered: Jira is not connected (Integrations)",
  );
});

test("queued is not shown as delivered", () => {
  const label = guardianActionLabel({ guardian_id: "g", action: "notify", target: "email", status: "queued" });
  assert.match(label, /^Email: queued for sending/);
  assert.doesNotMatch(label, /\bsent\b|delivered\b(?!.*not)/i);
});

test("the event panel shows guardian follow-ups", () => {
  const page = readFileSync(new URL("../src/app/interaction-security/page.tsx", import.meta.url), "utf8");
  assert.match(page, /Guardian follow-ups/);
  assert.match(page, /guardianActionLabel\(row\)/);
});
