import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { deliveryState, destinationBody, invalidRecipients, parseRecipients, scheduleText, SIEM_FIELDS, siemConfig, streamState } from "../src/lib/notifications.mjs";
import { mayOpen, settingsNav } from "../src/lib/settings-menu.mjs";

// Settings → Alert destinations, SIEM streaming and Scheduled reports (src/app/settings/{alerts,siem,report-emails},
// src/lib/notifications.mjs) against the API (apps/api/app/api/routers/notifications.py and
// app/services/notifications). Synthetic addresses only.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const repo = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const router = repo("apps/api/app/api/routers/notifications.py");

test("recipients: split on commas, semicolons, spaces and lines, each once; bad addresses named", () => {
  assert.deepEqual(parseRecipients(" ciso@example.com, soc@example.com;\nCISO@example.com  ops@example.com,,"), ["ciso@example.com", "soc@example.com", "ops@example.com"]);
  assert.deepEqual(parseRecipients(""), []);
  assert.deepEqual(invalidRecipients(["a@example.com", "nope", "x@y", "<a@b.co>"]), ["nope", "x@y", "<a@b.co>"]);
  // The server's own check (app/services/mailer.py EMAIL) and cap (report_emails.MAX_RECIPIENTS) decide.
  assert.match(repo("apps/api/app/services/mailer.py"), /^EMAIL = re\.compile/m);
  assert.match(repo("apps/api/app/services/notifications/report_emails.py"), /^MAX_RECIPIENTS = 20$/m);
});

test("schedules are worded as the server runs them (UTC hour, weekday 0 = Monday, day 1 to 28)", () => {
  assert.equal(scheduleText({ frequency: "daily", hourUtc: 7 }), "Daily at 07:00 UTC");
  assert.equal(scheduleText({ frequency: "weekly", weekday: 0, hourUtc: 6 }), "Every Monday at 06:00 UTC");
  assert.equal(scheduleText({ frequency: "weekly", weekday: 6, hourUtc: 23 }), "Every Sunday at 23:00 UTC");
  assert.equal(scheduleText({ frequency: "monthly", dayOfMonth: 28, hourUtc: 0 }), "On day 28 of each month at 00:00 UTC");
  const service = repo("apps/api/app/services/notifications/report_emails.py");
  assert.ok(service.includes('"The day of the week is 0 (Monday) to 6 (Sunday)."') && service.includes('"The day of the month is 1 to 28."'));
  assert.match(service, /FREQUENCIES = \{"daily": 1, "weekly": 7, "monthly": 30\}/);
});

test("a destination's body: the address only when typed, so an edit keeps the saved one", () => {
  assert.deepEqual(destinationBody({ kind: "slack", name: " #sec ", url: " https://hooks.slack.com/services/T/B/x ", eventTypes: ["prompt.blocked"], minSeverity: "high" }), {
    kind: "slack",
    name: "#sec",
    url: "https://hooks.slack.com/services/T/B/x",
    eventTypes: ["prompt.blocked"],
    minSeverity: "high",
    enabled: true,
  });
  const edit = destinationBody({ name: "x", url: "  ", eventTypes: [], minSeverity: "low", enabled: false });
  assert.ok(!("url" in edit) && !("kind" in edit) && edit.enabled === false);
  const service = repo("apps/api/app/services/notifications/alerts.py");
  for (const key of ["kind", "url", "name", "eventTypes", "minSeverity", "enabled"]) assert.ok(service.includes(`body.get("${key}")`), key);
});

test("a SIEM stream's config: the server's field names; empty secrets keep the saved one; the port a number", () => {
  const service = repo("apps/api/app/services/notifications/siem_stream.py");
  for (const [kind, fields] of Object.entries(SIEM_FIELDS)) {
    assert.ok(service.includes(`kind == "${kind}"`), kind);
    for (const field of fields) assert.ok(service.includes(`"${field.key}"`), `${kind}.${field.key}`);
  }
  assert.deepEqual(siemConfig("splunk_hec", { url: " https://splunk.example.com:8088 ", token: "", index: "hawk", sourcetype: "hawk:audit", host: "ignored" }), {
    url: "https://splunk.example.com:8088",
    index: "hawk",
    sourcetype: "hawk:audit",
  });
  assert.deepEqual(siemConfig("syslog", { host: "siem.example.com", port: "6514", format: "json", client_key_pem: "" }), { host: "siem.example.com", port: 6514, format: "json" });
  assert.equal(siemConfig("sentinel", { client_secret: "s3cret" }).client_secret, "s3cret");
  assert.deepEqual(siemConfig("nope", { host: "x" }), {});
});

test("states: a stream's backlog and failures, a delivery's retries", () => {
  const stream = { enabled: true, status: "ok", backlog: 0, consecutiveFailures: 0 };
  assert.deepEqual(streamState(stream), { tone: "ok", text: "Up to date" });
  assert.deepEqual(streamState({ ...stream, backlog: 1200 }), { tone: "warn", text: "1,200 events behind" });
  assert.deepEqual(streamState({ ...stream, status: "failing", consecutiveFailures: 3, backlog: 9 }), { tone: "bad", text: "Failing (3 in a row)" });
  assert.deepEqual(streamState({ ...stream, enabled: false }), { tone: "", text: "Paused" });
  assert.equal(deliveryState({ status: "failed", attempts: 7 }).text, "Failed after 7 attempts");
  assert.equal(deliveryState({ status: "pending", attempts: 0 }).text, "Queued");
  assert.equal(deliveryState({ status: "pending", attempts: 2 }).text, "Retrying (attempt 3)");
  assert.equal(deliveryState({ status: "delivered", attempts: 1 }).tone, "ok");
});

test("the pages call the API's endpoints, and the API requires settings.manage for every one", () => {
  const alerts = source("app/settings/alerts/page.tsx");
  assert.ok(alerts.includes('"/settings/alerts"') && alerts.includes("/test`") && alerts.includes("/rotate-secret`") && alerts.includes("/retry`"));
  assert.ok(alerts.includes("answer.signingSecret") && alerts.includes("not shown again"));
  const siem = source("app/settings/siem/page.tsx");
  assert.ok(siem.includes('"/settings/siem"') && siem.includes('"/settings/siem/streams"') && siem.includes("Send test event") && siem.includes("stream.backlog"));
  const reports = source("app/settings/report-emails/page.tsx");
  assert.ok(reports.includes('"/settings/report-schedules"') && reports.includes("/send`") && reports.includes('href="/settings/email"'));
  for (const [method, path] of [
    ["get", "/settings/alerts"],
    ["post", "/settings/alerts/destinations"],
    ["post", "/settings/alerts/destinations/{destination_id}/test"],
    ["post", "/settings/alerts/destinations/{destination_id}/rotate-secret"],
    ["post", "/settings/alerts/deliveries/{delivery_id}/retry"],
    ["get", "/settings/siem"],
    ["post", "/settings/siem/streams"],
    ["post", "/settings/siem/streams/{stream_id}/test"],
    ["get", "/settings/report-schedules"],
    ["post", "/settings/report-schedules/{schedule_id}/send"],
  ])
    assert.ok(router.includes(`@router.${method}("${path}")`), `${method} ${path}`);
  assert.equal((router.match(/ctx: ManageContext/g) || []).length, (router.match(/@router\./g) || []).length);
  assert.match(router, /ManageContext = Annotated\[TenantContext, Depends\(require_permission\("settings\.manage"\)\)\]/);
});

test("the menu: Alerts & reports for owners and admins, after Data protection", () => {
  for (const href of ["/settings/alerts", "/settings/siem", "/settings/report-emails"]) {
    assert.ok(mayOpen(href, ["settings.manage"]) && !mayOpen(href, ["audit.view", "dashboard.view"]), href);
  }
  const labels = settingsNav(["settings.manage", "policies.view"]).map((g) => g.label);
  assert.deepEqual(labels.slice(labels.indexOf("Data protection"), labels.indexOf("Data protection") + 2), ["Data protection", "Alerts & reports"]);
});

test("the guide's numbers are the code's", () => {
  const guide = source("lib/guide/topics/alerts-and-siem.ts");
  const alerts = repo("apps/api/app/services/notifications/alerts.py");
  const siem = repo("apps/api/app/services/notifications/siem_stream.py");
  assert.match(alerts, /^BACKOFF_SECONDS = \(30, 120, 600, 1800, 7200, 21600\)$/m);
  assert.ok(guide.includes("after 30 seconds, 2 minutes, 10 minutes, 30 minutes, 2 hours and 6 hours") && guide.includes("After the seventh attempt"));
  assert.match(alerts, /^MAX_ATTEMPTS = len\(BACKOFF_SECONDS\) \+ 1$/m);
  assert.match(alerts, /^GROUP_WINDOW_SECONDS = 600$/m);
  assert.ok(guide.includes("within 10 minutes are grouped"));
  assert.match(alerts, /^RATE_LIMIT = 20$/m);
  assert.ok(guide.includes("at most 20 messages a minute"));
  assert.match(alerts, /^REPLAY_WINDOW_SECONDS = 300$/m);
  assert.ok(guide.includes("more than 5 minutes from your clock"));
  assert.match(alerts, /^PERMANENT_STATUSES = frozenset\(\{400, 401, 403, 404, 410\}\)$/m);
  assert.ok(guide.includes("400, 401, 403, 404 or 410"));
  assert.match(siem, /^BATCH = 200$/m);
  assert.ok(guide.includes("up to 200 events a request"));
  assert.ok(siem.includes('DEFAULT_SENTINEL_STREAM = "Custom-HawkAI_CL"') && guide.includes("`Custom-HawkAI_CL`"));
  assert.ok(siem.includes('DEFAULT_SOURCETYPE = "hawk:audit"') && guide.includes("`hawk:audit`"));
  assert.ok(alerts.includes('"X-Hawk-Timestamp"') && alerts.includes('"X-Hawk-Signature"') && alerts.includes('f"v1={digest}"'));
  // Every event the API knows is in the guide's table, by its label.
  for (const m of repo("apps/api/app/services/notifications/events.py").matchAll(/^    "([a-z_.]+)": \{"label": "([^"]+)"/gm)) assert.ok(guide.includes(`["${m[2]}"`), m[1]);
});
