import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLib() {
  const result = ts.transpileModule(source("lib/drive-agent-access.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("risk levels and chips follow the API's thresholds", async () => {
  const { riskLevel, riskTone, riskLabel, NEUTRAL_TONE } = await loadLib();
  assert.equal(riskLevel(80), "critical");
  assert.equal(riskLevel(50), "high");
  assert.equal(riskLevel(25), "medium");
  assert.equal(riskLevel(5), "low");
  assert.match(riskTone("critical"), /rose/);
  assert.match(riskTone("low"), /emerald/);
  assert.equal(riskTone("nonsense"), NEUTRAL_TONE);
  assert.equal(riskLabel("high", 55), "High · 55");
});

test("revoking is preview first, then execute with that preview id and confirm only after the typed word", async () => {
  const { canExecuteRevoke, previewPayload, executePayload, previewExpired, REVOKE_CONFIRM_TEXT, PREVIEW_VALID_MINUTES } = await loadLib();
  assert.equal(REVOKE_CONFIRM_TEXT, "REVOKE");
  assert.equal(PREVIEW_VALID_MINUTES, 15);
  assert.equal(canExecuteRevoke("REVOKE"), true);
  assert.equal(canExecuteRevoke(" REVOKE "), true);
  assert.equal(canExecuteRevoke("revoke"), false);
  assert.equal(canExecuteRevoke(""), false);
  assert.deepEqual(previewPayload(null), {});
  assert.deepEqual(previewPayload([]), {});
  assert.deepEqual(previewPayload(["u1"]), { user_ids: ["u1"] });
  assert.deepEqual(executePayload("p1", "REVOKE"), { preview_id: "p1", confirm: true });
  assert.deepEqual(executePayload("p1", "yes"), { preview_id: "p1", confirm: false });
  const now = new Date("2026-11-29T10:00:00Z");
  assert.equal(previewExpired("2026-11-29T10:10:00Z", now), false);
  assert.equal(previewExpired("2026-11-29T09:59:00Z", now), true);
  assert.equal(previewExpired(undefined, now), true);
});

test("the preview says nothing changed; the result counts outcomes", async () => {
  const { revokeSummary } = await loadLib();
  const base = { app_name: "ChatGPT", targets: [{ user_id: "u1", email: "a@x" }, { user_id: "u2", email: "b@x" }], scope: "all_users" };
  assert.equal(revokeSummary({ ...base, dry_run: true }), "Preview: 2 tokens of ChatGPT would be revoked for every user. Nothing has changed yet.");
  assert.equal(
    revokeSummary({ ...base, dry_run: false, results: [{ outcome: "revoked" }, { outcome: "already_gone" }, { outcome: "failed" }] }),
    "ChatGPT: 1 revoked, 1 already gone, 1 failed.",
  );
});

test("the Google form checks the key without quoting it", async () => {
  const { googleFormProblem } = await loadLib();
  const key = JSON.stringify({ type: "service_account", client_email: "a@b.iam.gserviceaccount.com", client_id: "1", private_key: "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n" });
  assert.equal(googleFormProblem({ adminEmail: "admin@acme.test", serviceAccountJson: key, hasStoredKey: false }), "");
  assert.equal(googleFormProblem({ adminEmail: "nope", serviceAccountJson: key, hasStoredKey: false }), "Enter the email of the Workspace admin Hawk AI acts as.");
  assert.equal(googleFormProblem({ adminEmail: "admin@acme.test", serviceAccountJson: "", hasStoredKey: true }), "");
  assert.equal(googleFormProblem({ adminEmail: "admin@acme.test", serviceAccountJson: "", hasStoredKey: false }), "Paste the service account JSON key.");
  const wrong = googleFormProblem({ adminEmail: "admin@acme.test", serviceAccountJson: JSON.stringify({ type: "authorized_user", private_key: "SECRET" }), hasStoredKey: false });
  assert.match(wrong, /service account key/);
  assert.doesNotMatch(wrong, /SECRET/);
  assert.equal(googleFormProblem({ adminEmail: "admin@acme.test", serviceAccountJson: "{nope", hasStoredKey: false }), "The service account key is not valid JSON.");
});

test("the Zoho form needs the Self Client and its code only for a first connection; every data centre is offered", async () => {
  const { zohoFormProblem, ZOHO_DATA_CENTRES } = await loadLib();
  assert.equal(zohoFormProblem({ dataCentre: "eu", clientId: "1000.X", clientSecret: "s", grantCode: "c", connected: false }), "");
  assert.match(zohoFormProblem({ dataCentre: "eu", clientId: "", clientSecret: "", grantCode: "", connected: false }), /Client ID/);
  assert.match(zohoFormProblem({ dataCentre: "eu", clientId: "1000.X", clientSecret: "s", grantCode: "", connected: false }), /code/);
  assert.equal(zohoFormProblem({ dataCentre: "eu", clientId: "", clientSecret: "", grantCode: "", connected: true }), "");
  assert.deepEqual(ZOHO_DATA_CENTRES.map((dc) => dc.code), ["us", "eu", "in", "au", "jp", "ca", "sa", "uk", "ae", "cn"]);
});

test("scope and breadth labels are short", async () => {
  const { scopeLabel, breadthLabel, formatWhen } = await loadLib();
  assert.equal(scopeLabel("https://www.googleapis.com/auth/drive.file"), "drive.file");
  assert.equal(breadthLabel("full"), "Full Drive");
  assert.equal(breadthLabel("external_link"), "External link");
  assert.equal(formatWhen(null), "Never");
  assert.equal(formatWhen("2026-11-29T10:20:30Z"), "2026-11-29 10:20 UTC");
});

test("the Integrations page shows both drive cards; Zoho's limits are said plainly", () => {
  const page = source("app/integrations/page.tsx");
  assert.match(page, /<DriveAgentAccessSection \/>/);
  const panel = source("components/integrations/drive-agent-access.tsx");
  assert.match(panel, /Zoho does not expose app grants via API — manual review checklist/);
  assert.match(panel, /Preview \(dry run\)/);
  assert.match(panel, /Type \{REVOKE_CONFIRM_TEXT\} to confirm/);
  assert.match(panel, /How to block this app/);
  // Phone width: the grant rows stack and nothing forces a horizontal scroll.
  assert.match(panel, /flex flex-col gap-2 border-b .* md:flex-row/);
  assert.doesNotMatch(panel, /min-w-\[\d{3,}px\]/);
  // Secrets are only typed in, never shown: no field is filled from a saved secret.
  assert.doesNotMatch(panel, /settings\?\.client_secret|service_account_json\s*\?\?/);
  const lib = source("lib/drive-agent-access.ts");
  assert.match(lib, /canRevoke: false/);
});

test("the API module calls the integrations routes", () => {
  const api = source("lib/drive-agent-access-api.ts");
  for (const path of ["/setup", "/connection", "/connection/test", "/sync", "/grants", "/revoke/preview", "/revoke/execute", "/actions", "/block-steps"]) {
    assert.ok(api.includes(path), path);
  }
  assert.match(api, /\/integrations\/\$\{slug\}\/agent-access/);
});

test("a saved but untested drive connection is not called Connected", async () => {
  const lib = await loadLib();
  assert.deepEqual(lib.connectionState(null), { label: "Not connected", tone: "none" });
  assert.deepEqual(lib.connectionState({ connected: false }), { label: "Not connected", tone: "none" });
  assert.deepEqual(lib.connectionState({ connected: true, last_test_status: "never" }), { label: "Saved, not tested", tone: "warn" });
  assert.deepEqual(lib.connectionState({ connected: true }), { label: "Saved, not tested", tone: "warn" });
  assert.deepEqual(lib.connectionState({ connected: true, last_test_status: "failed" }), { label: "Test failed", tone: "bad" });
  assert.deepEqual(lib.connectionState({ connected: true, last_test_status: "ok" }), { label: "Connected", tone: "ok" });
  const panel = source("components/integrations/drive-agent-access.tsx");
  assert.match(panel, /connectionState\(view\)\.label/);
  assert.doesNotMatch(panel, /view\?\.connected \? "Connected"/);
});
