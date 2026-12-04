import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

// Governance → an AI system's model endpoint and application keys: src/lib/ai-system-connectivity.ts, the panel, the
// governance page and the API client, against the API (app/api/routers/ai_system_connectivity.py).
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const panel = source("components/governance/ai-system-connectivity-panel.tsx");
const page = source("app/governance/page.tsx");
const api = source("lib/api.ts");

async function loadLib() {
  const result = ts.transpileModule(source("lib/ai-system-connectivity.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("each provider kind asks for what the API needs", async () => {
  const { providerNeeds, PROVIDER_KIND_LABELS } = await loadLib();
  assert.deepEqual(Object.keys(PROVIDER_KIND_LABELS), ["openai", "anthropic", "azure_openai", "gemini", "openai_compatible"]);
  assert.deepEqual(providerNeeds("openai_compatible"), { baseUrl: "required", credential: "optional", azure: false });
  assert.deepEqual(providerNeeds("azure_openai"), { baseUrl: "required", credential: "required", azure: true });
  assert.deepEqual(providerNeeds("openai"), { baseUrl: "optional", credential: "required", azure: false });
});

test("the credential is shown by its last four characters at most, and tests read in one line", async () => {
  const { credentialLabel, connectionTestSummary, keyStateLabel, keyActorLabel, expiryFromDays } = await loadLib();
  assert.equal(credentialLabel(null), "No credential stored");
  assert.equal(credentialLabel({ has_credential: true, credential_last4: "9f3a" }), "Stored, ending …9f3a");
  assert.equal(credentialLabel({ has_credential: true, credential_last4: "" }), "Stored");
  assert.equal(connectionTestSummary(null), "Not tested yet");
  assert.equal(connectionTestSummary({ ok: true, latency_ms: 41.6, model_reported: "llama-3", error: null }), "Connected in 42 ms · model llama-3");
  assert.equal(
    connectionTestSummary({ ok: false, latency_ms: 10, model_reported: "", error: "The model endpoint answered HTTP 401 (the credential was refused)." }),
    "Failed after 10 ms: The model endpoint answered HTTP 401 (the credential was refused).",
  );
  assert.equal(keyStateLabel({ state: "revoked", expires_at: null }), "Revoked");
  assert.equal(keyStateLabel({ state: "active", expires_at: null }), "Active");
  assert.equal(keyActorLabel({ key_prefix: "hk_app_3f9c2a1b7d4e", service_principal: null }), "service:app-key:hk_app_3f9c2a1b7d4e");
  assert.equal(
    keyActorLabel({ key_prefix: "hk_app_x", service_principal: { user_id: "u", actor: "service:app-key:hk_app_x", display_name: "Application key: bot", kind: "application_key" } }),
    "service:app-key:hk_app_x",
  );
  assert.equal(expiryFromDays("", new Date("2026-01-01T00:00:00Z")), null);
  assert.equal(expiryFromDays("30", new Date("2026-01-01T00:00:00Z")), "2026-01-31T00:00:00.000Z");
});

test("the API client uses the AI system routes for endpoints and keys", () => {
  assert.match(api, /\/model-endpoint`, \{ method: "PUT"/);
  assert.match(api, /\/model-endpoint\/test`, \{ method: "POST" \}/);
  assert.match(api, /\/model-endpoint`, \{ method: "DELETE" \}/);
  assert.match(api, /\/app-keys`, \{ method: "POST"/);
  assert.match(api, /\/revoke`, \{ method: "POST" \}/);
});

test("the governance page opens the model endpoint and application keys of a system", () => {
  assert.match(page, /AISystemConnectivityPanel/);
  assert.match(page, /"Model & keys"/);
  assert.match(panel, /Model endpoint · \$\{aiSystemName\}/);
  assert.match(panel, /Application keys · \$\{aiSystemName\}/);
  assert.match(panel, /Test connection/);
});

test("a new key is shown once with a copy button; the list shows prefixes only; keys can be revoked", () => {
  assert.match(panel, /Copy this key now: it is shown only once\./);
  assert.match(panel, /navigator\.clipboard\.writeText\(created\.secret\)/);
  assert.match(panel, /\{key\.key_prefix\}…/);
  assert.doesNotMatch(panel, /key\.secret/);
  assert.match(panel, /api\.revokeAppKey\(aiSystemId, key\.id\)/);
  // Each key is its own service identity, shown with it; calls never act as the person who made the key.
  assert.match(panel, /"Acts as"/);
  assert.match(panel, /keyActorLabel\(key\)/);
  assert.match(panel, /its calls act as the key, not as the person who made it/);
  assert.doesNotMatch(panel, /on the authority of the person who made the key/);
  // The credential field is write-only.
  assert.match(panel, /type="password"/);
  assert.match(panel, /leave empty to keep it/);
});
