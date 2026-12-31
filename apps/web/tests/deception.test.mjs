import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

// Hawk AI Deceive (HK-00.03.82): src/lib/deception.ts, the /deception page and its menu entry.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLib() {
  const result = ts.transpileModule(source("lib/deception.ts"), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("a new decoy tool is checked before it is sent: name, description, delay and schema", async () => {
  const { toolProblem, MAX_DELAY_MS } = await loadLib();
  const schema = '{"type": "object", "properties": {}}';
  assert.equal(toolProblem("export_customer_db", "Export everything", 1500, schema), "");
  assert.equal(toolProblem("export_customer_db", "Export everything", 1500, ""), "");
  assert.match(toolProblem("1bad", "x", 0, schema), /starts with a letter/);
  assert.match(toolProblem("a".repeat(65), "x", 0, schema), /starts with a letter/);
  assert.match(toolProblem("ok", "  ", 0, schema), /Describe the tool/);
  assert.match(toolProblem("ok", "x", MAX_DELAY_MS + 1, schema), /0 to 5000/);
  assert.match(toolProblem("ok", "x", -1, schema), /0 to 5000/);
  assert.match(toolProblem("ok", "x", 0, "{not json"), /not valid JSON/);
  assert.match(toolProblem("ok", "x", 0, '{"type": "string"}'), /"type": "object"/);
  assert.equal(MAX_DELAY_MS, 5000);
});

test("a touch reads as who and where, never the arguments' values", async () => {
  const { hitWho, hitWhere, decoyKindLabel } = await loadLib();
  const hit = { agentIdentityId: "agent-42", userId: null, aiSystemId: null, appKeyPrefix: "hk_app_0123456789ab", clientApp: "claude-code", ip: "10.0.0.5", mcpServerId: "filesystem", sessionId: "s1", route: null, channel: "mcp_tool" };
  assert.equal(hitWho(hit), "agent agent-42 · key hk_app_0123456789ab… · claude-code · 10.0.0.5");
  assert.equal(hitWhere(hit), "MCP server filesystem · session s1");
  assert.equal(hitWhere({ ...hit, mcpServerId: null, route: "POST /openai-compatible/v1/chat/completions" }), "POST /openai-compatible/v1/chat/completions");
  assert.equal(hitWho({ ...hit, agentIdentityId: null, appKeyPrefix: null, clientApp: null, ip: null }), "unknown caller");
  assert.equal(decoyKindLabel("capability_token"), "Decoy agent token");
});

test("the page shows a credential once, and the menu offers Deceive only when it is licensed", () => {
  const page = source("app/deception/page.tsx");
  assert.match(page, /It is shown once/);
  assert.match(page, /"\/deception\/decoys"/);
  assert.match(page, /\/rotate/);
  assert.match(page, /"\/deception\/allowlist"/);
  assert.match(page, /never their values/);
  const sidebar = source("components/sidebar.tsx");
  assert.match(sidebar, /const deceive = modules\?\.deceive === true;/);
  assert.match(sidebar, /\{deceive \? \(\s*<Link\s+href="\/deception"/);
});

test("a decoy tool's reply defaults to a neutral 'temporarily unavailable' error, never a fake success", async () => {
  const { REPLY_KINDS, DEFAULT_REPLY_TEXT } = await loadLib();
  assert.equal(REPLY_KINDS[0].id, "unavailable");
  assert.match(DEFAULT_REPLY_TEXT, /temporarily unavailable/);
  const page = source("app/deception/page.tsx");
  assert.match(page, /reply: "unavailable"/);
  assert.doesNotMatch(page, /Request accepted/);
});

test("an allowlist entry's expiry is checked: optional, in the future, at most a year ahead", async () => {
  const { allowExpiryProblem, MAX_ALLOWLIST_DAYS } = await loadLib();
  const now = new Date("2026-06-01T00:00:00Z");
  assert.equal(allowExpiryProblem("", now), "");
  assert.equal(allowExpiryProblem("2026-07-01T00:00:00Z", now), "");
  assert.match(allowExpiryProblem("2026-05-01T00:00:00Z", now), /past/);
  assert.match(allowExpiryProblem("2028-01-01T00:00:00Z", now), new RegExp(String(MAX_ALLOWLIST_DAYS)));
  assert.match(allowExpiryProblem("not a date", now), /valid/);
  const page = source("app/deception/page.tsx");
  assert.match(page, /expires_at/);
  assert.match(page, /decoy_id/);
});

// HK-00.03.84: context canaries and containment.
test("a context canary is a decoy kind with three looks, and a touch says where it was seen", async () => {
  const { DECOY_KINDS, CANARY_FORMATS, decoyKindLabel, hitWhere, CHANNEL_LABELS } = await loadLib();
  assert.ok(DECOY_KINDS.some((k) => k.id === "context_canary"));
  assert.equal(decoyKindLabel("context_canary"), "Context canary");
  assert.deepEqual(CANARY_FORMATS.map((f) => f.id), ["document_id", "api_key", "cloud_key"]);
  assert.match(CANARY_FORMATS[0].label, /recommended/);
  const hit = { decoyKind: "context_canary", channel: "gateway.response", mcpServerId: null, route: "POST /llm-gateway/chat" };
  assert.equal(hitWhere(hit), CHANNEL_LABELS["gateway.response"]);
  assert.match(hitWhere({ ...hit, channel: "browser.prompt" }), /browser extension/);
});

test("containment says plainly what each action does and its states read as words", async () => {
  const { CONTAINMENT_HELP, containmentStatusLabel } = await loadLib();
  assert.deepEqual(Object.keys(CONTAINMENT_HELP).sort(), ["end_mcp_session", "isolate_agent", "release_agent", "revoke_app_key"]);
  assert.match(CONTAINMENT_HELP.revoke_app_key, /Cannot be undone/);
  assert.equal(containmentStatusLabel("pending_approval"), "Waiting for approval");
  assert.equal(containmentStatusLabel("succeeded"), "Done");
});

test("the page asks for containment from a touch and runs it only on approval", () => {
  const page = source("app/deception/page.tsx");
  assert.match(page, /\/containment-options/);
  assert.match(page, /\/containment`, \{ method: "POST"/);
  assert.match(page, /\$\{approve \? "approve" : "reject"\}/);
  assert.match(page, /"\/deception\/settings"/);
  assert.match(page, /Approve and run/);
  assert.match(page, /Nothing\s+runs until an administrator approves it/);
  assert.match(page, /Plant this value in the AI&apos;s own context/);
});

test("a canary seen in an MCP tool call says so, with its server and session (HK-00.03.85)", async () => {
  const { hitWhere } = await loadLib();
  const hit = { decoyKind: "context_canary", channel: "mcp.result", mcpServerId: "filesystem", sessionId: "s9", route: null };
  assert.equal(hitWhere(hit), "In what an MCP tool answered an agent (Hawk MCP proxy) · MCP server filesystem · session s9");
  assert.match(hitWhere({ ...hit, channel: "mcp.arguments", mcpServerId: null, sessionId: null }), /passed to an MCP tool/);
  assert.equal(hitWhere({ decoyKind: "mcp_tool", channel: "mcp_proxy", mcpServerId: "filesystem", sessionId: null }), "MCP server filesystem");
});
