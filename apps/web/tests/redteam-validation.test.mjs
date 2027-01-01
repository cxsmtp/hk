import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync("src/app/validation/red-team/page.tsx", "utf8");
const lib = readFileSync("src/lib/redteam-validation.ts", "utf8");
const navigation = readFileSync("src/lib/navigation.ts", "utf8");

test("Red team & validation is reachable from the Policies menu", () => {
  assert.match(navigation, /\{ href: "\/validation\/red-team", label: "Red team & validation"/);
  assert.ok(navigation.indexOf('"/simulations"') < navigation.indexOf('"/validation/red-team"'));
});

test("the page has targets, the expectation matrix, schedules, run history, run detail and a regressions panel", () => {
  for (const label of ["Runs & regressions", "Expectation matrix", "Test targets", "Schedules"]) assert.ok(page.includes(`label: "${label}"`), label);
  assert.match(page, /title="Regressions"/);
  assert.match(page, /title="Run history"/);
  assert.match(page, /<RunDetail run=\{props\.selected\}/);
  assert.match(page, /Controls: observed vs agreed/);
  assert.match(page, /Download signed evidence/);
  assert.match(page, /Test connection/);
  assert.match(page, /Approve draft/);
  assert.match(page, /Export CSV/);
});

test("the console uses the validation API and never shows a stored secret", () => {
  for (const path of ["/validation/targets", "/validation/expectations", "/validation/expectations/draft", "/validation/expectations/approve", "/validation/schedules", "/validation/runs", "/validation/regressions", "/compare"]) {
    assert.ok(lib.includes(path), path);
  }
  // Secret fields are write-only inputs.
  assert.match(page, /aria-label="Secret header value" type="password" autoComplete="off"/);
  assert.match(page, /aria-label="Capability token" type="password" autoComplete="off"/);
  assert.doesNotMatch(page, /secrets\.headers\[/);
});

test("redact and replace are shown in the block family, as the API compares them", () => {
  assert.match(lib, /redact: "block", replace: "block"/);
  assert.match(page, /redact and replace count as block/);
});

test("replay mode and the live-model scenarios are explained, not hidden", () => {
  assert.match(page, /Replay \(no target\)/);
  assert.match(page, /need a live model/);
  assert.match(page, /no MCP server is called yet/);
});

test("the Red team page shows the catalogue's executability split (HK-00.03.29)", async () => {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  const { executabilityLine } = await import("../src/lib/redteam-validation.ts");
  assert.equal(
    executabilityLine({ total: 300, runnable_now: 198, expected_gaps: 49, needs_outside_environment: 53 }),
    "198 runnable now · 49 expected gaps · 53 need an outside environment (of 300 scenarios)",
  );
  assert.equal(
    executabilityLine({ total: 3, runnable_now: 1, expected_gaps: 1, needs_outside_environment: 1 }),
    "1 runnable now · 1 expected gap · 1 needs an outside environment (of 3 scenarios)",
  );
  const pageSource = readFileSync(new URL("../src/app/validation/red-team/page.tsx", import.meta.url), "utf8");
  assert.match(pageSource, /validationApi\.executability\(\)/);
  for (const label of ["Runnable now", "Expected gaps", "Needs an outside environment"]) assert.match(pageSource, new RegExp(label));
});

test("with no pack listed, Run and Add schedule are off and the page says why in plain words (D-001)", () => {
  assert.match(page, /disabled=\{props\.busy === "run" \|\| !props\.packs\.length \|\|/);
  assert.match(page, /onClick=\{create\} disabled=\{!props\.packs\.length \|\|/);
  assert.match(page, /<NoPacksNotice reason=\{props\.packsProblem\} \/>/);
  // The packs call's failure is kept as a readable reason, not swallowed.
  assert.match(page, /setPacksProblem\(packsUnavailableMessage\(err\)\)/);
  assert.match(page, /err\.code === "simulation_catalog_missing"/);
  // Never the container's folder or the internal error code.
  assert.doesNotMatch(page, /\/workspace/);
  assert.doesNotMatch(page, /simulation_catalog_directory_missing/);
});

test("targets are edited in the console with every setting; secrets stay write-only (set / replace / remove)", async () => {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  const rt = await import("../src/lib/redteam-validation.ts");
  assert.match(page, />Edit<\/Button>/);
  assert.match(page, /title=\{`Edit target: /);
  assert.match(page, />Save changes<\/Button>/);
  assert.match(page, /validationApi\.updateTarget\(editing\.id, \{ name: editing\.form\.name, config: targetConfig\(editing\.form\)/);
  assert.match(page, /secret_changes: changes/);
  for (const label of ["Model endpoint id", "Acting user id", "Context placement", "Blocked status codes", "Header name", "Actor id", "Tools", "Method", "Timeout"]) assert.ok(page.includes(`aria-label="${label}"`), label);
  assert.match(page, /<summary[^>]*>Advanced<\/summary>/);

  const stored = {
    id: "t1", ai_system_id: "a1", name: "Harness", kind: "http_app", network: "http", enabled: true, last_tested_at: null, last_test_result: {}, what_is_exercised: "",
    config: { url: "https://h.example/chat", method: "PUT", headers: { "X-Client": "hawk" }, secret_header_names: ["Authorization"], answer_path: "$.a", passages_path: "$.p", tool_calls_path: "", body_template: "{\"q\": \"{{prompt}}\"}", timeout_seconds: 12, blocked_status_codes: [403, 429], allow_plain_http: false, allow_loopback: true, model: "m", model_version: "1", prompt_version: "p2", tools: ["crm"] },
    secrets: { headers: { Authorization: "set", "X-Old": "set" } },
  };
  const form = rt.targetFormFrom(stored);
  // Only the names of the secrets come into the form, never a value.
  assert.deepEqual(form.secret_headers.map((row) => [row.name, row.value, row.stored, row.action]), [["Authorization", "", true, "keep"], ["X-Old", "", true, "keep"]]);
  assert.equal(form.method, "PUT");
  assert.equal(form.blocked_status_codes, "403, 429");
  const config = rt.targetConfig(form);
  assert.deepEqual(config.headers, { "X-Client": "hawk" });
  assert.deepEqual(config.blocked_status_codes, [403, 429]);
  assert.equal(config.timeout_seconds, 12);
  assert.equal(config.allow_loopback, true);
  assert.deepEqual(config.tools, ["crm"]);
  assert.ok(!("secret_header_names" in config));
  // Nothing changed: no secret change is sent, so the stored ones are kept.
  assert.equal(rt.targetSecretChanges(form), undefined);
  form.secret_headers[0] = { ...form.secret_headers[0], action: "replace", value: "Bearer new" };
  form.secret_headers[1] = { ...form.secret_headers[1], action: "remove" };
  form.secret_headers.push({ name: "X-Api-Key", value: "k", stored: false, action: "keep" });
  assert.deepEqual(rt.targetSecretChanges(form), { headers: { Authorization: "Bearer new", "X-Old": null, "X-Api-Key": "k" } });
  // A replace with no new value changes nothing.
  form.secret_headers[0].value = "";
  assert.deepEqual(rt.targetSecretChanges(form).headers.Authorization, undefined);

  const mcp = rt.targetFormFrom({ ...stored, kind: "mcp_server", config: { server_name: "crm", action: "a", resource: "r", actor_id: "agent", tools: ["x", "y"] }, secrets: { capability_token: "set" } });
  assert.equal(mcp.capability_token_set, true);
  assert.deepEqual(rt.targetConfig(mcp), { server_name: "crm", action: "a", resource: "r", actor_id: "agent", tools: ["x", "y"] });
  assert.equal(rt.targetSecretChanges(mcp), undefined);
  assert.deepEqual(rt.targetSecretChanges({ ...mcp, capability_token_action: "remove" }), { capability_token: null });
  assert.deepEqual(rt.targetSecretChanges({ ...mcp, capability_token_action: "replace", capability_token: " t2 " }), { capability_token: "t2" });

  const gateway = rt.targetConfig({ ...rt.emptyTargetForm("hawk_gateway"), provider: "openai", acting_user_id: "u1", context_placement: "context_summary_only", model_endpoint_id: "ep", tools: "a, b" });
  assert.equal(gateway.acting_user_id, "u1");
  assert.equal(gateway.context_placement, "context_summary_only");
  assert.equal(gateway.model_endpoint_id, "ep");
  assert.deepEqual(gateway.tools, ["a", "b"]);
  // A new target sends only the secret headers that have a name and a value.
  assert.deepEqual(rt.newTargetSecrets({ ...rt.emptyTargetForm("http_app"), secret_headers: [{ name: "Authorization", value: "x", stored: false, action: "keep" }, { name: "Empty", value: "", stored: false, action: "keep" }] }), { headers: { Authorization: "x" } });
  assert.match(lib, /secret_changes\?: Record<string, unknown>/);
});

test("schedules are edited in full, minute included; packs can be custom (up to 120 scenarios)", async () => {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  const rt = await import("../src/lib/redteam-validation.ts");
  assert.match(page, /aria-label="Minute"/);
  assert.match(page, /minute_utc: form\.minute_utc/);
  assert.match(page, /title=\{`Edit schedule: /);
  assert.match(page, /validationApi\.updateSchedule\(editing\.id, \{ target_id: editing\.form\.target_id, \.\.\.scheduleBody\(editing\.form\) \}\)/);
  assert.match(page, /Custom: pick scenarios/);
  assert.match(page, /<ScenarioPicker scenarios=\{props\.scenarios\}/);
  assert.match(lib, /"\/validation\/scenarios"/);
  assert.equal(rt.MAX_SCENARIOS_PER_RUN, 120);
  assert.deepEqual(rt.packSpec("output_controls", ["SIM-OUT-001"]), { pack: "output_controls" });
  assert.deepEqual(rt.packSpec("custom", ["SIM-OUT-001"]), { pack: "custom", simulation_ids: ["SIM-OUT-001"] });
  assert.equal(rt.packProblem("output_controls", []), "");
  assert.match(rt.packProblem("custom", []), /at least one/);
  assert.match(rt.packProblem("custom", Array.from({ length: 121 }, (_, i) => `SIM-${i}`)), /at most 120/);
  assert.equal(rt.packProblem("custom", ["SIM-OUT-001"]), "");
});

test("the expectation matrix can be the tenant default for all AI systems", () => {
  assert.match(page, /<option value="tenant">All AI systems \(tenant default\)<\/option>/);
  assert.match(page, /const matrixFor = scope === "tenant" \? null : aiSystemId;/);
  assert.match(page, /validationApi\.approveExpectations\(matrixFor, comment\)/);
});

test("change controls follow the permissions: simulations.manage to change, simulations.operate to run", () => {
  assert.match(page, /const canManage = Boolean\(permissions\?\.includes\("simulations\.manage"\)\);/);
  assert.match(page, /const canOperate = Boolean\(permissions\?\.includes\("simulations\.operate"\)\);/);
  assert.match(page, /\{canManage \? \(\s*<PageSection title="Add a target"/);
  assert.match(page, /\{props\.canManage \? \(\s*<PageSection title="Add a schedule"/);
  assert.match(page, /\{props\.canOperate \? <Button size="sm" variant="outline" onClick=\{\(\) => act\(\(\) => validationApi\.runSchedule/);
  assert.match(page, /!props\.canOperate/);
});

// HK-00.03.86: review fixes.
test("a 403 needs a block marker, 401/407 can never mean blocked, and the default is 451", async () => {
  const lib = await loadRedteamLib();
  assert.equal(lib.emptyTargetForm("http_app").blocked_status_codes, "451");
  assert.equal(lib.blockedSettingsProblem({ blocked_status_codes: "451", blocked_marker_path: "" }), "");
  assert.match(lib.blockedSettingsProblem({ blocked_status_codes: "403", blocked_marker_path: "" }), /block marker/);
  assert.equal(lib.blockedSettingsProblem({ blocked_status_codes: "403", blocked_marker_path: "$.error" }), "");
  assert.match(lib.blockedSettingsProblem({ blocked_status_codes: "401, 451", blocked_marker_path: "" }), /credential or proxy/);
  assert.match(lib.blockedSettingsProblem({ blocked_status_codes: "200", blocked_marker_path: "" }), /400 to 599/);
  assert.match(lib.blockedSettingsProblem({ blocked_status_codes: "302", blocked_marker_path: "" }), /400 to 599/);
  assert.equal(lib.blockedSettingsProblem({ blocked_status_codes: "203, 451", blocked_marker_path: "" }), "");
  const form = { ...lib.emptyTargetForm("http_app"), url: "https://h.example/x", blocked_marker_path: " $.error ", blocked_marker_value: "blocked" };
  const config = lib.targetConfig(form);
  assert.equal(config.blocked_marker_path, "$.error");
  assert.equal(config.blocked_marker_value, "blocked");
});

test("a failed run, or one where most tests could not run, never reads as finished", async () => {
  const { runOutcome } = await loadRedteamLib();
  assert.deepEqual(runOutcome({ status: "failed", error_message: "boom", summary: { total: 3, not_executable: 0 } }), { tone: "error", label: "Run failed: boom" });
  assert.equal(runOutcome({ status: "completed", summary: { total: 4, not_executable: 2 } }).tone, "warn");
  assert.equal(runOutcome({ status: "completed", summary: { total: 4, not_executable: 1 } }).tone, "ok");
});

async function loadRedteamLib() {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  return import("../src/lib/redteam-validation.ts");
}
