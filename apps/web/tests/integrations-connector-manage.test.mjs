import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const read = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const page = read("app/integrations/page.tsx");
const controlRoom = read("components/integrations/connector-control-room.tsx");
const manage = read("components/integrations/connector-manage.tsx");
const api = read("lib/api.ts");
// Each provider's setup steps are a section of the Knowledge Center (docs.cyquake.com), linked by the API.
const guides = readFileSync(new URL("../../api/app/services/integration_connector_service.py", import.meta.url), "utf8");

async function loadPrefill() {
  const result = ts.transpileModule(read("lib/connector-setup-prefill.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("D-004: the selected connector can be edited, disabled and deleted, with an in-page confirmation", () => {
  assert.match(controlRoom, /<ConnectorManage key=\{connector\.id\}/);
  assert.match(page, /onUpdateConnector=\{updateConnectorSettings\}/);
  assert.match(page, /onDeleteConnector=\{deleteConnector\}/);
  assert.match(api, /deleteConnector: \(connectorId: string\) =>\s*request<void>\(`\/monitoring\/connectors\/\$\{encodeURIComponent\(connectorId\)\}`, \{ method: "DELETE" \}\)/);
  // A delete answers 204 with no body.
  assert.match(api, /if \(res\.status === 204\) return undefined as T;/);
  for (const label of ["Edit", "Disable", "Enable", "Delete connector", "Save changes", "Saved; leave empty to keep"]) assert.ok(manage.includes(label), label);
  assert.match(manage, /role="alertdialog"/);
  assert.doesNotMatch(manage, /window\.confirm|\bconfirm\(/);
});

test("D-004: an edit sends only what changed, secrets only when typed, Graph IDs to the secrets too", async () => {
  const { connectorEditPayload } = await loadPrefill();
  const fields = [
    { key: "base_url", label: "Jira site", kind: "text", target: "config", required: true },
    { key: "email", label: "Email", kind: "text", target: "secrets", required: true },
    { key: "api_token", label: "API token", kind: "secret", target: "secrets", required: true },
  ];
  const jira = { name: "Jira", provider_key: "jira", config: { base_url: "https://acme.atlassian.net" } };
  assert.deepEqual(connectorEditPayload(jira, fields, "Jira", { base_url: "https://acme.atlassian.net", api_token: "" }), {});
  assert.deepEqual(
    connectorEditPayload(jira, fields, "Jira prod", { base_url: "https://acme2.atlassian.net", api_token: " new " }),
    { name: "Jira prod", config: { base_url: "https://acme2.atlassian.net" }, secrets: { api_token: "new" } },
  );
  const graphFields = [
    { key: "tenant_id", label: "Tenant", kind: "text", target: "config", required: true },
    { key: "client_id", label: "Client", kind: "text", target: "config", required: true },
  ];
  const guid = "11111111-2222-4333-8444-555555555555";
  assert.deepEqual(
    connectorEditPayload({ name: "Entra", provider_key: "entra_id", config: { tenant_id: "old", client_id: "c" } }, graphFields, "Entra", { tenant_id: guid, client_id: "c" }),
    { config: { tenant_id: guid }, secrets: { tenant_id: guid } },
  );
});

test("D-005: SailPoint, CyberArk and the plain-token form refuse a connector without credentials", async () => {
  const { setupCredentialProblems } = await loadPrefill();
  assert.deepEqual(setupCredentialProblems("sailpoint", {}, {}), ["Personal access token client ID and secret"]);
  assert.deepEqual(setupCredentialProblems("sailpoint", {}, { client_id: "a", client_secret: "b" }), []);
  assert.deepEqual(setupCredentialProblems("sailpoint", { api_variant: "iiq_scim" }, { client_id: "a", client_secret: "b" }), ["IdentityIQ user and password"]);
  assert.deepEqual(setupCredentialProblems("cyberark", { cyberark_variant: "self_hosted" }, { username: "u", password: "p" }), []);
  assert.equal(setupCredentialProblems("cyberark", {}, { username: "u", password: "p" }).length, 1);
  assert.match(page, /else missing\.push\("Access token \/ API key: required"\)/);
  assert.match(page, /missing\.push\(\.\.\.setupCredentialProblems\(selectedProvider, config, secrets\)\)/);
  assert.match(page, /<FormProblems problems=\{formProblems\} \/>/);
});

test("D-008: the connector name follows the provider until someone types their own", async () => {
  const { defaultConnectorName } = await loadPrefill();
  assert.equal(defaultConnectorName("sailpoint", "SailPoint"), "SailPoint Connector");
  assert.equal(defaultConnectorName("entra_id"), "Microsoft Entra ID Connector");
  assert.match(page, /const connectorName = typedConnectorName \?\? suggestedConnectorName \?\? defaultConnectorName\(selectedProvider, provider\?\.display_name\);/);
  assert.match(page, /onChange=\{\(event\) => chooseProvider\(event\.target\.value\)\}/);
  assert.match(page, /onChange=\{\(event\) => setTypedConnectorName\(event\.target\.value\)\}/);
  assert.doesNotMatch(page, /setConnectorName\(/);
});

test("D-009: the redirect URI is this console's own address, never a fixed host", async () => {
  const { defaultMicrosoftRedirectUri } = await loadPrefill();
  assert.equal(defaultMicrosoftRedirectUri("https://localhost:8443"), "https://localhost:8443/integrations");
  assert.equal(defaultMicrosoftRedirectUri("https://hawk.acme.example/"), "https://hawk.acme.example/integrations");
  assert.equal(defaultMicrosoftRedirectUri("null"), "");
  assert.doesNotMatch(page, /hawk\.localhost/);
  assert.match(page, /defaultMicrosoftRedirectUri\(window\.location\.origin\)/);
});

test("D-010: tenant and client IDs are checked as GUIDs before anything is sent, and an error is shown once", async () => {
  const { microsoftGraphFormProblems } = await loadPrefill();
  const problems = microsoftGraphFormProblems({ tenantId: "not-a-guid", clientId: "<script>alert(1)</script>", redirectUri: "https://localhost:8443/integrations", clientSecret: "s", needSecret: true });
  assert.equal(problems.length, 2);
  assert.match(problems[0], /Directory tenant ID: a GUID/);
  assert.match(problems[1], /Application client ID: a GUID/);
  assert.deepEqual(microsoftGraphFormProblems({ tenantId: "11111111-2222-4333-8444-555555555555", clientId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", redirectUri: "https://x.example/integrations", clientSecret: "", needSecret: false }), []);
  assert.match(page, /if \(!microsoftFormReady\(true\)\) return;/);
  assert.match(page, /if \(!microsoftFormReady\(false\)\) return;/);
  // The evaluation error and the persisted pull error are not repeated when the fetched-items panel already says it.
  assert.match(controlRoom, /showPersistedPullError/);
  assert.match(controlRoom, /\{showEvaluationError \? \(/);
});

test("D-011: every provider links to its own Knowledge Center section, and every Graph form links to it", () => {
  for (const anchor of ["checkmarx-one", "microsoft-defender", "microsoft-365", "google-workspace", "openai", "anthropic", "azure-ai", "aws", "slack", "jira", "crowdstrike", "netskope", "zscaler", "okta", "chatgpt-enterprise", "github-copilot", "sentinel-and-splunk", "vertex-ai", "gemini", "fortinet", "cyberark", "sailpoint", "akamai"]) {
    assert.ok(guides.includes(`"https://docs.cyquake.com/t/integrations#${anchor}"`), anchor);
  }
  assert.doesNotMatch(guides, /other-connectors/);
  assert.match(page, /href=\{provider\.setup_guide_href\} target="_blank" rel="noopener noreferrer"/);
  // The Graph section's link is not limited to Microsoft Defender.
  assert.doesNotMatch(page, /Step-by-step setup for Microsoft Defender/);
  assert.match(page, /Setup steps for \{providerLabel\(provider\.provider_key, provider\.display_name\)\}/);
});

test("D-036: provider names keep their capitals (Connect AWS)", async () => {
  const { providerLabel } = await loadPrefill();
  assert.equal(providerLabel("aws", "AWS"), "AWS");
  assert.equal(providerLabel("aws"), "AWS");
  assert.equal(providerLabel("crowdstrike", "CrowdStrike"), "CrowdStrike");
  assert.equal(providerLabel("some_new_tool", "some_new_tool"), "Some New Tool");
  assert.match(controlRoom, /return providerLabel\(providerKey \|\| provider\?\.provider_key, provider\?\.display_name\);/);
});
