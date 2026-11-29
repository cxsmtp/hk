import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLib() {
  const result = ts.transpileModule(source("lib/m365-agent-access.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const component = source("components/integrations/m365-agent-access.tsx");
const page = source("app/integrations/microsoft-365/page.tsx");
const integrations = source("app/integrations/page.tsx");
const api = source("lib/api.ts");

const FORM = { displayName: "", directoryTenantId: "11111111-2222-3333-4444-555555555555", clientId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", credentialType: "client_secret", clientSecret: "fake-secret", certificatePem: "", privateKeyPem: "" };

test("the grant filters become the API's query string", async () => {
  const { grantQuery, EMPTY_FILTERS } = await loadLib();
  assert.equal(grantQuery(EMPTY_FILTERS), "");
  assert.equal(grantQuery({ ...EMPTY_FILTERS, aiOnly: true, risk: "critical", grantType: "application", status: "all", q: "  chat " }, "c1"), "?connection_id=c1&ai_only=true&risk=critical&grant_type=application&status=all&q=chat");
});

test("the connect form asks for what Entra gives and sends only the chosen credential", async () => {
  const { connectFormProblem, connectPayload } = await loadLib();
  assert.equal(connectFormProblem(FORM), "");
  assert.equal(connectFormProblem({ ...FORM, directoryTenantId: "" }), "Enter the Directory (tenant) ID.");
  assert.equal(connectFormProblem({ ...FORM, clientSecret: "" }), "Enter the client secret value (not its ID).");
  assert.equal(connectFormProblem({ ...FORM, clientSecret: "" }, true), "");
  assert.match(connectFormProblem({ ...FORM, credentialType: "certificate", certificatePem: "nope" }), /PEM format/);
  assert.equal(connectFormProblem({ ...FORM, credentialType: "certificate", certificatePem: "-----BEGIN CERTIFICATE-----x", privateKeyPem: "-----BEGIN PRIVATE KEY-----y" }), "");
  assert.deepEqual(connectPayload(FORM), { display_name: "", directory_tenant_id: FORM.directoryTenantId, client_id: FORM.clientId, credential_type: "client_secret", client_secret: "fake-secret" });
  assert.equal("client_secret" in connectPayload({ ...FORM, clientSecret: "  " }), false);
  const cert = connectPayload({ ...FORM, credentialType: "certificate", certificatePem: "C", privateKeyPem: "K" });
  assert.equal(cert.certificate_pem, "C");
  assert.equal("client_secret" in cert, false);
});

test("consent, sign-in and kind read in plain words", async () => {
  const { consentWords, lastSignInWords, grantKindWords } = await loadLib();
  assert.equal(consentWords({ consented_by: [{ kind: "admin", label: "All users (admin consent)" }] }), "All users (admin consent)");
  assert.equal(consentWords({ consented_by: [] }), "Unknown");
  const now = new Date("2026-11-29T12:00:00Z");
  assert.equal(lastSignInWords({ sign_in_known: false, last_sign_in_at: null }, now), "Not available");
  assert.equal(lastSignInWords({ sign_in_known: true, last_sign_in_at: null }, now), "No sign-in recorded");
  assert.equal(lastSignInWords({ sign_in_known: true, last_sign_in_at: "2026-11-19T12:00:00Z" }, now), "10 days ago");
  assert.equal(grantKindWords({ grant_type: "application", consent_type: "Application" }), "Application permission (no user needed)");
  assert.equal(grantKindWords({ grant_type: "delegated", consent_type: "AllPrincipals" }), "Delegated, all users");
});

test("a change needs a ticked box, and disabling an app its name typed out", async () => {
  const { confirmReady } = await loadLib();
  const grant = { principal_name: "Contoso Bot" };
  assert.equal(confirmReady("revoke_delegated_grant", grant, false, ""), false);
  assert.equal(confirmReady("revoke_delegated_grant", grant, true, ""), true);
  assert.equal(confirmReady("disable_service_principal", grant, true, "contoso"), false);
  assert.equal(confirmReady("disable_service_principal", grant, true, " contoso bot "), true);
});

test("the permissions shown are the least-privilege Graph application permissions", async () => {
  const { REQUIRED_PERMISSIONS, ACTION_PERMISSIONS, permissionHeld } = await loadLib();
  assert.deepEqual([...REQUIRED_PERMISSIONS], ["Application.Read.All", "Directory.Read.All"]);
  assert.equal(ACTION_PERMISSIONS.revoke_delegated_grant, "DelegatedPermissionGrant.ReadWrite.All");
  assert.equal(ACTION_PERMISSIONS.remove_app_role_assignment, "AppRoleAssignment.ReadWrite.All");
  assert.equal(ACTION_PERMISSIONS.disable_service_principal, "Application.ReadWrite.All");
  assert.equal(permissionHeld("AppRoleAssignment.ReadWrite.All", ["Application.ReadWrite.All"]), true);
  assert.equal(permissionHeld("DelegatedPermissionGrant.ReadWrite.All", ["Directory.Read.All"]), false);
});

test("the page previews before it changes anything and never keeps the secret", () => {
  assert.match(page, /M365AgentAccess/);
  assert.match(component, /previewM365Action/);
  assert.match(component, /executeM365Action\(grant\.id, action, preview\.preview_id\)/);
  assert.match(component, /Dry run: nothing has been sent yet/);
  assert.match(component, /role="dialog"/);
  assert.match(component, /setForm\(\(f\) => \(\{ \.\.\.f, clientSecret: "", certificatePem: "", privateKeyPem: "" \}\)\)/);
  assert.doesNotMatch(component, /localStorage|sessionStorage/);
  assert.match(component, /type="password"/);
  assert.match(api, /\/integrations\/m365\/grants\/\$\{encodeURIComponent\(grantId\)\}\/actions\/execute/);
  assert.match(api, /confirm: true/);
});

test("the page lays out for phones and the light theme", () => {
  assert.match(component, /px-4 py-6 sm:px-6/);
  assert.match(component, /flex flex-wrap/);
  assert.match(component, /break-all|break-words/);
  assert.doesNotMatch(component, /min-w-\[\d{3,}px\]/);
  assert.match(component, /bg-white/);
});

test("the integrations page only claims OneDrive / SharePoint visibility that this code provides", () => {
  assert.doesNotMatch(integrations, /SharePoint\/OneDrive upload and download context/);
  assert.doesNotMatch(integrations, /Connect Teams, SharePoint, OneDrive and meeting evidence/);
  assert.match(integrations, /href="\/integrations\/microsoft-365"/);
  assert.match(integrations, /OneDrive &amp; SharePoint agent access/);
});
