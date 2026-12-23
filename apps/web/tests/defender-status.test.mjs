import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

async function loadModule(path) {
  const source = readFileSync(new URL(path, import.meta.url), "utf8");
  const result = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    reportDiagnostics: true,
  });
  const errors = (result.diagnostics || []).filter((diagnostic) => diagnostic.category === ts.DiagnosticCategory.Error);
  assert.deepEqual(errors, []);
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const CATALOG = [
  { part: "graph_alerts", label: "Defender XDR alerts", api: "Microsoft Graph", permission: "SecurityAlert.Read.All", required: true },
  { part: "graph_incidents", label: "Defender XDR incidents", api: "Microsoft Graph", permission: "SecurityIncident.Read.All", required: true },
  { part: "devices", label: "Devices", api: "WindowsDefenderATP", permission: "Machine.Read.All", required: true },
  { part: "alerts", label: "Endpoint alerts", api: "WindowsDefenderATP", permission: "Alert.Read.All", required: true },
  { part: "hunting", label: "AI traffic", api: "Microsoft Graph", permission: "ThreatHunting.Read.All", required: false },
  { part: "hunting", label: "AI traffic", api: "WindowsDefenderATP", permission: "AdvancedQuery.Read.All", required: false },
];

test("the permission list comes from the catalog, ThreatHunting.Read.All included", async () => {
  const { defenderPermissionsByApi } = await loadModule("../src/lib/defender-status.ts");
  assert.deepEqual(defenderPermissionsByApi(CATALOG), [
    { api: "Microsoft Graph", required: ["SecurityAlert.Read.All", "SecurityIncident.Read.All"], optional: ["ThreatHunting.Read.All"] },
    { api: "WindowsDefenderATP", required: ["Machine.Read.All", "Alert.Read.All"], optional: ["AdvancedQuery.Read.All"] },
  ]);
  assert.deepEqual(defenderPermissionsByApi(undefined), []);
});

test("the status block says what is missing, partial or off, and the next step", async () => {
  const { defenderMissing, defenderRowState, defenderStatusOf } = await loadModule("../src/lib/defender-status.ts");
  const status = {
    cloud: "gcc_high",
    cloud_label: "US Government GCC High",
    portal: "https://security.microsoft.us",
    endpoint_api: "on",
    admin_consent_url: "https://login.microsoftonline.us/t/adminconsent?client_id=c",
    permissions: [
      { part: "graph_alerts", label: "Defender XDR alerts", api: "Microsoft Graph", permission: "SecurityAlert.Read.All", required: true, granted: true, status: "ok" },
      { part: "devices", label: "Devices", api: "WindowsDefenderATP", permission: "Machine.Read.All", required: true, granted: false, status: "failed" },
      { part: "alerts", label: "Endpoint alerts", api: "WindowsDefenderATP", permission: "Alert.Read.All", required: true, granted: true, status: "partial" },
      { part: "hunting", label: "AI traffic", api: "Microsoft Graph", permission: "ThreatHunting.Read.All", required: false, granted: false, status: "skipped" },
    ],
  };
  assert.equal(defenderStatusOf({ defender_status: status }), status);
  assert.equal(defenderStatusOf({}), null);
  assert.equal(defenderStatusOf({ defender_status: { cloud: "x" } }), null);
  assert.equal(defenderRowState(status.permissions[0], "on").tone, "ok");
  assert.equal(defenderRowState(status.permissions[1], "on").tone, "missing");
  assert.match(defenderRowState(status.permissions[1], "on").text, /grant admin consent/);
  assert.equal(defenderRowState(status.permissions[2], "on").tone, "partial");
  assert.equal(defenderRowState(status.permissions[3], "on").text, "Not granted (optional)");
  assert.equal(defenderRowState(status.permissions[1], "off").tone, "off");
  assert.deepEqual(defenderMissing(status), ["Machine.Read.All"]);
  assert.deepEqual(defenderMissing({ ...status, endpoint_api: "off" }), []);
});

test("the Microsoft form checks a certificate and its key instead of a secret", async () => {
  const { microsoftGraphFormProblems } = await loadModule("../src/lib/connector-setup-prefill.ts");
  const base = { tenantId: "11111111-2222-3333-4444-555555555555", clientId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", redirectUri: "https://hawk.example/integrations", needSecret: true };
  assert.deepEqual(microsoftGraphFormProblems({ ...base, clientSecret: "s" }), []);
  assert.deepEqual(microsoftGraphFormProblems({ ...base, credentialMode: "certificate" }), [
    "Certificate: required (PEM, -----BEGIN CERTIFICATE-----)",
    "Private key: required (the PEM text that starts with BEGIN PRIVATE KEY)",
  ]);
  assert.match(microsoftGraphFormProblems({ ...base, credentialMode: "certificate", certificatePem: "AB:CD:EF", privateKeyPem: `-----BEGIN ${"PRIVATE"} KEY-----\nx` })[0], /not the .cer file's bytes or its thumbprint/);
  assert.deepEqual(
    microsoftGraphFormProblems({ ...base, credentialMode: "certificate", certificatePem: "-----BEGIN CERTIFICATE-----\nx", privateKeyPem: "-----BEGIN RSA PRIVATE KEY-----\nx" }),
    [],
  );
});

test("the Defender setup shows the cloud, certificate sign-in and the catalog's permissions, not hard-coded text", () => {
  const page = readFileSync(new URL("../src/app/integrations/page.tsx", import.meta.url), "utf8");
  assert.match(page, /data-ui="defender-cloud"/);
  assert.match(page, /data-ui="microsoft-certificate"/);
  assert.match(page, /<DefenderPermissionList permissions=\{provider\?\.permissions\} \/>/);
  assert.match(page, /defender_cloud: defenderCloud/);
  assert.match(page, /credential_mode: "certificate"/);
  assert.doesNotMatch(page, /optionally <span className="font-mono text-cyan-100">AdvancedQuery\.Read\.All/);
  const card = readFileSync(new URL("../src/components/integrations/connector-control-room.tsx", import.meta.url), "utf8");
  assert.match(card, /DefenderPermissionStatus status=\{defenderStatusOf\(connector\)\}/);
});
