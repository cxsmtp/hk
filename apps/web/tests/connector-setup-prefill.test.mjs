import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

async function loadModule() {
  const source = readFileSync(new URL("../src/lib/connector-setup-prefill.ts", import.meta.url), "utf8");
  const result = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    reportDiagnostics: true,
  });
  const errors = (result.diagnostics || []).filter((diagnostic) => diagnostic.category === ts.DiagnosticCategory.Error);
  assert.deepEqual(errors, []);
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const CYBERARK_FIELDS = [
  {
    key: "cyberark_variant",
    label: "CyberArk",
    kind: "select",
    target: "config",
    required: false,
    options: [
      { value: "privilege_cloud", label: "Privilege Cloud (Identity service user)" },
      { value: "self_hosted", label: "Self-hosted PVWA (CyberArk user)" },
    ],
  },
  { key: "base_url", label: "PVWA or Privilege Cloud address", kind: "text", target: "config", required: true },
  { key: "password", label: "Password (self-hosted)", kind: "secret", target: "secrets", required: false },
];

test("a CyberArk repair starts from the stored variant, not the select's first option", async () => {
  const { repairSetupValues } = await loadModule();
  assert.deepEqual(repairSetupValues("cyberark", CYBERARK_FIELDS, { cyberark_variant: "self_hosted", base_url: "https://pvwa.example.com" }), { cyberark_variant: "self_hosted" });
  assert.deepEqual(
    repairSetupValues("cyberark", CYBERARK_FIELDS, { cyberark_variant: "privilege_cloud", identity_tenant_url: "https://abc1234.id.cyberark.cloud" }),
    { cyberark_variant: "privilege_cloud" },
  );
});

test("a CyberArk connector saved before the choice existed gets its variant from its configuration", async () => {
  const { repairSetupValues, inferCyberarkVariant } = await loadModule();
  assert.deepEqual(repairSetupValues("cyberark", CYBERARK_FIELDS, { base_url: "https://vault.example.com/PasswordVault" }), { cyberark_variant: "self_hosted" });
  assert.deepEqual(repairSetupValues("cyberark", CYBERARK_FIELDS, {}), { cyberark_variant: "self_hosted" });
  assert.equal(inferCyberarkVariant({ base_url: "https://acme.privilegecloud.cyberark.cloud", identity_tenant_url: "https://abc1234.id.cyberark.cloud" }), "privilege_cloud");
  assert.equal(inferCyberarkVariant({ identity_tenant_url: "abc1234" }), "privilege_cloud");
  assert.equal(inferCyberarkVariant({ identity_tenant_url: "https://login.example.com" }), "self_hosted");
});

test("other selects keep a stored value only when it is one of their options", async () => {
  const { repairSetupValues } = await loadModule();
  const fields = [{ key: "log_device", label: "Logs from", kind: "select", target: "config", required: false, options: [{ value: "memory", label: "Memory" }, { value: "disk", label: "Disk" }] }];
  assert.deepEqual(repairSetupValues("fortinet", fields, { log_device: "disk" }), { log_device: "disk" });
  assert.deepEqual(repairSetupValues("fortinet", fields, { log_device: "tape" }), {});
  assert.deepEqual(repairSetupValues("fortinet", fields, undefined), {});
});

const OKTA_FIELDS = [
  { key: "okta_domain", label: "Okta domain", kind: "text", target: "config", required: true, pattern: "^(https://)?[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+/?$", pattern_message: "Enter a domain such as acme.okta.com." },
  { key: "auth_choice", label: "Sign in with", kind: "select", target: "config", required: true, options: [{ value: "api_token", label: "API token" }, { value: "service_app", label: "Service app" }] },
  { key: "api_token", label: "API token", kind: "secret", target: "secrets", required: false, show_when: { auth_choice: "api_token" } },
  { key: "client_id", label: "Service app client ID", kind: "text", target: "secrets", required: false, show_when: { auth_choice: "service_app" }, pattern: "^0oa[A-Za-z0-9]{10,40}$", pattern_message: "An Okta client ID starts with 0oa." },
];

test("fields show only for the sign-in chosen (the select's first option until another is picked)", async () => {
  const { visibleSetupFields } = await loadModule();
  assert.deepEqual(visibleSetupFields(OKTA_FIELDS, {}).map((field) => field.key), ["okta_domain", "auth_choice", "api_token"]);
  assert.deepEqual(visibleSetupFields(OKTA_FIELDS, { auth_choice: "service_app" }).map((field) => field.key), ["okta_domain", "auth_choice", "client_id"]);
  assert.deepEqual(visibleSetupFields(OKTA_FIELDS, {}, { auth_choice: "service_app" }).map((field) => field.key), ["okta_domain", "auth_choice", "client_id"]);
});

test("a value not in the field's form is named with the field's own message; hidden fields are not checked", async () => {
  const { setupFieldProblems } = await loadModule();
  assert.deepEqual(setupFieldProblems(OKTA_FIELDS, { okta_domain: "acme.okta.com" }), []);
  assert.deepEqual(setupFieldProblems(OKTA_FIELDS, {}), ["Okta domain: required"]);
  assert.deepEqual(setupFieldProblems(OKTA_FIELDS, {}, { repairing: true }), []);
  assert.deepEqual(setupFieldProblems(OKTA_FIELDS, { okta_domain: "not a domain" }), ["Okta domain: Enter a domain such as acme.okta.com."]);
  assert.deepEqual(setupFieldProblems(OKTA_FIELDS, { okta_domain: "acme.okta.com", client_id: "abc" }), []);
  assert.deepEqual(
    setupFieldProblems(OKTA_FIELDS, { okta_domain: "acme.okta.com", auth_choice: "service_app", client_id: "abc" }),
    ["Service app client ID: An Okta client ID starts with 0oa."],
  );
});
