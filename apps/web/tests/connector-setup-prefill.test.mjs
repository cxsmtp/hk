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
