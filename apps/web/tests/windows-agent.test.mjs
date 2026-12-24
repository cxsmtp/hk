import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const lib = await load("lib/windows-agent.ts");

const commands = {
  install: 'msiexec /i HawkAIEndpointAgent-x64.msi /qn /norestart SERVER_URL="https://hawk.example.com/api" ENROLLMENT_TOKEN="<ENROLLMENT_TOKEN>"',
  uninstall: "msiexec /x {0A1B2C3D-4E5F-4061-8293-A4B5C6D7E8F9} /qn /norestart",
  logInstall: "msiexec ... /l*v",
  intune: { steps: ["Wrap"], install: "intune install", uninstall: "intune uninstall" },
  configMgr: { steps: ["CM"], install: "cm install", uninstall: "cm uninstall" },
  gpo: { steps: ["GPO"], install: "gpo install", uninstall: "gpo uninstall" },
  notes: ["note"],
};

test("the token form needs an AI system, a valid device name and an allowed lifetime", () => {
  assert.equal(lib.tokenRequestProblem({ aiSystemId: "", endpointId: "", minutes: 60 }), "Choose the AI system the endpoint reports to.");
  assert.match(lib.tokenRequestProblem({ aiSystemId: "s1", endpointId: "../etc", minutes: 60 }), /letters, digits/);
  assert.match(lib.tokenRequestProblem({ aiSystemId: "s1", endpointId: "", minutes: 10080 }), /how long/);
  assert.equal(lib.tokenRequestProblem({ aiSystemId: "s1", endpointId: "FINANCE-LAPTOP-12", minutes: 1440 }), "");
  assert.deepEqual(lib.TOKEN_LIFETIMES.map((option) => option.minutes), [15, 60, 240, 1440]);
});

test("the request body trims and drops an empty device name", () => {
  assert.deepEqual(lib.tokenRequestBody({ aiSystemId: " s1 ", endpointId: "  ", minutes: 60 }), {
    ai_system_id: "s1",
    endpoint_id: null,
    expires_in_minutes: 60,
  });
  assert.equal(lib.tokenRequestBody({ aiSystemId: "s1", endpointId: " pc-1 ", minutes: 15 }).endpoint_id, "pc-1");
});

test("an unsigned package says so; a signed one names its signer", () => {
  assert.equal(lib.signedLabel({ available: false, signed: false, signer: "" }).tone, "muted");
  const unsigned = lib.signedLabel({ available: true, signed: false, signer: "" });
  assert.equal(unsigned.tone, "warn");
  assert.match(unsigned.text, /SmartScreen/);
  assert.match(unsigned.text, /SECURITY_PROFILE=development/);
  assert.deepEqual(lib.signedLabel({ available: true, signed: true, signer: "CN=Cyquake" }), { text: "Signed: CN=Cyquake", tone: "ok" });
});

test("there is an install and an uninstall command for every tool", () => {
  const blocks = lib.commandBlocks(commands);
  assert.deepEqual(blocks.map((block) => block.id), ["msiexec", "intune", "configmgr", "gpo"]);
  for (const block of blocks) {
    assert.ok(block.install && block.uninstall, block.id);
  }
  assert.equal(blocks[0].install, commands.install);
  assert.deepEqual(blocks[1].steps, ["Wrap"]);
});

test("minutes left counts down and stops at zero", () => {
  const now = Date.parse("2026-12-24T10:00:00Z");
  assert.equal(lib.minutesLeft("2026-12-24T11:00:00Z", now), 60);
  assert.equal(lib.minutesLeft("2026-12-24T09:00:00Z", now), 0);
  assert.equal(lib.minutesLeft("not a date", now), 0);
});

test("the page and the Downloads card are wired to the API and the navigation", () => {
  const page = source("app/deploy/windows-agent/page.tsx");
  assert.ok(page.includes("api.windowsAgent()") && page.includes("api.createMsiEnrollmentToken("));
  assert.ok(page.includes("Shown once"));
  const downloads = source("app/downloads/page.tsx");
  assert.ok(downloads.includes('item.kind === "windows-endpoint-agent"'));
  const api = source("lib/api.ts");
  assert.ok(api.includes('"/downloads/windows-endpoint-agent"') && api.includes('"/endpoint-agent/msi-enrollment-tokens"'));
  assert.ok(source("lib/navigation.ts").includes('"/deploy/windows-agent"'));
});

test("tokens default to one hour and the long lifetimes are labelled and warned about", () => {
  assert.equal(lib.DEFAULT_TOKEN_MINUTES, 60);
  assert.deepEqual(lib.TOKEN_LIFETIMES.map((option) => option.minutes), [15, 60, 240, 1440]);
  for (const minutes of [240, 1440]) {
    assert.match(lib.TOKEN_LIFETIMES.find((option) => option.minutes === minutes).label, /staged rollout/);
    assert.match(lib.lifetimeWarning(minutes), /deployment tool's logs/);
  }
  assert.equal(lib.lifetimeWarning(15), "");
  assert.equal(lib.lifetimeWarning(60), "");
  assert.match(lib.TOKEN_LIFETIME_ADVICE, /one token per device/);
});
