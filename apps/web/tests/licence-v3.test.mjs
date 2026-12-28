import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLicence() {
  const result = ts.transpileModule(source("lib/licence.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("each module owns its console pages; other pages are always open", async () => {
  const { moduleForConsolePath, moduleLicensed, LICENCE_MODULES } = await loadLicence();
  assert.deepEqual(LICENCE_MODULES.map((m) => m.id), ["discover", "browser", "govern", "gateway", "redteam", "deceive"]);
  assert.equal(moduleForConsolePath("/deception"), "deceive");
  assert.equal(moduleForConsolePath("/discovery/assets"), "discover");
  assert.equal(moduleForConsolePath("/quickscan"), "discover");
  assert.equal(moduleForConsolePath("/interaction-security"), "browser");
  assert.equal(moduleForConsolePath("/protect"), "govern");
  assert.equal(moduleForConsolePath("/protect/output-guardrails"), "gateway");
  assert.equal(moduleForConsolePath("/validation/red-team"), "redteam");
  assert.equal(moduleForConsolePath("/settings/compliance"), "govern");
  for (const open of ["/settings/activation", "/dashboard/command-center", "/observe", "/deploy", "/settings/people", "/protection"]) {
    assert.equal(moduleForConsolePath(open), null, open);
  }
  const modules = { discover: true, browser: false, govern: true, gateway: true, redteam: true };
  assert.equal(moduleLicensed(modules, "browser"), false);
  assert.equal(moduleLicensed(modules, "discover"), true);
  assert.equal(moduleLicensed(null, "browser"), true);
  assert.equal(moduleLicensed(modules, null), true);
});

test("the licensed users' banner: near, in grace, over", async () => {
  const { usageBannerText, usageLine, graceLine, modulesLine } = await loadLicence();
  const base = { cap: 50, used: 46, percent: 92, over: 0, level: "near", grace: { active: false, since: null, ends: null, ended: false, refused: 0 } };
  assert.equal(usageBannerText(base), "Hawk AI's licence is nearly full: 46 of 50 licensed users are in use (92%). See Settings → Licence.");
  assert.equal(usageBannerText({ ...base, level: "ok" }), "");
  assert.equal(usageBannerText({ ...base, cap: null }), "");
  const grace = { ...base, used: 53, over: 3, level: "grace", grace: { active: true, since: "2027-01-01T10:00:00Z", ends: "2027-01-08T10:00:00Z", ended: false, refused: 0 } };
  assert.match(usageBannerText(grace), /53 of 50 licensed users \(3 over\)\. Up to 10% more are admitted until 8 Jan 2027, 10:00 UTC/);
  assert.match(usageBannerText({ ...grace, level: "over" }), /licence is full: 53 of 50 licensed users are in use and the 7-day grace period has ended/);
  assert.equal(usageLine({ ...base, available: 4 }), "46 of 50 licensed users · 4 available to deploy");
  assert.equal(usageLine({ ...base, cap: null, used: 12 }), "12 people used AI through Hawk AI in the last 30 days · no cap on licensed users");
  assert.equal(graceLine(base), "");
  assert.match(graceLine({ ...grace, extra: 5 }), /^In the grace period since 1 Jan 2027, 10:00 UTC, until 8 Jan 2027, 10:00 UTC: 3 over the licence/);
  assert.equal(modulesLine({ discover: true, browser: false, govern: true, gateway: false, redteam: true, deceive: false }), "Discover, Govern, Red team & assurance on · Browser protection, AI gateway, Deceive off");
});

test("the console greys modules not licensed, explains their pages, and Settings → Licence shows modules and licensed users", () => {
  const shell = source("components/app-shell.tsx");
  assert.match(shell, /<ModuleNotLicensed module=\{pageModule\} \/>/);
  const sidebar = source("components/sidebar.tsx");
  assert.match(sidebar, /Not licensed/);
  assert.match(sidebar, /opacity-50/);
  const page = source("app/settings/activation/page.tsx");
  assert.match(page, /<LicenceModulesList /);
  assert.match(page, /<LicenceUsageSection /);
  const usage = source("components/licence-usage.tsx");
  assert.match(usage, /role="progressbar"/);
  assert.match(usage, /Export licensed users \(CSV\)/);
  assert.match(usage, /Inactive over 30 days/);
  assert.doesNotMatch(usage + page, /price|€|\$\d/i);
  const api = source("lib/api.ts");
  assert.match(api, /request<LicenceUsageView>\("\/licence\/usage"\)/);
  assert.match(api, /requestBlob\("\/licence\/usage\.csv"\)/);
  assert.match(source("components/licence-banner.tsx"), /usageBannerText\(licence\?\.usage\)/);
});
