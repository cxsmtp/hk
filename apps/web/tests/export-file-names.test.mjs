import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

// Downloaded files are named with this computer's own date (lib/file-date.ts), not UTC's.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load() {
  const out = ts.transpileModule(source("lib/file-date.ts"), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputText).toString("base64")}`);
}

test("an export at 02:20 in Dubai on 11 December is named 2026-12-11, not UTC's 2026-12-10", async () => {
  const { localFileDate } = await load();
  const before = process.env.TZ;
  try {
    process.env.TZ = "Asia/Dubai";
    assert.equal(localFileDate(new Date("2026-12-10T22:20:00Z")), "2026-12-11");
    process.env.TZ = "America/Los_Angeles";
    assert.equal(localFileDate(new Date("2026-12-11T05:00:00Z")), "2026-12-10");
    process.env.TZ = "UTC";
    assert.equal(localFileDate(new Date("2026-01-02T03:04:05Z")), "2026-01-02");
  } finally {
    if (before === undefined) delete process.env.TZ;
    else process.env.TZ = before;
  }
});

test("the audit log, troubleshooting report and temporary passwords files use it", () => {
  assert.match(source("app/settings/audit/page.tsx"), /save\(blob, `audit-\$\{localFileDate\(\)\}\.\$\{format\}`\)/);
  assert.match(source("app/settings/updates/page.tsx"), /`hawk-ai-report-\$\{localFileDate\(\)\}\.json`/);
  assert.match(source("app/settings/backups/page.tsx"), /`hawk-ai-report-\$\{localFileDate\(\)\}\.json`/);
  assert.match(source("app/settings/people/page.tsx"), /`temporary-passwords-\$\{localFileDate\(\)\}\.csv`/);
  for (const page of ["app/settings/audit/page.tsx", "app/settings/updates/page.tsx", "app/settings/backups/page.tsx", "app/settings/people/page.tsx", "lib/self-recovery.ts"]) {
    assert.doesNotMatch(source(page), /toISOString\(\)\.slice\(0, 10\)\}\.(json|csv|tar\.gz)/, page);
  }
});
