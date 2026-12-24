import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

import { mayOpen, settingsNav } from "../src/lib/settings-menu.mjs";

// Settings → Prompt text (src/lib/prompt-text.ts, the page, the menu entry; apps/api/app/services/prompt_text_service.py).
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function loadLib() {
  const result = ts.transpileModule(source("lib/prompt-text.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("the summary says no prompt text is kept by default, and for how long when it is", async () => {
  const { keptSummary } = await loadLib();
  assert.match(keptSummary({ keepPromptText: false, retentionDays: 0 }), /No prompt text is kept/);
  assert.match(keptSummary({ keepPromptText: true, retentionDays: 30 }), /kept for 30 days, encrypted/);
  assert.match(keptSummary({ keepPromptText: true, retentionDays: 1 }), /kept for 1 day,/);
});

test("the retention period is a whole number of days from 1 to 3650", async () => {
  const { parseRetentionDays } = await loadLib();
  assert.equal(parseRetentionDays("30"), 30);
  assert.equal(parseRetentionDays(" 3650 "), 3650);
  for (const bad of ["0", "3651", "-1", "1.5", "", "abc"]) assert.equal(parseRetentionDays(bad), null, bad);
});

test("the Prompt text page is in Data protection, for owners and admins only", () => {
  assert.equal(mayOpen("/settings/prompt-text", ["settings.manage"]), true);
  assert.equal(mayOpen("/settings/prompt-text", ["policies.view"]), false);
  const group = settingsNav(["settings.manage", "policies.view"]).find((g) => g.label === "Data protection");
  assert.ok(group.items.some((item) => item.href === "/settings/prompt-text"));
});

test("the page asks before keeping text and before purging, and calls the API it should", () => {
  const page = source("app/settings/prompt-text/page.tsx");
  assert.match(page, /"\/settings\/prompt-text"/);
  assert.match(page, /"\/settings\/prompt-text\/purge"/);
  assert.match(page, /confirm: true/);
  assert.equal((page.match(/askConfirm\(/g) || []).length, 2);
});
