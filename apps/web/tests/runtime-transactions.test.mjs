import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

const source = (path) => readFileSync(`src/${path}`, "utf8");
const lib = source("lib/runtime-transactions.ts");
const detail = source("app/runtime-intelligence/transactions/[id]/page.tsx");
const diagnostics = source("app/runtime-intelligence/transactions/[id]/diagnostics/page.tsx");

test("a missing transaction is a plain 'not found' with the way to the list, never the API's answer (D-016)", () => {
  assert.match(lib, /error instanceof ApiError && error\.status === 404/);
  assert.match(lib, /No AI transaction with this reference was found/);
  for (const page of [detail, diagnostics]) {
    assert.match(page, /transactionLoadProblem\(reason\)/);
    assert.match(page, /if \(notFound\) \{/);
    assert.match(page, /title="Transaction not found"/);
    assert.match(page, /href="\/runtime-intelligence\/transactions">Open the transaction list/);
    assert.doesNotMatch(page, /reason instanceof Error \? reason\.message/);
  }
  assert.doesNotMatch(diagnostics, /Unknown · diagnostics unavailable/);
});

test("transactions have a list page and a tab, and a chain's own address opens its evidence (D-026)", () => {
  const list = source("app/runtime-intelligence/transactions/page.tsx");
  assert.match(list, /api\.bankingCisoSummary\(\)/);
  assert.match(list, /recent_transactions/);
  assert.match(list, /href=\{`\/runtime-intelligence\/transactions\/\$\{encodeURIComponent\(item\.ai_transaction_id\)\}`\}/);
  assert.match(list, /No AI transactions recorded yet/);
  assert.match(source("components/runtime-intelligence/module-tabs.tsx"), /\{ href: "\/runtime-intelligence\/transactions", label: "Transactions" \}/);
  assert.ok(existsSync("src/app/runtime-intelligence/chains/[id]/page.tsx"));
  assert.match(source("app/runtime-intelligence/chains/[id]/page.tsx"), /router\.replace\(`\/runtime-intelligence\/chains\/\$\{encodeURIComponent\(chainId\)\}\/evidence`\)/);
});

test("status words are shown as words", () => {
  assert.match(lib, /export function readableStatus/);
  assert.match(lib, /replace\(\/\[\._-\]\+\/g, " "\)/);
});
