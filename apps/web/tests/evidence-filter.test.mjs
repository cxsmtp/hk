import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("the Evidence page reads the filter the notifications link with", async () => {
  const { parseEvidenceFilter, evidenceQuery, hasEvidenceFilter, describeEvidenceFilter } = await load("lib/evidence-filter.ts");
  assert.deepEqual(parseEvidenceFilter("?finding_id=f-1"), { finding_id: "f-1" });
  assert.deepEqual(parseEvidenceFilter("ids=a,b,a,,c"), { ids: ["a", "b", "c"] });
  assert.deepEqual(parseEvidenceFilter("?correlation_id=corr"), { correlation_id: "corr" });
  assert.deepEqual(parseEvidenceFilter(""), {});
  assert.equal(parseEvidenceFilter(`?ids=${Array.from({ length: 150 }, (_, i) => `n${i}`).join(",")}`).ids.length, 100);
  assert.equal(hasEvidenceFilter({}), false);
  assert.equal(hasEvidenceFilter({ finding_id: "f" }), true);
  const query = new URLSearchParams(evidenceQuery({ finding_id: "f-1", ids: ["a"], correlation_id: "c" }, 2, 999));
  assert.equal(query.get("page"), "2");
  assert.equal(query.get("page_size"), "200");
  assert.equal(query.get("finding_id"), "f-1");
  assert.equal(query.get("ids"), "a");
  assert.match(describeEvidenceFilter({ finding_id: "f-1" }), /finding f-1/);
});

test("each node links to its finding or action trace, and a failed load says why", async () => {
  const { evidenceNodeLinks, evidenceLoadError } = await load("lib/evidence-filter.ts");
  assert.deepEqual(evidenceNodeLinks({ finding_id: "f 1", ai_action_id: "a1" }).map((l) => l.href), ["/discovery/findings/f%201", "/runtime-intelligence/action-trace/a1"]);
  assert.deepEqual(evidenceNodeLinks(null), []);
  assert.match(evidenceLoadError(Object.assign(new Error("x"), { status: 403 })), /See evidence/);
  assert.match(evidenceLoadError(Object.assign(new Error("x"), { status: 404 })), /no longer exists/);
  assert.match(evidenceLoadError(new Error("boom")), /boom/);
});

test("evidence is core: no licence module owns /evidence", async () => {
  const { moduleForConsolePath } = await load("lib/licence.ts");
  assert.equal(moduleForConsolePath("/evidence"), null);
});

test("the workspace uses the true total, pages, filters and shows the error", () => {
  const workspace = source("components/lifecycle/evidence-workspace.tsx");
  assert.match(workspace, /parseEvidenceFilter/);
  assert.match(workspace, /data-ui="evidence-node"/);
  assert.match(workspace, /evidenceLoadError/);
});

test("without Govern the Evidence page opens linked evidence only and never links to the auditor", async () => {
  const { canListAllEvidence, evidenceWorkspaceLinks, GOVERN_LEDGER_TEXT } = await load("lib/evidence-filter.ts");
  assert.equal(canListAllEvidence(false, {}), false);
  assert.equal(canListAllEvidence(false, { finding_id: "f-1" }), true);
  assert.equal(canListAllEvidence(true, {}), true);
  assert.ok(!evidenceWorkspaceLinks(false).some((link) => link.href.startsWith("/auditor")));
  assert.ok(evidenceWorkspaceLinks(true).some((link) => link.href === "/auditor"));
  assert.match(GOVERN_LEDGER_TEXT, /Govern/);
  const page = source("components/lifecycle/evidence-workspace.tsx");
  assert.ok(!page.includes('href="/auditor"'), "the auditor link is shown only with Govern");
});
