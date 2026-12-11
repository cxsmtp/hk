import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { csvColumns, csvDelimiter, defaultMinFields, importBody, keepColumns, parseCsv, ruleText } from "../src/lib/data-match.mjs";
import { mayOpen } from "../src/lib/settings-menu.mjs";

// Settings → Exact data match (src/app/settings/data-match/page.tsx, src/lib/data-match.mjs) and the guide's data types
// table (src/lib/guide/topics/data-detection.ts), against the API (apps/api/app/services/detection/edm_rows.py and
// data_types.py). Synthetic records only.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const repo = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

const CSV = '﻿customer_id,Full Name,email,notes\r\nCUST-0001,"Haddad, Layla",layla@example.test,"said ""hi""\nthen left"\r\n\r\nCUST-0002,Omar Rahman,omar@example.test,\n';

test("the browser reads the columns and sends only the chosen ones", () => {
  assert.deepEqual(csvColumns(CSV), ["customer_id", "Full Name", "email", "notes"]);
  assert.equal(parseCsv(CSV).length, 3);
  assert.deepEqual(parseCsv(CSV)[1][3], 'said "hi"\nthen left');
  const kept = keepColumns(CSV, ["full name", "customer_id"]);
  assert.deepEqual(kept.columns, ["customer_id", "Full Name"]);
  assert.equal(kept.records, 2);
  assert.equal(kept.csv, 'customer_id,Full Name\nCUST-0001,"Haddad, Layla"\nCUST-0002,Omar Rahman');
  assert.ok(!kept.csv.includes("example.test") && !kept.csv.includes("hi"));
  assert.equal(csvDelimiter("a;b;c\n1;2;3"), ";");
  assert.deepEqual(keepColumns("id;name\n1234;Layla Haddad", ["name"]).csv, "name\nLayla Haddad");
});

test("the match rule: two fields by default, worded as the guide words it", () => {
  assert.equal(defaultMinFields(1), 1);
  assert.equal(defaultMinFields(4), 2);
  assert.equal(ruleText(2, 4), "2 of the 4 chosen fields from the same record");
  assert.equal(ruleText(1, 3), "any one of the chosen fields on its own");
  assert.deepEqual(importBody({ name: " Customers ", csv: "a\n1", columns: ["a"], minFields: 1 }), { name: "Customers", category: "custom", csv: "a\n1", columns: ["a"], min_fields: 1 });
  assert.ok(source("lib/guide/topics/data-detection.ts").includes("**2 of the chosen fields from the same record**"));
});

test("the page uses the API's endpoints; owners and admins change it, those who see policies read it", () => {
  const page = source("app/settings/data-match/page.tsx");
  assert.ok(page.includes('"/detection/edm/datasets"') && page.includes('{ method: "DELETE" }') && page.includes('method: "POST"'));
  assert.ok(page.includes('permissions?.includes("policies.manage")'));
  const router = repo("apps/api/app/api/routers/detection.py");
  assert.match(router, /@router\.post\("\/edm\/datasets", status_code=201\)/);
  assert.match(router, /def delete_edm_dataset\(dataset_id: str, ctx: TenantContext = Depends\(require_permission\("policies\.manage"\)\)/);
  assert.ok(mayOpen("/settings/data-match", ["policies.view"]) && mayOpen("/settings/data-match", ["policies.manage"]) && !mayOpen("/settings/data-match", ["dashboard.view"]));
});

test("the guide's limits are the server's", () => {
  const service = repo("apps/api/app/services/detection/edm_rows.py");
  const guide = source("lib/guide/topics/data-detection.ts");
  const limit = (name) => Number(new RegExp(`^${name} = ([\\d_]+)$`, "m").exec(service)[1].replace(/_/g, ""));
  assert.ok(guide.includes(`${limit("MAX_DATASETS_PER_TENANT")} datasets`));
  assert.ok(guide.includes(`${limit("MAX_ROWS_PER_DATASET").toLocaleString("en")} records each`));
  assert.ok(guide.includes(`${limit("MAX_CELLS_PER_TENANT").toLocaleString("en")} cells in all`));
  assert.ok(guide.includes(`up to ${limit("MAX_COLUMNS")})`));
});

test("every row of the guide's data types table is a type of data_types.py, and every type is in the table", async () => {
  const { registerProductionAliases } = await import("./fixtures/ts-alias-hooks.mjs");
  registerProductionAliases();
  const { dataDetection } = await import("../src/lib/guide/topics/data-detection.ts");
  const table = dataDetection.sections[0].blocks.find((b) => b.kind === "table");
  const python = repo("apps/api/app/services/detection/data_types.py");
  const labels = [...python.matchAll(/^\s+DataType\(\s*"([a-z0-9_]+)",\s*"([^"]+)"/gm)].map((m) => m[2]);
  assert.ok(labels.length >= 40, `only ${labels.length} types read`);
  assert.deepEqual(new Set(table.rows.map((row) => row[1])), new Set(labels));
  for (const row of table.rows) assert.ok(python.includes(JSON.stringify(row[2]).slice(1, -1)), row[2]);
});
