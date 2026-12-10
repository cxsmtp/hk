import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

// The POV / value report in the console (app/reports/value/page.tsx, lib/value-report.ts) and the POV licence's
// badge, banner and window (lib/licence.ts, components/licence-banner.tsx, components/licence-gate.tsx).

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
const repo = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("a POV licence: its type in words, the badge and the banner with the days left, and once it has ended", async () => {
  const { licenceTypeText, povBadgeText, povBannerText } = await load("lib/licence.ts");
  const pov = { start: "2027-01-04T00:00:00Z", end: "2027-02-04T00:00:00Z", daysLeft: 12, ended: false };
  assert.equal(licenceTypeText("production"), "Production");
  assert.equal(licenceTypeText("pov", pov), "POV (proof of value), 4 Jan 2027 to 3 Feb 2027");
  assert.equal(licenceTypeText(null), "");
  assert.equal(povBadgeText(pov), "POV · 12 days left");
  assert.equal(povBadgeText({ ...pov, daysLeft: 1 }), "POV · 1 day left");
  assert.match(povBannerText(pov), /^Proof of value: 12 days left \(until the end of 3 February 2027, UTC\)/);
  const ended = { ...pov, daysLeft: 0, ended: true };
  assert.equal(povBadgeText(ended), "POV ended");
  assert.equal(povBannerText(ended), "POV ended on 3 February 2027: its report is available under Reports → POV / value report.");
  assert.equal(povBannerText(null), "");
});

test("only the POV / value report stays open after the licence ends, as the API's licence gate lets it through", async () => {
  const { isOpenAfterLicenceEnds, VALUE_REPORT_HREF } = await load("lib/licence.ts");
  assert.equal(VALUE_REPORT_HREF, "/reports/value");
  for (const open of ["/reports/value", "/reports/value/", "/reports/value?start=2027-01-04"]) assert.equal(isOpenAfterLicenceEnds(open), true, open);
  for (const shut of ["/reports", "/reports/values", "/dashboard/command-center", "/evidence", "", null]) assert.equal(isOpenAfterLicenceEnds(shut), false, String(shut));
  assert.match(repo("apps/api/app/core/licence_gate.py"), /REPORT_OPEN_PREFIXES[^\n]*"\/reports\/value"/);
  const gate = source("components/licence-gate.tsx");
  assert.match(gate, /isOpenAfterLicenceEnds\(pathname\)/);
  assert.match(gate, /POV ended on/);
});

test("exports, periods and money: the paths the API serves, and the estimate as a range", async () => {
  const { exportPath, periodQuery, periodInputs, moneyText, rangeText } = await load("lib/value-report.ts");
  assert.equal(exportPath("html", { start: "2027-01-04", end: "2027-02-03" }), "/reports/value/export/report.html?start=2027-01-04&end=2027-02-03");
  assert.equal(exportPath("pptx", { snapshotId: "abc", start: "2027-01-04" }), "/reports/value/export/deck.pptx?snapshot_id=abc");
  assert.equal(exportPath("zip", {}), "/reports/value/export/datasheets.zip");
  const router = repo("apps/api/app/api/routers/value_reports.py");
  for (const path of ["/export/report.html", "/export/deck.pptx", "/export/datasheets.zip", "/snapshots", "/settings"]) assert.ok(router.includes(`"${path}"`), path);
  assert.equal(periodQuery(), "");
  assert.equal(periodQuery("2027-01-04", "2027-02-03"), "?start=2027-01-04&end=2027-02-03");
  // The report's end is exclusive: the date input shows its last day.
  assert.deepEqual(periodInputs({ start: "2027-01-04T00:00:00Z", end: "2027-02-04T00:00:00Z" }), { start: "2027-01-04", end: "2027-02-03" });
  assert.equal(moneyText(3310.4), "USD 3,310");
  assert.equal(rangeText(1400, 3310), "USD 1,400 – USD 3,310");
});

test("assumptions: checked against their limits, only the changed ones sent, an emptied one back to its default", async () => {
  const { assumptionProblem, assumptionChanges } = await load("lib/value-report.ts");
  const rate = { key: "analyst_hourly_rate", label: "Security analyst hourly cost", value: 58, default: 58, custom: false, unit: "USD per hour", min: 0, max: 1000, source: "BLS" };
  const share = { key: "consolidation_share_low", label: "Share", value: 30, default: 25, custom: true, unit: "%", min: 0, max: 100, source: "Hawk AI" };
  assert.equal(assumptionProblem(rate, "70"), "");
  assert.equal(assumptionProblem(rate, "abc"), "Security analyst hourly cost must be a number.");
  assert.equal(assumptionProblem(rate, "5000"), "Security analyst hourly cost must be between 0 and 1000.");
  assert.deepEqual(assumptionChanges([rate, share], { analyst_hourly_rate: "70", consolidation_share_low: "" }), { analyst_hourly_rate: 70, consolidation_share_low: null });
  assert.deepEqual(assumptionChanges([rate], { analyst_hourly_rate: "58" }), {});
});

test("success criteria: only the admin's own are saved, measured or confirmed by the POV team", async () => {
  const { customCriteria, criterionStatusLabel, snapshotLine } = await load("lib/value-report.ts");
  const saved = customCriteria([
    { id: "builtin-people", title: "People use AI", source: "builtin", metric: "people", target: 10 },
    { id: "c1", title: " Finance team covered ", source: "custom", metric: "people", target: 25 },
    { title: "SOC signs off", source: "custom", status: "met", evidence: "Review on 2 Feb" },
  ]);
  assert.deepEqual(saved, [
    { id: "c1", title: "Finance team covered", metric: "people", target: 25 },
    { title: "SOC signs off", status: "met", evidence: "Review on 2 Feb" },
  ]);
  assert.equal(criterionStatusLabel("not_met"), "Not met");
  const line = snapshotLine({ kind: "final", periodStart: "2027-01-04T00:00:00Z", periodEnd: "2027-02-04T00:00:00Z", valueLow: 1400, valueExpected: 3310 });
  assert.equal(line, "Final (POV end) · 4 Jan 2027 – 3 Feb 2027 · USD 1,400 – USD 3,310");
});

test("the page tells the story in the deck's order, with its exports, assumptions, criteria and snapshots; Reports links to it", () => {
  const page = source("app/reports/value/page.tsx");
  const order = ["value-report-answer", "What we observed", "What we detected", "What Hawk AI did", "Value and cost savings", "Success criteria", "Adoption and admin activity", "From proof to production", "Recommendations", "Next steps"];
  let at = -1;
  for (const marker of order) {
    const next = page.indexOf(marker, at + 1);
    assert.ok(next > at, `${marker} out of order`);
    at = next;
  }
  for (const format of ['download("html")', 'download("pptx")', 'download("zip")']) assert.ok(page.includes(format), format);
  for (const ui of ["value-report-assumptions", "value-report-criteria", "value-report-snapshots", "pov-ended-note"]) assert.ok(page.includes(`data-ui="${ui}"`), ui);
  assert.match(source("lib/navigation.ts"), /href: "\/reports\/value", label: "POV \/ value report"/);
  assert.match(source("components/licence-banner.tsx"), /data-ui="licence-pov-badge"/);
  assert.match(source("app/settings/activation/page.tsx"), /data-ui="licence-type"/);
  // A page always open whatever modules the licence includes.
  assert.ok(!/"\/reports/.test(source("lib/licence.ts").split("CONSOLE_MODULE_ROUTES")[1].split("];")[0]));
});

test("the guide explains the POV licence and its report", async () => {
  const { licence } = await load("lib/guide/topics/licence.ts");
  const ids = licence.sections.map((s) => s.id);
  assert.ok(ids.includes("pov") && ids.includes("pov-report"));
  const text = JSON.stringify(licence.sections.find((s) => s.id === "pov-report"));
  for (const word of ["estimate", "IBM Cost of a Data Breach", "Save a snapshot", "Deck (.pptx)", "Datasheets (CSV)", "data retention"]) assert.ok(text.includes(word), word);
});
