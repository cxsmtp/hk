import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  baselinePayload,
  chartSeries,
  checkLabel,
  checkRequestBody,
  currentWindowRange,
  decisionRows,
  driftHeadline,
  formatPValue,
  formatRate,
  linesToList,
  severityLabel,
  splitBlocks,
} from "../src/lib/output-drift.mjs";

const page = readFileSync("src/app/protect/output-guardrails/page.tsx", "utf8");
const lib = readFileSync("src/lib/output-guardrails.ts", "utf8");
const navigation = readFileSync("src/lib/navigation.ts", "utf8");

const SERIES = [
  { date: "2026-11-20", period: "baseline", volume: 3, checks: { "output.groundedness": { total: 3, rate: 0.1, mean_score: 0.2 } } },
  { date: "2026-11-21", period: "baseline", volume: 0, checks: {} },
  { date: "2026-11-28", period: "current", volume: 5, checks: { "output.groundedness": { total: 5, rate: 0.4, mean_score: 0.5 } } },
  { date: "2026-11-29", period: "current", volume: 2, checks: { "output.groundedness": { total: 2, rate: 0.5, mean_score: 0.6 } } },
];

test("Output guardrails is reachable from the Policies menu, after red team", () => {
  assert.match(navigation, /\{ href: "\/protect\/output-guardrails", label: "Output guardrails"/);
  assert.ok(navigation.indexOf('"/validation/red-team"') < navigation.indexOf('"/protect/output-guardrails"'));
});

test("the page has the picker, profile editor, try-an-answer, results and drift with baseline controls", () => {
  for (const label of ["Results & drift", "Try an answer", "Profile"]) assert.ok(page.includes(`label: "${label}"`), label);
  assert.match(page, /aria-label="AI system"/);
  assert.match(page, /title="Drift by check"/);
  assert.match(page, /title="Recent results"/);
  assert.match(page, /title="Baseline"/);
  assert.match(page, /Pin baseline/);
  assert.match(page, /Unpin \(use the default\)/);
  assert.match(page, /Answer that would be shown/);
  assert.match(page, /ReferenceLine/);
});

test("empty states explain what to do", () => {
  assert.match(page, /No profile saved yet/);
  assert.match(page, /No checked answers yet/);
  assert.match(page, /No AI systems yet/);
});

test("the judge is off by default and enabling it says answers are sent to the chosen model", () => {
  assert.match(page, /Off by default/);
  assert.match(page, /sends the checked answers .* to the model you choose here/);
});

test("the console uses the output-guardrails API", () => {
  for (const path of ["/output-guardrails/profiles/", "/output-guardrails/check", "/output-guardrails/drift/", "/output-guardrails/drift?window_days=", "/baseline", "/settings", "/evaluate"]) {
    assert.ok(lib.includes(path), path);
  }
});

test("formatting and labels", () => {
  assert.equal(formatRate(0.125), "12.5%");
  assert.equal(formatRate(null), "—");
  assert.equal(formatPValue(0.00001), "< 0.0001");
  assert.equal(formatPValue(0.0123), "0.012");
  assert.equal(checkLabel("output.groundedness"), "Groundedness");
  assert.equal(severityLabel("none", "insufficient_data"), "not enough data");
  assert.equal(severityLabel("drift", "ok"), "drift");
  assert.equal(severityLabel("none", "ok"), "stable");
});

test("chart series and the current window range", () => {
  const points = chartSeries(SERIES, "output.groundedness", "rate");
  assert.deepEqual(points.map((p) => p.value), [0.1, null, 0.4, 0.5]);
  assert.deepEqual(chartSeries(SERIES, "output.groundedness", "score").map((p) => p.value), [0.2, null, 0.5, 0.6]);
  assert.deepEqual(currentWindowRange(SERIES), { start: "2026-11-28", end: "2026-11-29" });
  assert.equal(currentWindowRange([]), null);
});

test("headline and decision rows", () => {
  assert.match(driftHeadline({ status: "no_traffic" }), /No checked answers yet/);
  assert.match(driftHeadline({ status: "insufficient_data", method: { min_samples_per_side: 30 } }), /at least 30 answers/);
  const report = {
    status: "ok",
    window_days: 7,
    checks: [
      { check_id: "output.groundedness", severity: "drift", current: { total: 100, rate: 0.4, decisions: { allow: 60, flag: 40 }, top_reasons: [{ code: "unsupported_claims", count: 40 }] }, baseline: { rate: 0.1 } },
      { check_id: "output.scope", severity: "none", current: { total: 12, rate: 0.1, decisions: {}, top_reasons: [] }, baseline: { rate: 0.05 } },
    ],
  };
  assert.equal(driftHeadline(report), "Worse than the baseline over the last 7 days: Groundedness (drift).");
  const rows = decisionRows(report);
  assert.equal(rows[0].label, "Groundedness");
  assert.equal(rows[0].baseline_rate, 0.1);
  assert.equal(rows[0].top_reasons[0].code, "unsupported_claims");
  assert.match(driftHeadline({ ...report, checks: [report.checks[1]] }), /No check is significantly worse/);
});

test("baseline payloads are validated before they are sent", () => {
  assert.equal(baselinePayload({ kind: "" }).ok, false);
  assert.equal(baselinePayload({ kind: "version", field: "colour", value: "x" }).ok, false);
  assert.equal(baselinePayload({ kind: "version", field: "model_version", value: "  " }).ok, false);
  assert.deepEqual(baselinePayload({ kind: "version", field: "model_version", value: " m1 ", note: "good" }), { ok: true, body: { kind: "version", field: "model_version", value: "m1", note: "good" } });
  assert.equal(baselinePayload({ kind: "window", start: "2026-11-10", end: "" }).ok, false);
  assert.equal(baselinePayload({ kind: "window", start: "2026-11-10", end: "2026-11-01" }).ok, false);
  const window = baselinePayload({ kind: "window", start: "2026-11-01", end: "2026-11-14" });
  assert.equal(window.ok, true);
  assert.equal(window.body.start, "2026-11-01T00:00:00.000Z");
  assert.equal(window.body.end, "2026-11-14T23:59:59.000Z");
});

test("the try-an-answer request body", () => {
  assert.deepEqual(linesToList(" a \n\n b|c \n"), ["a", "b|c"]);
  assert.deepEqual(splitBlocks("one\n---\ntwo\n  ---  \n\n"), ["one", "two"]);
  const body = checkRequestBody({ aiSystemId: "s1", prompt: "", answer: "hi", passages: [{ source_id: "", text: "" }], toolOutputs: "" });
  assert.deepEqual(body, { ai_system_id: "s1", answer: "hi" });
  const full = checkRequestBody({ aiSystemId: "s1", prompt: "q", answer: "a", passages: [{ source_id: "kb/x", text: "t" }, { source_id: "", text: "u" }], toolOutputs: "r1\n---\nr2" });
  assert.deepEqual(full.passages, [{ source_id: "kb/x", text: "t" }, { source_id: "passage-2", text: "u" }]);
  assert.deepEqual(full.tool_outputs, [{ name: "tool-1", text: "r1" }, { name: "tool-2", text: "r2" }]);
  assert.equal(full.prompt, "q");
});

test("the console says Default checks when no answer-check profile is saved (HK-00.03.29)", async () => {
  const { profileStatus } = await import("../src/lib/output-drift.mjs");
  assert.equal(profileStatus({ stored: false, enabled: true, revision: 0 }).label, "Default checks");
  assert.match(profileStatus({ stored: false, enabled: true, revision: 0 }).detail, /sensitive data redacted/);
  assert.equal(profileStatus({ stored: true, enabled: true, revision: 3 }).label, "Saved profile (revision 3)");
  assert.equal(profileStatus({ stored: true, enabled: false, revision: 4 }).label, "Answer checks off");
  assert.match(page, /profileStatus\(profile\)\.label/);
  assert.match(page, /title="Default checks"/);
});
