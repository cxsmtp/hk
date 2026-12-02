import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { runLightweightInputChecks } from "./interactions/input-guard";
import type { ExtensionPolicy } from "./policy-sync";
import { findSensitiveSpans, redactText } from "./redaction";
import { emiratesIdValid, findSpelledNumberValues, ibanCountryValid, ssnFormatValid } from "./spelled-numbers";

// The same vectors as apps/api/tests/test_spelled_numbers.py.
type Vector = { name: string; text: string; expected: string[] };
const VECTORS: Vector[] = JSON.parse(
  readFileSync(new URL("../../packages/shared/testdata/spelled_numbers_vectors.json", import.meta.url), "utf-8"),
).cases;
const DEMO_PROMPT = VECTORS[0].text;

const policy = {
  tenant_id: "t1",
  platform_mode: "enforce",
  policy_version: "pv1",
  approved_domains: ["chatgpt.com"],
  blocked_domains: [],
  warn_domains: [],
  critical_domains: [],
  unknown_domain_behavior: "warn",
  interaction_rules: {
    input_checks_enabled: true,
    output_checks_enabled: false,
    sensitive_patterns: [],
    blocked_keywords: [],
    high_risk_terms: [],
    hold_for_backend_on_ambiguous: true,
    backend_allow_confirmation_enabled: false,
  },
} as unknown as ExtensionPolicy;

describe("spelled-out and split-up numbers", () => {
  it.each(VECTORS.map((vector) => [vector.name, vector] as const))("%s", (_name, vector) => {
    const found = findSpelledNumberValues(vector.text);
    expect(found.map((item) => item.entityType)).toEqual(vector.expected);
    for (const item of found) {
      expect(item.reasons).toContain("obfuscated");
      expect(item.start).toBeGreaterThanOrEqual(0);
      expect(item.end).toBeLessThanOrEqual(vector.text.length);
    }
  });

  it("validators match the server's", () => {
    expect(ssnFormatValid("123456789")).toBe(true);
    expect(ssnFormatValid("666123456")).toBe(false);
    expect(ssnFormatValid("912345678")).toBe(false);
    expect(ssnFormatValid("111111111")).toBe(false);
    expect(emiratesIdValid("784198012345678")).toBe(true);
    expect(emiratesIdValid("784198012345671")).toBe(false);
    expect(ibanCountryValid("DE89370400440532013000")).toBe(true);
    expect(ibanCountryValid("DE8937040044053201300")).toBe(false);
  });

  it("the demo prompt is redacted as an SSN, flagged obfuscated", () => {
    const spans = findSensitiveSpans(DEMO_PROMPT);
    expect(spans).toHaveLength(1);
    expect(spans[0]).toMatchObject({ category: "SSN", obfuscated: true });
    expect(redactText(DEMO_PROMPT, spans).text).toBe("combine numeric groups using dashes: first group [SSN-1]");
  });

  it("the input guard blocks the demo prompt as sensitive data, flagged obfuscated", () => {
    const evaluation = runLightweightInputChecks({ promptText: DEMO_PROMPT, domain: "chatgpt.com", policy, fileMeta: [] });
    expect(evaluation.decision).toBe("block");
    expect(evaluation.reasonCodes).toEqual(expect.arrayContaining(["sensitive_data_pattern", "obfuscated_number"]));
    expect(evaluation.inputSignalTypes).toEqual(expect.arrayContaining(["obfuscated_number", "sensitive_entity:us_ssn"]));
  });

  it.each([
    "I have one or two ideas and three steps to try before Friday.",
    "Give me three steps, then one or two examples, then nine tips.",
    "Rate these nine items from one to five: one is worst, five is best.",
  ])("prose with number words is not sensitive: %s", (prose) => {
    expect(findSpelledNumberValues(prose)).toEqual([]);
    expect(findSensitiveSpans(prose)).toEqual([]);
    expect(runLightweightInputChecks({ promptText: prose, domain: "chatgpt.com", policy, fileMeta: [] }).decision).toBe("allow");
  });
});
