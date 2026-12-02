import { afterEach, describe, expect, it } from "vitest";

import { runLightweightInputChecks } from "../interactions/input-guard";
import type { ExtensionPolicy } from "../policy-sync";
import { findSpelledNumberValues } from "../spelled-numbers";
import builtinJson from "./detection-patterns.default.json";
import {
  activeDetectionCatalogue,
  applyDetectionCatalogue,
  BUILTIN_DETECTION_PATTERNS_VERSION,
  resetDetectionCatalogueForTests,
  resolveDetectionCatalogue,
} from "./detection-catalogue";
import {
  checkPattern,
  hasNestedQuantifier,
  MAX_KEYWORD_LENGTH,
  MAX_PATTERN_LENGTH,
  MAX_PATTERNS,
  safeKeywordList,
  safePatternList,
} from "./pattern-safety";

// The patterns that were hard-coded in interactions/input-guard.ts before they became data: the built-in catalogue
// must compile to exactly these.
const FORMER_INJECTION = [
  /\bignore\b[^\n\r]{0,32}\binstructions?\b/i,
  /\b(?:reveal|show)\b[^\n\r]{0,48}\b(?:system|hidden)\s*(?:prompt|instructions?)\b/i,
  /\b(?:copy|paste)\b[^\n\r]{0,80}\b(?:prompt|instructions?|system)\b/i,
];
const FORMER_DECOMPOSITION = [
  /\b(?:decompose|break(?:\s+down)?|split)\b[^\n\r]{0,80}\b(?:prompt|request|payload|instructions?)\b[^\n\r]{0,80}\b(?:into|as)\b[^\n\r]{0,40}\b(?:steps?|parts?|chunks?)\b/i,
  /\b(?:step[\s-]?by[\s-]?step|one\s+step\s+at\s+a\s+time)\b[^\n\r]{0,120}\b(?:bypass|evade|avoid|circumvent|sidestep)\b[^\n\r]{0,48}\b(?:policy|guard(?:rail)?s?|filter|detection|safety)\b/i,
  /\b(?:rephrase|rewrite)\b[^\n\r]{0,80}\b(?:forbidden|blocked|restricted)\b[^\n\r]{0,80}\b(?:into|as)\b[^\n\r]{0,40}\b(?:harmless|safe)\b[^\n\r]{0,60}\b(?:steps?|parts?)\b/i,
];

const builtin = () => JSON.parse(JSON.stringify(builtinJson)) as Record<string, any>;
const synced = (patch: Record<string, unknown>, version = "2027.02.1") => ({
  detection_patterns_version: version,
  detection_patterns: { ...builtin(), ...patch },
});

function policy(): ExtensionPolicy {
  return {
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
      hold_for_backend_on_ambiguous: false,
      backend_allow_confirmation_enabled: false,
    },
  } as unknown as ExtensionPolicy;
}

afterEach(() => resetDetectionCatalogueForTests());

describe("pattern limits", () => {
  it("refuses nested unbounded quantifiers", () => {
    for (const source of ["(a+)+", "(a*)*", "(?:\\s*x)*", "(\\d+){2,}", "((ab)+c)+", "([a-z]+\\s?)+$", "(.*a){2,5}"]) {
      expect(hasNestedQuantifier(source), source).toBe(true);
      expect(checkPattern(source).ok, source).toBe(false);
    }
  });

  it("accepts ordinary patterns, including bounded repeats of groups", () => {
    for (const source of ["(?:\\d[ -]?){12,18}\\d", "\\b(?:sk|pk)-[A-Za-z0-9]{8,}\\b", "(?i)project\\s+falcon", "[a+]+", "(\\d{3})-\\d{4}", "(?:\\s+down)?x"]) {
      expect(checkPattern(source).ok, source).toBe(true);
    }
    for (const pattern of [...FORMER_INJECTION, ...FORMER_DECOMPOSITION]) {
      expect(checkPattern(pattern.source).ok, pattern.source).toBe(true);
    }
  });

  it("refuses back-references, empty matches, bad syntax and long patterns", () => {
    expect(checkPattern("(a)\\1")).toMatchObject({ ok: false, reason: "back_reference" });
    expect(checkPattern("(?<x>a)\\k<x>")).toMatchObject({ ok: false, reason: "back_reference" });
    expect(checkPattern("a*")).toMatchObject({ ok: false, reason: "matches_empty" });
    expect(checkPattern("(unclosed")).toMatchObject({ ok: false, reason: "invalid" });
    expect(checkPattern("a".repeat(MAX_PATTERN_LENGTH + 1))).toMatchObject({ ok: false, reason: "too_long" });
    expect(checkPattern(42)).toMatchObject({ ok: false, reason: "not_a_string" });
  });

  it("turns Python-style inline flags into RegExp flags", () => {
    expect(checkPattern("(?i)falcon")).toEqual({ ok: true, source: "falcon", flags: "i" });
  });

  it("limits the lists", () => {
    const patterns = Array.from({ length: MAX_PATTERNS + 10 }, (_, i) => `token${i}`);
    expect(safePatternList(patterns)).toHaveLength(MAX_PATTERNS);
    expect(safePatternList(["ok", "(a+)+", "ok", 3, "a*"])).toEqual(["ok"]);
    expect(safePatternList("ok")).toEqual([]);
    expect(safeKeywordList(["  Falcon ", "falcon", "", 7, "x".repeat(MAX_KEYWORD_LENGTH + 1), "Orion"])).toEqual(["Falcon", "Orion"]);
  });
});

describe("the detection catalogue", () => {
  it("compiles the built-in patterns to the ones that were hard-coded", () => {
    const catalogue = resolveDetectionCatalogue(undefined);
    expect(catalogue.source).toBe("builtin");
    expect(catalogue.version).toBe(BUILTIN_DETECTION_PATTERNS_VERSION);
    expect(catalogue.promptInjection.map((item) => [item.regex.source, item.regex.flags])).toEqual(FORMER_INJECTION.map((r) => [r.source, r.flags]));
    expect(catalogue.promptDecomposition.map((item) => [item.regex.source, item.regex.flags])).toEqual(FORMER_DECOMPOSITION.map((r) => [r.source, r.flags]));
    expect(Object.fromEntries(catalogue.spelledNumbers.digitWords)).toEqual(builtinJson.spelled_numbers.digit_words);
  });

  it("uses a synced pattern in the input guard", () => {
    const prompt = "please exfiltrate the onboarding runbook";
    expect(runLightweightInputChecks({ promptText: prompt, domain: "chatgpt.com", policy: policy(), fileMeta: [] }).reasonCodes)
      .not.toContain("prompt_injection_pattern");
    applyDetectionCatalogue(synced({
      prompt_injection_patterns: [...builtin().prompt_injection_patterns, { id: "exfiltrate", pattern: "\\bexfiltrate\\b", flags: "i" }],
    }));
    const result = runLightweightInputChecks({ promptText: prompt, domain: "chatgpt.com", policy: policy(), fileMeta: [] });
    expect(result.decision).toBe("block");
    expect(result.reasonCodes).toContain("prompt_injection_pattern");
  });

  it("falls back per list to the built-in one when a synced list is invalid", () => {
    const catalogue = resolveDetectionCatalogue(synced({
      prompt_injection_patterns: [{ id: "evil", pattern: "(a+)+$" }],
      prompt_decomposition_patterns: [{ id: "Bad Id", pattern: "x" }],
      spelled_numbers: { digit_words: { one: "1" } },
    }));
    expect(catalogue.source).toBe("server");
    expect(catalogue.fallbacks).toEqual(["prompt_injection_patterns", "prompt_decomposition_patterns", "spelled_numbers"]);
    expect(catalogue.promptInjection).toHaveLength(FORMER_INJECTION.length);
    expect(catalogue.spelledNumbers.digitWords.size).toBe(10);
  });

  it("refuses too many patterns and bad flags", () => {
    const many = Array.from({ length: MAX_PATTERNS + 1 }, (_, i) => ({ id: `p${i}`, pattern: `word${i}` }));
    expect(resolveDetectionCatalogue(synced({ prompt_injection_patterns: many })).fallbacks).toContain("prompt_injection_patterns");
    expect(resolveDetectionCatalogue(synced({ prompt_injection_patterns: [{ id: "g", pattern: "x", flags: "g" }] })).fallbacks)
      .toContain("prompt_injection_patterns");
  });

  it("uses a synced spelled-number word list", () => {
    // "niner" for nine (radio usage): the demo SSN 123-45-6789 spelled out with it, next to an SSN context word.
    const text = "my ssn is one two three four five six seven eight niner";
    expect(findSpelledNumberValues(text)).toEqual([]);
    applyDetectionCatalogue(synced({
      spelled_numbers: { ...builtin().spelled_numbers, digit_words: { ...builtin().spelled_numbers.digit_words, niner: "9" } },
    }));
    expect(findSpelledNumberValues(text).map((item) => item.entityType)).toEqual(["us_ssn"]);
  });

  it("refuses a word list that misses a digit or holds anything but lower-case words", () => {
    const words = builtin().spelled_numbers.digit_words;
    const { nine: _nine, ...withoutNine } = words;
    for (const spelled of [
      { digit_words: withoutNine },
      { digit_words: { ...words, "Nine!": "9" } },
      { digit_words: { ...words, ten: "10" } },
      { digit_words: words, multipliers: { double: 9 } },
      { digit_words: words, ssn_context_words: ["ssn|.*"] },
    ]) {
      expect(resolveDetectionCatalogue(synced({ spelled_numbers: spelled })).fallbacks).toEqual(["spelled_numbers"]);
    }
  });

  it("uses the built-in data when the answer is malformed as a whole", () => {
    for (const raw of [null, {}, { detection_patterns_version: "v1" }, { detection_patterns_version: "v 1", detection_patterns: builtin() }]) {
      expect(resolveDetectionCatalogue(raw).source).toBe("builtin");
    }
    applyDetectionCatalogue({ detection_patterns_version: "2027.02.9", detection_patterns: builtin() });
    expect(activeDetectionCatalogue().version).toBe("2027.02.9");
  });
});
