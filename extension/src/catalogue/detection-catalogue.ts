// Detection data the Hawk AI server sends with the policy (detection_patterns_version, detection_patterns;
// apps/api/app/services/extension_catalogue.py): the prompt-injection and prompt-decomposition patterns of the input
// guard and the word lists of the spelled-out number detector. The validators (Luhn, IBAN mod-97, the Emirates ID
// checksum, SSN allocation rules) stay code: data never decides what counts as a valid number.
//
// Every list is checked (count, length, pattern safety: see pattern-safety.ts) and falls back to the built-in list
// (detection-patterns.default.json) on its own when it is missing or invalid.

import builtinPatterns from "./detection-patterns.default.json";
import { checkPattern, MAX_PATTERNS } from "./pattern-safety";

export type CataloguePattern = { id: string; regex: RegExp };

export type SpelledNumberWords = {
  digitWords: Map<string, string>;
  multipliers: Map<string, number>;
  ssnContextWords: string[];
};

export type DetectionCatalogue = {
  version: string;
  source: "server" | "builtin";
  promptInjection: CataloguePattern[];
  promptDecomposition: CataloguePattern[];
  spelledNumbers: SpelledNumberWords;
  /** Lists whose synced value was invalid and replaced by the built-in one. */
  fallbacks: string[];
};

const VERSION_PATTERN = /^[A-Za-z0-9._-]{1,40}$/;
const PATTERN_ID = /^[a-z0-9_]{1,60}$/;
const WORD = /^[a-z]{2,20}$/;
const CONTEXT_WORD = /^[a-z][a-z ]{1,30}[a-z]$/;
const MAX_DIGIT_WORDS = 100;
const MAX_MULTIPLIERS = 10;
const MAX_CONTEXT_WORDS = 20;

function patternList(value: unknown): CataloguePattern[] | null {
  if (!Array.isArray(value) || !value.length || value.length > MAX_PATTERNS) return null;
  const out: CataloguePattern[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const { id, pattern, flags } = item as Record<string, unknown>;
    if (typeof id !== "string" || !PATTERN_ID.test(id)) return null;
    if (flags !== undefined && (typeof flags !== "string" || !/^[ims]{0,3}$/.test(flags))) return null;
    const check = checkPattern(pattern, typeof flags === "string" ? flags : "");
    if (!check.ok) return null;
    out.push({ id, regex: new RegExp(check.source, check.flags) });
  }
  return out;
}

function spelledWords(value: unknown): SpelledNumberWords | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as Record<string, unknown>;
  const digits = raw.digit_words;
  const multipliers = raw.multipliers;
  const context = raw.ssn_context_words;
  if (!digits || typeof digits !== "object" || Array.isArray(digits)) return null;
  const digitEntries = Object.entries(digits as Record<string, unknown>);
  if (!digitEntries.length || digitEntries.length > MAX_DIGIT_WORDS) return null;
  const digitWords = new Map<string, string>();
  for (const [word, digit] of digitEntries) {
    if (!WORD.test(word) || typeof digit !== "string" || !/^[0-9]$/.test(digit)) return null;
    digitWords.set(word, digit);
  }
  // Every digit needs a word, or numbers written with the missing one would go unseen.
  if (new Set(digitWords.values()).size !== 10) return null;
  const multiplierMap = new Map<string, number>();
  if (multipliers !== undefined) {
    if (!multipliers || typeof multipliers !== "object" || Array.isArray(multipliers)) return null;
    const entries = Object.entries(multipliers as Record<string, unknown>);
    if (entries.length > MAX_MULTIPLIERS) return null;
    for (const [word, times] of entries) {
      if (!WORD.test(word) || digitWords.has(word) || typeof times !== "number" || !Number.isInteger(times) || times < 2 || times > 4) return null;
      multiplierMap.set(word, times);
    }
  }
  const contextWords: string[] = [];
  if (context !== undefined) {
    if (!Array.isArray(context) || context.length > MAX_CONTEXT_WORDS) return null;
    for (const word of context) {
      if (typeof word !== "string" || !CONTEXT_WORD.test(word)) return null;
      contextWords.push(word);
    }
  }
  return { digitWords, multipliers: multiplierMap, ssnContextWords: contextWords };
}

function loadBuiltin(): DetectionCatalogue {
  return {
    version: String(builtinPatterns.version),
    source: "builtin",
    promptInjection: patternList(builtinPatterns.prompt_injection_patterns) || [],
    promptDecomposition: patternList(builtinPatterns.prompt_decomposition_patterns) || [],
    spelledNumbers: spelledWords(builtinPatterns.spelled_numbers)!,
    fallbacks: [],
  };
}

const BUILTIN = loadBuiltin();

export const BUILTIN_DETECTION_PATTERNS_VERSION = BUILTIN.version;

export function builtinDetectionCatalogue(): DetectionCatalogue {
  return { ...BUILTIN, fallbacks: [] };
}

/** The detection data to use from what the server sent ({detection_patterns_version, detection_patterns}). */
export function resolveDetectionCatalogue(raw: unknown): DetectionCatalogue {
  const builtin = builtinDetectionCatalogue();
  if (!raw || typeof raw !== "object") return builtin;
  const data = raw as Record<string, unknown>;
  const version = data.detection_patterns_version;
  const patterns = data.detection_patterns;
  if (typeof version !== "string" || !VERSION_PATTERN.test(version) || !patterns || typeof patterns !== "object") {
    return builtin;
  }
  const body = patterns as Record<string, unknown>;
  const fallbacks: string[] = [];
  const pick = <T>(key: string, parsed: T | null, fallback: T): T => {
    if (parsed !== null) return parsed;
    fallbacks.push(key);
    return fallback;
  };
  return {
    version,
    source: "server",
    promptInjection: pick("prompt_injection_patterns", patternList(body.prompt_injection_patterns), builtin.promptInjection),
    promptDecomposition: pick("prompt_decomposition_patterns", patternList(body.prompt_decomposition_patterns), builtin.promptDecomposition),
    spelledNumbers: pick("spelled_numbers", spelledWords(body.spelled_numbers), builtin.spelledNumbers),
    fallbacks,
  };
}

let active: DetectionCatalogue = builtinDetectionCatalogue();

export function activeDetectionCatalogue(): DetectionCatalogue {
  return active;
}

export function applyDetectionCatalogue(raw: unknown): DetectionCatalogue {
  active = resolveDetectionCatalogue(raw);
  return active;
}

export function resetDetectionCatalogueForTests(): void {
  active = builtinDetectionCatalogue();
}
