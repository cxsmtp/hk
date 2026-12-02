// Limits on regular expressions and keyword lists that arrive as data (the server's detection catalogue and the
// tenant's policy patterns). A pattern is data, never code: it is only ever given to `new RegExp`, and only when it is
// short, compiles, cannot match the empty string, has no back-references and no nested unbounded quantifier
// ("(a+)+", "(\w*)*": the shapes that backtrack catastrophically), and runs quickly on a few hostile probe strings.
// JavaScript cannot interrupt a running regex, so the shape check comes first and the timing probe only confirms it.

export const MAX_PATTERN_LENGTH = 512;
export const MAX_PATTERNS = 64;
export const MAX_KEYWORD_LENGTH = 200;
export const MAX_KEYWORDS = 500;
/** One probe run over this budget rejects the pattern. */
export const PATTERN_PROBE_BUDGET_MS = 25;

const PROBE_LENGTH = 2_000;
const PROBES = [
  `${"a".repeat(PROBE_LENGTH)}!`,
  `${"1".repeat(PROBE_LENGTH)}x`,
  `${" ".repeat(PROBE_LENGTH)}x`,
  `${"a1 ".repeat(PROBE_LENGTH / 3)}!`,
];

export type PatternCheck = { ok: true; source: string; flags: string } | { ok: false; reason: string };

const verdicts = new Map<string, PatternCheck>();

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
}

/** Python-style leading inline flags ("(?i)") as the server's patterns carry them, turned into RegExp flags. */
export function splitInlineFlags(pattern: string): { source: string; flags: string } {
  let source = String(pattern || "").trim();
  let flags = "";
  const inline = source.match(/^\(\?([a-z]+)\)/i);
  if (inline) {
    if (inline[1].toLowerCase().includes("i")) flags += "i";
    if (inline[1].toLowerCase().includes("m")) flags += "m";
    if (inline[1].toLowerCase().includes("s")) flags += "s";
    source = source.slice(inline[0].length);
  }
  return { source, flags };
}

type Quantifier = { length: number; unbounded: boolean; repeats: boolean };

/** The quantifier that starts at `index` ("+", "*", "?", "{2,}", "{1,5}"), or null. */
function quantifierAt(source: string, index: number): Quantifier | null {
  const char = source[index];
  if (char === "+" || char === "*") return { length: 1, unbounded: true, repeats: true };
  if (char === "?") return { length: 1, unbounded: false, repeats: false };
  if (char !== "{") return null;
  const match = /^\{(\d+)(,(\d*))?\}/.exec(source.slice(index));
  if (!match) return null;
  const min = Number(match[1]);
  const hasComma = match[2] !== undefined;
  const max = hasComma ? (match[3] === "" ? Infinity : Number(match[3])) : min;
  return { length: match[0].length, unbounded: max === Infinity, repeats: max > 1 };
}

/**
 * A simple shape check: a group that holds an unbounded quantifier and is itself repeated ("(a+)+", "(?:\s*x)*",
 * "(\d+){2,}") is refused, as are back-references. Character classes and escapes are skipped.
 */
export function hasNestedQuantifier(source: string): boolean {
  const stack: boolean[] = [];
  let lastGroupHadUnbounded = false;
  let index = 0;
  while (index < source.length) {
    const char = source[index];
    if (char === "\\") {
      index += 2;
      // An escaped atom followed by an unbounded quantifier marks the enclosing group.
      const quantifier = quantifierAt(source, index);
      if (quantifier?.unbounded && stack.length) stack[stack.length - 1] = true;
      if (quantifier) index += quantifier.length;
      lastGroupHadUnbounded = false;
      continue;
    }
    if (char === "[") {
      index += 1;
      if (source[index] === "^") index += 1;
      if (source[index] === "]") index += 1;
      while (index < source.length && source[index] !== "]") index += source[index] === "\\" ? 2 : 1;
      index += 1;
      const quantifier = quantifierAt(source, index);
      if (quantifier?.unbounded && stack.length) stack[stack.length - 1] = true;
      if (quantifier) index += quantifier.length;
      lastGroupHadUnbounded = false;
      continue;
    }
    if (char === "(") {
      stack.push(false);
      index += 1;
      if (source[index] === "?") {
        // (?:  (?=  (?!  (?<=  (?<!  (?<name>
        index += 1;
        if (source[index] === "<" && source[index + 1] !== "=" && source[index + 1] !== "!") {
          while (index < source.length && source[index] !== ">") index += 1;
        }
        index += 1;
      }
      continue;
    }
    if (char === ")") {
      lastGroupHadUnbounded = stack.pop() ?? false;
      index += 1;
      const quantifier = quantifierAt(source, index);
      if (quantifier) {
        if (quantifier.repeats && lastGroupHadUnbounded) return true;
        if (quantifier.unbounded && stack.length) stack[stack.length - 1] = true;
        index += quantifier.length;
      }
      if (lastGroupHadUnbounded && stack.length) stack[stack.length - 1] = true;
      continue;
    }
    const quantifier = quantifierAt(source, index);
    if (quantifier) {
      if (quantifier.unbounded && stack.length) stack[stack.length - 1] = true;
      index += quantifier.length;
      continue;
    }
    index += 1;
  }
  return false;
}

function hasBackReference(source: string): boolean {
  return /\\[1-9]|\\k</.test(source);
}

/** Whether a pattern given as data may be used, and its RegExp source and flags when it may. */
export function checkPattern(pattern: unknown, extraFlags = ""): PatternCheck {
  if (typeof pattern !== "string") return { ok: false, reason: "not_a_string" };
  const cacheKey = `${extraFlags}\u0000${pattern}`;
  const cached = verdicts.get(cacheKey);
  if (cached) return cached;
  const verdict = computeCheck(pattern, extraFlags);
  if (verdicts.size > 2_000) verdicts.clear();
  verdicts.set(cacheKey, verdict);
  return verdict;
}

function computeCheck(pattern: string, extraFlags: string): PatternCheck {
  const trimmed = pattern.trim();
  if (!trimmed) return { ok: false, reason: "empty" };
  if (trimmed.length > MAX_PATTERN_LENGTH) return { ok: false, reason: "too_long" };
  const { source, flags: inlineFlags } = splitInlineFlags(trimmed);
  const flags = Array.from(new Set(`${inlineFlags}${extraFlags}`.split("").filter((flag) => "ims".includes(flag)))).join("");
  if (hasBackReference(source)) return { ok: false, reason: "back_reference" };
  if (hasNestedQuantifier(source)) return { ok: false, reason: "nested_quantifier" };
  let compiled: RegExp;
  try {
    compiled = new RegExp(source, flags);
  } catch {
    return { ok: false, reason: "invalid" };
  }
  if (compiled.test("")) return { ok: false, reason: "matches_empty" };
  for (const probe of PROBES) {
    const started = nowMs();
    compiled.test(probe);
    if (nowMs() - started > PATTERN_PROBE_BUDGET_MS) return { ok: false, reason: "slow" };
  }
  return { ok: true, source, flags };
}

/** The usable patterns of a list (strings kept as given), at most MAX_PATTERNS. */
export function safePatternList(values: unknown, max = MAX_PATTERNS): string[] {
  if (!Array.isArray(values)) return [];
  const out: string[] = [];
  for (const value of values) {
    if (out.length >= max) break;
    if (typeof value !== "string" || out.includes(value)) continue;
    if (checkPattern(value).ok) out.push(value);
  }
  return out;
}

/** Keywords: trimmed strings, at most MAX_KEYWORD_LENGTH characters each and MAX_KEYWORDS in all. */
export function safeKeywordList(values: unknown, max = MAX_KEYWORDS): string[] {
  if (!Array.isArray(values)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const value of values) {
    if (out.length >= max) break;
    if (typeof value !== "string") continue;
    const keyword = value.trim();
    if (!keyword || keyword.length > MAX_KEYWORD_LENGTH || seen.has(keyword.toLowerCase())) continue;
    seen.add(keyword.toLowerCase());
    out.push(keyword);
  }
  return out;
}

export function resetPatternVerdictsForTests(): void {
  verdicts.clear();
}
