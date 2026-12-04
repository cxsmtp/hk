// Numbers written out in words or split up by filler ("one two three; second group four five; final group six seven
// eight nine"), turned back into digit strings and checked with the same validators as plain digits.
//
// Mirrors apps/api/app/services/detection/spelled_numbers.py; both run the shared vectors in
// packages/shared/testdata/spelled_numbers_vectors.json. False positives are kept down the same way:
// - a candidate needs at least nine digits and at least one digit *word* (plain digits are left to the usual detectors);
// - digit items join only across short gaps: at most three other words, at most 40 characters, no sentence end, no
//   blank line, so "one or two ideas ... three steps" never becomes a number;
// - candidates are whole groups (digits not split by anything but spaces), never arbitrary slices of a long run;
// - each candidate must pass its validator: Luhn plus a card network prefix, the Emirates ID checksum and year, IBAN
//   mod-97 with a country code written next to it, or for an SSN the allocation rules plus the 3-2-4 grouping or an
//   SSN context word nearby.

import { activeDetectionCatalogue, type SpelledNumberWords } from "./catalogue/detection-catalogue";
import { cardBrand, luhnValid } from "./redaction";

export type SpelledEntityType = "credit_card" | "us_ssn" | "emirates_id" | "iban";

export type SpelledNumberFinding = {
  entityType: SpelledEntityType;
  start: number;
  end: number;
  digitCount: number;
  reasons: string[];
};

// The digit words, multipliers ("double", "triple") and SSN context words are data: the server's detection catalogue
// (catalogue/detection-catalogue.ts), with catalogue/detection-patterns.default.json as the built-in lists. The
// thresholds and the validators below stay code.
const MIN_DIGITS = 9;
const MAX_GAP_WORDS = 3;
const MAX_GAP_CHARS = 40;
const MAX_SCAN_CHARS = 60_000;

export const IBAN_LENGTHS: Record<string, number> = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29, BY: 28,
  CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18,
  FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22,
  IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20,
  LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SC: 31, SE: 24, SI: 19,
  SK: 24, SM: 27, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
  OM: 23, LY: 25, SD: 18,
};

type Token = { kind: "word" | "digits" | "punct"; text: string; start: number; end: number };
type Item = { digits: string; start: number; end: number; fromWord: boolean };

/** IBAN with the country's length and mod-97 (mirrors iban_valid in apps/api/app/services/detection/structured.py). */
export function ibanCountryValid(value: string): boolean {
  const iban = String(value || "").replace(/[\s-]/g, "").toUpperCase();
  const country = iban.slice(0, 2);
  if (IBAN_LENGTHS[country] !== iban.length || !/^\d{2}$/.test(iban.slice(2, 4)) || !/^[A-Z0-9]+$/.test(iban)) return false;
  const rearranged = `${iban.slice(4)}${iban.slice(0, 4)}`;
  let remainder = 0;
  for (const char of rearranged) {
    const code = char >= "A" && char <= "Z" ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of code) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

/** 15 digits, 784 prefix, a birth year 1900-2099 and a valid Luhn check digit (as emirates_id_valid on the server). */
export function emiratesIdValid(digits: string): boolean {
  if (digits.length !== 15 || !digits.startsWith("784")) return false;
  const year = Number(digits.slice(3, 7));
  return year >= 1900 && year <= 2099 && luhnValid(digits);
}

/** SSN allocation rules on nine digits (no 000 / 666 / 9xx area, no 00 group, no 0000 serial, not one digit). */
export function ssnFormatValid(digits: string): boolean {
  if (!/^\d{9}$/.test(digits) || new Set(digits).size === 1) return false;
  const area = digits.slice(0, 3);
  return area !== "000" && area !== "666" && area[0] !== "9" && digits.slice(3, 5) !== "00" && digits.slice(5) !== "0000";
}

function isPaymentCardDigits(digits: string): boolean {
  return digits.length >= 13 && digits.length <= 19 && new Set(digits).size > 1 && luhnValid(digits) && cardBrand(digits) !== null;
}

function tokenize(text: string): Token[] {
  const out: Token[] = [];
  const pattern = /[A-Za-z]+|[0-9]+|[^\sA-Za-z0-9]/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text))) {
    const value = match[0];
    const kind = /[A-Za-z]/.test(value[0]) ? "word" : /[0-9]/.test(value[0]) ? "digits" : "punct";
    out.push({ kind, text: value, start: match.index, end: match.index + value.length });
  }
  return out;
}

function digitOf(token: Token | undefined, words: SpelledNumberWords): string | null {
  if (!token) return null;
  if (token.kind === "word") return words.digitWords.get(token.text.toLowerCase()) ?? null;
  if (token.kind === "digits" && token.text.length === 1) return token.text;
  return null;
}

function itemsOf(text: string, tokens: Token[], words: SpelledNumberWords): Item[] {
  const items: Item[] = [];
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index];
    const lower = token.text.toLowerCase();
    if (token.kind === "digits") {
      // Digits glued to letters ("x5x8", "a1b2") are part of an identifier or hash, not a number split up.
      const glued = (token.start > 0 && /[A-Za-z]/.test(text[token.start - 1])) || (token.end < text.length && /[A-Za-z]/.test(text[token.end]));
      if (!glued) items.push({ digits: token.text, start: token.start, end: token.end, fromWord: false });
    } else if (token.kind === "word" && words.digitWords.has(lower)) {
      items.push({ digits: words.digitWords.get(lower)!, start: token.start, end: token.end, fromWord: true });
    } else if (token.kind === "word" && words.multipliers.has(lower)) {
      // "double four", "triple-seven": the next digit, repeated.
      let target = index + 1;
      if (target < tokens.length && tokens[target].text === "-" && tokens[target].start === token.end) target += 1;
      const next = tokens[target];
      const digit = digitOf(next, words);
      if (digit !== null && next && !text.slice(token.end, next.start).replace(/[ -]/g, "")) {
        items.push({ digits: digit.repeat(words.multipliers.get(lower)!), start: token.start, end: next.end, fromWord: true });
        index = target + 1;
        continue;
      }
    } else if (token.kind === "word" && lower === "oh") {
      // "oh" is 0 only between two digits ("five oh three"): "oh, one more thing" is not a number.
      const previous = items[items.length - 1];
      const next = tokens[index + 1];
      const joinedToPrevious = previous !== undefined && !text.slice(previous.end, token.start).trim();
      if (joinedToPrevious && digitOf(next, words) !== null && !text.slice(token.end, next.start).trim()) {
        items.push({ digits: "0", start: token.start, end: token.end, fromWord: true });
      }
    }
    index += 1;
  }
  return items;
}

function joinable(text: string, tokens: Token[], left: Item, right: Item): boolean {
  const gap = text.slice(left.end, right.start);
  if (gap.length > MAX_GAP_CHARS || (gap.match(/\n/g) || []).length >= 2 || /[.!?](?:\s|$)/.test(gap)) return false;
  const words = tokens.filter((token) => token.kind === "word" && left.end <= token.start && token.end <= right.start).length;
  return words <= MAX_GAP_WORDS;
}

/** Runs of digit items, each a list of groups (items separated only by spaces). */
function runsOf(text: string, words: SpelledNumberWords): Item[][][] {
  const tokens = tokenize(text);
  const items = itemsOf(text, tokens, words);
  const runs: Item[][][] = [];
  let current: Item[][] = [];
  let previous: Item | null = null;
  for (const item of items) {
    if (!previous || !joinable(text, tokens, previous, item)) {
      if (current.length) runs.push(current);
      current = [[item]];
    } else if (text.slice(previous.end, item.start).trim()) {
      current.push([item]);
    } else {
      current[current.length - 1].push(item);
    }
    previous = item;
  }
  if (current.length) runs.push(current);
  return runs.filter((run) => {
    const all = run.flat();
    return all.reduce((sum, item) => sum + item.digits.length, 0) >= MIN_DIGITS && all.some((item) => item.fromWord);
  });
}

function ssnContext(lowered: string, start: number, end: number, words: SpelledNumberWords): boolean {
  const around = `${lowered.slice(Math.max(0, start - 48), start)} ${lowered.slice(end, end + 24)}`;
  // The context words are letters and spaces only (checked in detection-catalogue.ts), so they are safe in a RegExp.
  return words.ssnContextWords.some((word) =>
    word.length <= 3 ? new RegExp(`(?<![a-z])${word}(?![a-z])`).test(around) : around.includes(word),
  );
}

function countryCodeBefore(text: string, start: number): { code: string; start: number } | null {
  const from = Math.max(0, start - 4);
  const match = /(?<![A-Za-z0-9])([A-Z]{2})[ \-:]?$/.exec(text.slice(from, start));
  if (!match || !(match[1] in IBAN_LENGTHS)) return null;
  return { code: match[1], start: from + match.index };
}

const PRIORITY: Record<SpelledEntityType, number> = { emirates_id: 0, iban: 1, credit_card: 2, us_ssn: 3 };

/** Validated values in spelled-out or split-up numbers, non-overlapping, in text order. */
export function findSpelledNumberValues(text: string): SpelledNumberFinding[] {
  const value = String(text || "").slice(0, MAX_SCAN_CHARS);
  if (!value) return [];
  const lowered = value.toLowerCase();
  const candidates: SpelledNumberFinding[] = [];
  const words = activeDetectionCatalogue().spelledNumbers;
  for (const run of runsOf(value, words)) {
    for (let first = 0; first < run.length; first += 1) {
      let digits = "";
      const lengths: number[] = [];
      let hasWord = false;
      for (let last = first; last < run.length; last += 1) {
        const group = run[last];
        const groupDigits = group.map((item) => item.digits).join("");
        digits += groupDigits;
        lengths.push(groupDigits.length);
        hasWord = hasWord || group.some((item) => item.fromWord);
        if (digits.length > 34) break;
        if (!hasWord || digits.length < MIN_DIGITS) continue;
        const start = run[first][0].start;
        const end = group[group.length - 1].end;
        const count = digits.length;
        if (count === 15 && emiratesIdValid(digits)) {
          candidates.push({ entityType: "emirates_id", start, end, digitCount: count, reasons: ["obfuscated", "luhn", "year"] });
        }
        if (count >= 13 && count <= 19 && isPaymentCardDigits(digits)) {
          candidates.push({ entityType: "credit_card", start, end, digitCount: count, reasons: ["obfuscated", "luhn", "card_prefix"] });
        }
        if (count === 9 && ssnFormatValid(digits)) {
          const grouped = lengths.length === 3 && lengths[0] === 3 && lengths[1] === 2 && lengths[2] === 4;
          if (grouped || ssnContext(lowered, start, end, words)) {
            candidates.push({
              entityType: "us_ssn", start, end, digitCount: count,
              reasons: ["obfuscated", "allocation_rules", grouped ? "ssn_grouping" : "context"],
            });
          }
        }
        // An IBAN: its country code written just before the digits ("DE eight nine three seven ...").
        const prefix = countryCodeBefore(value, start);
        if (prefix && IBAN_LENGTHS[prefix.code] === count + 2 && ibanCountryValid(prefix.code + digits)) {
          candidates.push({ entityType: "iban", start: prefix.start, end, digitCount: count, reasons: ["obfuscated", "mod97"] });
        }
      }
    }
  }
  const kept: SpelledNumberFinding[] = [];
  candidates
    .sort((a, b) => PRIORITY[a.entityType] - PRIORITY[b.entityType] || (b.end - b.start) - (a.end - a.start) || a.start - b.start)
    .forEach((finding) => {
      if (!kept.some((other) => finding.start < other.end && other.start < finding.end)) kept.push(finding);
    });
  return kept.sort((a, b) => a.start - b.start);
}
