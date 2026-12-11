// Redact-and-send: sensitive spans in a prompt or paste are replaced with typed placeholders ([CARD-1], [EMAIL-1])
// before the text leaves the page. Only the categories and counts are reported; the values never leave this file.
// Values spelled out in words or split up by filler are found too (spelled-numbers.ts).
//
// The detectors mirror the server's deterministic ones (apps/api/app/services/sensitive_data_detection_service.py):
// what the server can find but these cannot (names, addresses, custom dictionaries, exact data match) is caught by the
// server re-check of the redacted text, which then blocks instead of letting it through.

import { IDENTIFIER_CATEGORY, findIdentifierSpans, type IdentifierType } from "./identifiers";
import {
  emiratesIdValid as emiratesIdDigitsValid,
  findSpelledNumberValues,
  ssnFormatValid,
  type SpelledEntityType,
} from "./spelled-numbers";

export type RedactionCategory =
  | "CARD"
  | "EMAIL"
  | "PHONE"
  | "SECRET"
  | "PRIVATE_KEY"
  | "IBAN"
  | "EMIRATES_ID"
  | "SSN"
  | "NATIONAL_ID"
  | "HEALTH_ID"
  | "BANK_ROUTING"
  | "TAX_ID"
  | "CUSTOM";

export type SensitiveSpan = {
  start: number;
  end: number;
  category: RedactionCategory;
  /** Spelled out in words or split up by filler ("four one one one ..."): same category, validated the same way. */
  obfuscated?: boolean;
};

export type RedactionResult = {
  text: string;
  /** Count of distinct values replaced, per category. */
  counts: Partial<Record<RedactionCategory, number>>;
  /** Total spans replaced (the same value twice counts twice). */
  spanCount: number;
  categories: RedactionCategory[];
  /** The placeholders used, in order of first use ([EMAIL-1], [CARD-1]). */
  placeholders: string[];
};

function identifierTypesIn(category: RedactionCategory): string[] {
  return (Object.entries(IDENTIFIER_CATEGORY) as [IdentifierType, string][])
    .filter(([, local]) => local === category)
    .map(([type]) => type);
}

/** The server entity types each local category answers for (to tell what the server found that we could not). */
export const SERVER_ENTITY_TYPES_BY_CATEGORY: Record<RedactionCategory, string[]> = {
  CARD: ["credit_card"],
  EMAIL: ["email"],
  PHONE: ["phone"],
  SECRET: ["api_key", "credential"],
  PRIVATE_KEY: ["private_key"],
  IBAN: ["iban", "bank_account"],
  EMIRATES_ID: ["emirates_id"],
  SSN: ["us_ssn"],
  NATIONAL_ID: identifierTypesIn("NATIONAL_ID"),
  HEALTH_ID: identifierTypesIn("HEALTH_ID"),
  BANK_ROUTING: identifierTypesIn("BANK_ROUTING"),
  TAX_ID: identifierTypesIn("TAX_ID"),
  CUSTOM: [],
};

export const CATEGORY_LABELS: Record<RedactionCategory, string> = {
  CARD: "card number",
  EMAIL: "email address",
  PHONE: "phone number",
  SECRET: "secret or API key",
  PRIVATE_KEY: "private key",
  IBAN: "bank account / IBAN",
  EMIRATES_ID: "Emirates ID",
  SSN: "social security number",
  NATIONAL_ID: "national or tax ID number",
  HEALTH_ID: "health identifier",
  BANK_ROUTING: "bank routing number",
  TAX_ID: "VAT or company tax number",
  CUSTOM: "policy-defined sensitive value",
};

type Detector = { category: RedactionCategory; pattern: RegExp; group?: number; validate?: (value: string) => boolean };

/** 13 to 19 digits (separators ignored) that pass the Luhn check. */
export function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let digit = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

/** The card network a number's prefix and length belong to (mirrors card_brand in apps/api/app/services/detection/structured.py). */
export function cardBrand(digits: string): string | null {
  const n = digits.length;
  if (n < 12) return null;
  if (digits.startsWith("4") && (n === 13 || n === 16 || n === 19)) return "visa";
  const two = Number(digits.slice(0, 2));
  const three = Number(digits.slice(0, 3));
  const four = Number(digits.slice(0, 4));
  const six = Number(digits.slice(0, 6));
  if (n === 16 && ((two >= 51 && two <= 55) || (six >= 222100 && six <= 272099))) return "mastercard";
  if (n === 15 && (two === 34 || two === 37)) return "amex";
  if ((n === 16 || n === 19) && (four === 6011 || two === 65 || (three >= 644 && three <= 649))) return "discover";
  if (n >= 16 && n <= 19 && four >= 3528 && four <= 3589) return "jcb";
  if ((n === 14 || n === 16) && ((three >= 300 && three <= 305) || two === 36 || two === 38 || two === 39)) return "diners";
  if (n >= 16 && n <= 19 && two === 62) return "unionpay";
  if (n >= 12 && n <= 19 && (two === 50 || (two >= 56 && two <= 69))) return "maestro";
  if (n === 16 && (two === 81 || two === 82 || three === 353 || three === 356 || three === 508)) return "rupay";
  return null;
}

/**
 * A payment card number: Luhn-valid, not one repeated digit, and with a known card network prefix. A Luhn-valid
 * epoch-ms timestamp ("1732881600123") or reference number has no network prefix and is not a card.
 */
export function isPaymentCardNumber(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  return luhnValid(digits) && new Set(digits).size > 1 && cardBrand(digits) !== null;
}

/**
 * An Emirates ID: 15 digits, the 784 country code, a birth year from 1900 to 2099 and the Luhn check digit (as the
 * server's emirates_id_valid in apps/api/app/services/detection/structured.py).
 */
export function emiratesIdValid(value: string): boolean {
  return emiratesIdDigitsValid(String(value || "").replace(/\D/g, ""));
}

/** True when the text holds a 784-… Emirates ID whose Luhn check digit is right (a mistyped or made-up one is not). */
export function containsValidEmiratesId(text: string): boolean {
  for (const match of String(text || "").matchAll(/(?<!\d)784-?\d{4}-?\d{7}-?\d(?!\d)/g)) {
    if (emiratesIdValid(match[0])) return true;
  }
  return false;
}

/** A US social security number's allocation rules (as the server's ssn_valid), separators ignored. */
export function ssnValid(value: string): boolean {
  return ssnFormatValid(String(value || "").replace(/\D/g, ""));
}

export function ibanValid(value: string): boolean {
  const compact = value.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(compact)) return false;
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`;
  let remainder = 0;
  for (const char of rearranged) {
    const code = char >= "A" && char <= "Z" ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of code) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }
  return remainder === 1;
}

// Order matters: earlier detectors win where spans overlap (a private key before the secrets inside it, a card
// before the phone pattern that would also match its digits).
const DETECTORS: Detector[] = [
  { category: "PRIVATE_KEY", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
  { category: "SECRET", pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g },
  { category: "SECRET", pattern: /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}\b/g },
  { category: "SECRET", pattern: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b/g },
  { category: "SECRET", pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { category: "SECRET", pattern: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { category: "SECRET", pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { category: "SECRET", pattern: /\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9_\-./+=]{12,})/gi, group: 1 },
  {
    category: "SECRET",
    pattern: /\b(?:[A-Z0-9_]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|secret|private[_-]?key)|token|password|passwd|pwd|aws_secret_access_key)\b\s*[:=]\s*['"]?([A-Za-z0-9_\-./+=]{8,})/gi,
    group: 1,
  },
  { category: "EMIRATES_ID", pattern: /(?<!\d)784-?\d{4}-?\d{7}-?\d(?!\d)/g, validate: (value) => emiratesIdValid(value) },
  { category: "IBAN", pattern: /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/g, validate: ibanValid },
  { category: "CARD", pattern: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, validate: isPaymentCardNumber },
  { category: "SSN", pattern: /(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/g, validate: (value) => ssnValid(value) },
];

// After the national identifiers (identifiers.ts): an Iqama's or an NHS number's digits are not a phone number.
const CONTACT_DETECTORS: Detector[] = [
  { category: "EMAIL", pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  {
    category: "PHONE",
    pattern: /(?<![\w\d])\+?\d[\d\s().-]{8,}\d(?![\w\d])/g,
    validate: (value) => {
      if (/^\d{4}-\d{2}-\d{2}/.test(value.trim())) return false; // an ISO date or timestamp, not a phone number
      // A bare Luhn-valid 13+ digit run that is not a card (an epoch-ms timestamp, a reference) is not a phone number
      // either, as in input-guard's phone check.
      if (/^\d+$/.test(value.trim()) && luhnValid(value)) return false;
      const digits = value.replace(/\D/g, "");
      return digits.length >= 10 && digits.length <= 15;
    },
  },
];

function compilePolicyPattern(pattern: string): RegExp | null {
  let source = String(pattern || "").trim();
  if (!source) return null;
  let flags = "g";
  const inline = source.match(/^\(\?([a-z]+)\)/i);
  if (inline) {
    if (inline[1].toLowerCase().includes("i")) flags += "i";
    source = source.slice(inline[0].length);
  }
  try {
    const compiled = new RegExp(source, flags);
    // A pattern that matches the empty string would loop forever and redact nothing.
    if (compiled.test("")) return null;
    compiled.lastIndex = 0;
    return compiled;
  } catch {
    return null;
  }
}

const SPELLED_CATEGORY: Record<SpelledEntityType, RedactionCategory> = {
  credit_card: "CARD",
  us_ssn: "SSN",
  emirates_id: "EMIRATES_ID",
  iban: "IBAN",
};

/**
 * Sensitive spans in the text, non-overlapping, in order: the built-in detectors, the national, tax, health and bank
 * identifiers (identifiers.ts), email addresses and phone numbers, then values spelled out in words or split up by
 * filler (flagged obfuscated), then policy patterns (tenant regexes) as CUSTOM spans.
 */
export function findSensitiveSpans(text: string, policyPatterns: string[] = []): SensitiveSpan[] {
  const value = String(text || "");
  if (!value) return [];
  const accepted: SensitiveSpan[] = [];
  const overlaps = (start: number, end: number) => accepted.some((span) => start < span.end && end > span.start);
  collectSpans(value, DETECTORS, accepted, overlaps);
  const identifiers = findIdentifierSpans(value).sort(
    (a, b) => (a.type === "us_passport" ? 0 : 1) - (b.type === "us_passport" ? 0 : 1) || b.confidence - a.confidence || a.start - b.start,
  );
  for (const found of identifiers) {
    if (!overlaps(found.start, found.end)) accepted.push({ start: found.start, end: found.end, category: found.category });
  }
  collectSpans(value, CONTACT_DETECTORS, accepted, overlaps);
  for (const found of findSpelledNumberValues(value)) {
    if (!overlaps(found.start, found.end)) {
      accepted.push({ start: found.start, end: found.end, category: SPELLED_CATEGORY[found.entityType], obfuscated: true });
    }
  }
  const policyDetectors: Detector[] = [];
  for (const raw of policyPatterns) {
    const compiled = compilePolicyPattern(raw);
    if (compiled) policyDetectors.push({ category: "CUSTOM", pattern: compiled });
  }
  collectSpans(value, policyDetectors, accepted, overlaps);
  return accepted.sort((a, b) => a.start - b.start);
}

function collectSpans(
  value: string,
  detectors: Detector[],
  accepted: SensitiveSpan[],
  overlaps: (start: number, end: number) => boolean,
): void {
  for (const detector of detectors) {
    const pattern = new RegExp(detector.pattern.source, detector.pattern.flags.includes("g") ? detector.pattern.flags : `${detector.pattern.flags}g`);
    let match: RegExpExecArray | null;
    let guard = 0;
    while ((match = pattern.exec(value)) && guard < 2000) {
      guard += 1;
      if (match[0].length === 0) {
        pattern.lastIndex += 1;
        continue;
      }
      let start = match.index;
      let matched = match[0];
      if (detector.group && match[detector.group]) {
        matched = match[detector.group];
        start = match.index + match[0].lastIndexOf(matched);
      }
      const trimmed = matched.replace(/\s+$/, "");
      const end = start + trimmed.length;
      if (detector.validate && !detector.validate(trimmed)) continue;
      if (overlaps(start, end)) continue;
      accepted.push({ start, end, category: detector.category });
    }
  }
}

/** The text with each span replaced by a typed placeholder; the same value gets the same placeholder. */
export function redactText(text: string, spans: SensitiveSpan[]): RedactionResult {
  const value = String(text || "");
  const counters: Partial<Record<RedactionCategory, number>> = {};
  const assigned = new Map<string, string>();
  const placeholders: string[] = [];
  let out = "";
  let cursor = 0;
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    if (span.start < cursor) continue;
    const original = value.slice(span.start, span.end);
    const key = `${span.category}\u0000${original}`;
    let placeholder = assigned.get(key);
    if (!placeholder) {
      counters[span.category] = (counters[span.category] || 0) + 1;
      placeholder = `[${span.category}-${counters[span.category]}]`;
      assigned.set(key, placeholder);
      placeholders.push(placeholder);
    }
    out += value.slice(cursor, span.start) + placeholder;
    cursor = span.end;
  }
  out += value.slice(cursor);
  return {
    text: out,
    counts: counters,
    spanCount: spans.length,
    categories: Object.keys(counters) as RedactionCategory[],
    placeholders,
  };
}

/** "2 email addresses, 1 card number" for the notice shown to the person. */
export function describeRedaction(counts: Partial<Record<RedactionCategory, number>>): string {
  const parts = Object.entries(counts)
    .filter(([, count]) => Number(count) > 0)
    .map(([category, count]) => {
      const label = CATEGORY_LABELS[category as RedactionCategory] || category.toLowerCase();
      return `${count} ${label}${Number(count) === 1 ? "" : "s"}`;
    });
  return parts.join(", ");
}

/** Server entity types that no local category covers (the server found them; we cannot place them in the text). */
export function uncoveredServerEntityTypes(serverEntityTypes: string[], localCategories: RedactionCategory[]): string[] {
  const covered = new Set(localCategories.flatMap((category) => SERVER_ENTITY_TYPES_BY_CATEGORY[category] || []));
  return Array.from(new Set(serverEntityTypes.map((item) => String(item || "").toLowerCase()).filter(Boolean)))
    .filter((item) => !covered.has(item));
}

function normalizeWhitespace(value: string): string {
  return String(value || "").replace(/\s+/g, " ").trim();
}

function readFieldText(field: HTMLElement): string {
  if (field instanceof HTMLTextAreaElement || field instanceof HTMLInputElement) return String(field.value || "");
  return String(field.innerText ?? field.textContent ?? "");
}

function setNativeValue(field: HTMLTextAreaElement | HTMLInputElement, value: string): void {
  // React and similar frameworks track the value on the prototype setter: set it there so they see the change.
  const proto = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  if (setter) setter.call(field, value);
  else field.value = value;
  field.dispatchEvent(new Event("input", { bubbles: true }));
  field.dispatchEvent(new Event("change", { bubbles: true }));
}

export type FieldRewriteOutcome = { ok: true } | { ok: false; reason: "no_field" | "editor_rejected_rewrite" | "values_still_present" };

/**
 * Replace the prompt field's text with the redacted text, then read it back. Rich editors (ProseMirror, Lexical,
 * Quill) own their document model: if the read-back does not show the redacted text, or any original sensitive value
 * is still there, the caller must not send (it blocks instead), as the editor may submit its own copy.
 */
export function rewritePromptField(
  field: HTMLElement | null,
  redactedText: string,
  originalValues: string[],
): FieldRewriteOutcome {
  if (!field || !field.isConnected) return { ok: false, reason: "no_field" };
  if (field instanceof HTMLTextAreaElement || field instanceof HTMLInputElement) {
    setNativeValue(field, redactedText);
  } else if (field.isContentEditable) {
    field.focus();
    let applied = false;
    try {
      const selection = window.getSelection?.();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(field);
        selection.removeAllRanges();
        selection.addRange(range);
        // execCommand goes through the editor's own input handling (beforeinput), so its model follows.
        applied = typeof document.execCommand === "function" && document.execCommand("insertText", false, redactedText);
      }
    } catch {
      applied = false;
    }
    if (!applied && !field.closest(".ProseMirror, [data-lexical-editor], .ql-editor")) {
      // A plain contenteditable has no separate model: its DOM is what is sent.
      field.textContent = redactedText;
      field.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertReplacementText" }));
    }
  } else {
    return { ok: false, reason: "no_field" };
  }
  const readBack = readFieldText(field);
  if (originalValues.some((item) => item && readBack.includes(item))) {
    return { ok: false, reason: "values_still_present" };
  }
  if (normalizeWhitespace(readBack) !== normalizeWhitespace(redactedText)) {
    return { ok: false, reason: "editor_rejected_rewrite" };
  }
  return { ok: true };
}

/** The original values of the spans (kept in memory only, to verify the rewrite). */
export function spanValues(text: string, spans: SensitiveSpan[]): string[] {
  return spans.map((span) => String(text || "").slice(span.start, span.end)).filter(Boolean);
}

export type BrowserRedactionPolicy = {
  enabled: boolean;
  /** Domains the redact rules apply to; empty means every AI destination. */
  domains: string[];
};

/**
 * Redaction rewrites what the person typed: in Mask (always, on every AI destination) and in Block (where a redact rule
 * says so). Monitor never changes input. The old two-value mode is accepted: enforce is Block, discovery is Monitor.
 */
export function redactionAppliesTo(
  policy: BrowserRedactionPolicy | undefined | null,
  domain: string,
  mode: string = "block",
): boolean {
  const normalized = String(mode || "").toLowerCase();
  if (normalized === "mask") return true;
  if (normalized !== "block" && normalized !== "enforce") return false;
  if (!policy?.enabled) return false;
  if (!policy.domains?.length) return true;
  const host = String(domain || "").replace(/^www\./, "").toLowerCase();
  return policy.domains.some((item) => {
    const expected = String(item || "").replace(/^www\./, "").toLowerCase();
    return expected && (host === expected || host.endsWith(`.${expected}`));
  });
}
