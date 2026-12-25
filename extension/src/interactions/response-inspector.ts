// AI replies on the page: once an assistant message has finished rendering (its text unchanged for a moment, so a
// streamed answer is read when the stream ends), the local detectors look for cards, SSNs, national, health and bank
// identifiers, IBANs and secrets in it. Found values are masked in the displayed reply ([CARD-1]) with a small Hawk AI notice, and the caller
// is told the kinds and counts only: the reply text, and the values, never leave the page.
//
// Masking only rewrites the text of the site's own text nodes (nodeValue): no node of the site is removed or moved,
// so the framework that renders the reply (React, Angular) keeps a consistent tree. The notice is one element appended
// at the end of the message.

import { GENERIC_AI_APP_PROFILE } from "../app-profiles";
import { describeRedaction, findSensitiveSpans, type RedactionCategory, type SensitiveSpan } from "../redaction";

/** The kinds of values a reply is checked for (no emails or phone numbers: replies quote those legitimately). */
export const RESPONSE_CATEGORIES: ReadonlySet<RedactionCategory> = new Set<RedactionCategory>([
  "CARD",
  "SSN",
  "EMIRATES_ID",
  "NATIONAL_ID",
  "HEALTH_ID",
  "BANK_ROUTING",
  "IBAN",
  "SECRET",
  "PRIVATE_KEY",
]);

/**
 * Containers of one assistant answer on the common AI apps, used when the site adapter gives none: the built-in generic
 * profile of the site catalogue (catalogue/site-profiles.default.json; the synced catalogue may replace it).
 */
export const GENERIC_ASSISTANT_MESSAGE_SELECTORS = [...GENERIC_AI_APP_PROFILE.assistant_message_selectors];
/** Present on or in a reply while it is still being written (Claude's data-is-streaming), from the same profile. */
export const GENERIC_STREAMING_SELECTORS = [...GENERIC_AI_APP_PROFILE.streaming_selectors];

/** The attributes whose change can end a streaming marker ("[data-is-streaming='true']" -> data-is-streaming). */
export function streamingAttributes(selectors: string[]): string[] {
  const names = new Set<string>();
  for (const selector of selectors) {
    for (const match of selector.matchAll(/\[\s*([A-Za-z_][A-Za-z0-9_:-]*)/g)) names.add(match[1].toLowerCase());
    if (/\.[A-Za-z_-]/.test(selector.replace(/\[[^\]]*\]/g, ""))) names.add("class");
  }
  return Array.from(names);
}

export const DEFAULT_RESPONSE_SETTLE_MS = 1500;
/** After a site's streaming marker clears, the reply is read this soon (it has stopped changing). */
export const STREAM_END_SETTLE_MS = 200;
/** Hold-back: the longest a reply that is still being written stays hidden before it is checked as it stands. */
export const DEFAULT_MAX_HOLD_MS = 120_000;
export const RESPONSE_NOTICE_ATTRIBUTE = "data-hawk-ai-response-notice";
/** On a reply Hawk AI holds back: "checking" (hidden until checked), "blocked" (Block mode) or "unchecked" (check failed). */
export const HOLD_ATTRIBUTE = "data-hawk-ai-hold";
export const HOLD_COVER_ATTRIBUTE = "data-hawk-ai-hold-cover";
const OWN_UI_SELECTOR = `[id^='ai-control-plane-'], [${RESPONSE_NOTICE_ATTRIBUTE}], [${HOLD_COVER_ATTRIBUTE}]`;
// Detection runs over windows of the reply, so no detector's match cap (redaction.ts) can be used up by decoys
// placed before a real value; the overlap is longer than any one value.
const DETECTION_WINDOW = 4000;
const DETECTION_OVERLAP = 400;

export const HOLD_CHECKING_TEXT = "Hawk AI is checking this reply before it is shown…";
export const HOLD_UNCHECKED_TEXT =
  "Hawk AI could not check this reply, so it stays hidden. Ask again, or contact your IT team if this keeps happening.";

export type ResponseFinding = {
  /** Stable per message: one report per message (again only if new values appear in it later). */
  messageKey: string;
  /** Distinct new values found, per category. */
  counts: Partial<Record<RedactionCategory, number>>;
  categories: RedactionCategory[];
  /** Values spelled out in words or split up by filler. */
  obfuscatedCount: number;
  /** True when the values were masked on the page (enforce mode). */
  masked: boolean;
  textLength: number;
  /** Blocked keywords of the policy found in the reply (distinct, counts only). */
  keywordCount?: number;
  /** Block mode with hold-back: the whole reply stays hidden. */
  blocked?: boolean;
  /** Hold-back: the reply was hidden until checked, for this long (ms). */
  heldMs?: number;
  /** Hold-back: the check failed, so the reply stays hidden (fail closed). */
  checkFailed?: boolean;
};

export type HoldBackOptions = {
  /** Longest a reply stays hidden while it is still being written; it is then checked as it stands. */
  maxHoldMs?: number;
  /** Block mode: a reply with a finding stays hidden (its values are also masked in the page). Mask mode: masked, shown. */
  block: boolean;
};

export type ResponseInspectorOptions = {
  /** Assistant message containers for this site (from its adapter). */
  selectors?: string[];
  /**
   * Broader containers, used only for a node in none of the selectors' containers (a site whose profile names none):
   * the output guard's reply containers. Never a container the person types in.
   */
  fallbackSelectors?: string[];
  /** Streaming markers for this site (the generic set when empty): a reply holding one is read once it is gone. */
  streamingSelectors?: string[];
  /** Mask the values in the displayed reply (enforce mode); otherwise only report them. */
  mask: boolean;
  onFinding: (finding: ResponseFinding) => void | Promise<void>;
  settleMs?: number;
  root?: ParentNode & Node;
  /**
   * Hold-back (Mask and Block mode): a reply is hidden from the moment it starts to appear until it has been checked,
   * so the person never sees a value or term the policy does not allow. Without it, replies are checked once they
   * have finished and masked in place.
   */
  hold?: HoldBackOptions | null;
  /** Blocked keywords of the policy, also looked for in replies (lower case). */
  keywords?: string[];
  /** Clock, for tests. */
  now?: () => number;
};

function elementOf(node: Node | null): Element | null {
  if (!node) return null;
  return node.nodeType === 1 ? (node as Element) : node.parentElement;
}

function safeClosest(element: Element, selector: string): Element | null {
  try {
    return element.closest(selector);
  } catch {
    return null;
  }
}

function safeQueryAll(root: ParentNode, selector: string): Element[] {
  try {
    return Array.from(root.querySelectorAll(selector));
  } catch {
    return [];
  }
}

/**
 * The outermost matching assistant container of a node (nested matches belong to the same message); failing that, the
 * outermost fallback container ("selector||fallback").
 */
function messageRootFor(node: Node | null, combined: string): Element | null {
  const [selector, fallback] = combined.split("||");
  const root = outermostFor(node, selector);
  if (root || !fallback) return root;
  const broad = outermostFor(node, fallback);
  // A broad container holding a precise reply container is not a reply itself: the precise one is.
  if (broad && safeQueryAll(broad, selector).length) return null;
  return broad;
}

function outermostFor(node: Node | null, selector: string): Element | null {
  const element = elementOf(node);
  if (!selector || !element || safeClosest(element, OWN_UI_SELECTOR)) return null;
  let root = safeClosest(element, selector);
  while (root?.parentElement) {
    const outer = safeClosest(root.parentElement, selector);
    if (!outer) break;
    root = outer;
  }
  // Never a container the person types in (a broad fallback selector could match the composer): it is not a reply.
  if (root && isEditableArea(root)) return null;
  return root;
}

const EDITABLE_SELECTOR = "textarea, input, select, [contenteditable=''], [contenteditable='true'], [contenteditable='plaintext-only']";

function isEditableArea(root: Element): boolean {
  try {
    if ((root as HTMLElement).isContentEditable || root.matches(EDITABLE_SELECTOR)) return true;
    return Boolean(root.querySelector(EDITABLE_SELECTOR));
  } catch {
    return false;
  }
}

type TextSlice = { node: Text; start: number; end: number };
/** An attribute of an element in a reply that the page shows (alt text, tooltip, link target, embedded document). */
type AttributeSlot = { element: Element; name: string; value: string };

/** Attributes whose value the page shows or hands on (alt text, tooltips, links, an embedded document's source). */
export const CHECKED_ATTRIBUTES = ["alt", "title", "aria-label", "aria-description", "placeholder", "href", "src", "srcdoc", "data"];
const MAX_ATTRIBUTE_LENGTH = 200_000;

function skipAttribute(name: string, value: string): boolean {
  if (!value.trim() || value.length > MAX_ATTRIBUTE_LENGTH) return true;
  // An embedded image's bytes are not text the page shows.
  return (name === "src" || name === "href" || name === "data") && /^\s*data:image\//i.test(value);
}

/**
 * The message's text (and the text of open shadow roots and readable embedded documents in it), with the offsets of
 * each text node in the concatenated text, skipping Hawk's own notice; and the shown attributes of its elements.
 */
function collectText(root: Element): { text: string; slices: TextSlice[]; attributes: AttributeSlot[] } {
  const slices: TextSlice[] = [];
  const attributes: AttributeSlot[] = [];
  let text = "";
  const visit = (scope: Node, depth: number): void => {
    if (depth > 8) return;
    const doc = (scope.ownerDocument || (scope as Document)) as Document;
    const walker = doc.createTreeWalker(scope, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, {
      acceptNode: (node) => {
        const element = node.nodeType === 1 ? (node as Element) : node.parentElement;
        if (!element) return NodeFilter.FILTER_REJECT;
        if (element.closest(`${OWN_UI_SELECTOR}, script, style, noscript, template`)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    // An element scope is itself read first (its own attributes), then everything under it.
    let current: Node | null = scope.nodeType === 1 ? scope : walker.nextNode();
    while (current) {
      if (current.nodeType === 3) {
        const value = (current as Text).nodeValue || "";
        slices.push({ node: current as Text, start: text.length, end: text.length + value.length });
        text += value;
      } else if (current.nodeType === 1) {
        const element = current as Element;
        for (const name of CHECKED_ATTRIBUTES) {
          const value = element.getAttribute(name);
          if (value !== null && !skipAttribute(name, value)) attributes.push({ element, name, value });
        }
        const shadow = (element as HTMLElement).shadowRoot;
        if (shadow) visit(shadow, depth + 1);
        if (element.localName === "iframe" || element.localName === "frame") {
          let inner: Document | null = null;
          try {
            inner = (element as HTMLIFrameElement).contentDocument;
          } catch {
            inner = null;
          }
          if (inner?.body) visit(inner.body, depth + 1);
        }
      }
      current = walker.nextNode();
    }
  };
  visit(root, 0);
  return { text, slices, attributes };
}

/** What a reply shows, as one string: its text and its shown attributes (a change to either is a new check). */
function contentSignature(content: { text: string; attributes: AttributeSlot[] }): string {
  if (!content.attributes.length) return content.text;
  return `${content.text}\u0001${content.attributes.map((slot) => `${slot.name}=${slot.value}`).join("\u0002")}`;
}

// Characters that render as nothing (zero-width spaces and joiners, word joiners, soft hyphens, bidi marks, the BOM,
// variation selectors, Unicode tag characters) and could be put between the digits of a value to hide it from the
// detectors. They are left out for detection; the spans found are mapped back to the page's text.
const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/;
// Dashes that read as a hyphen between digit groups (U+2011, the non-breaking hyphen, is what many models write).
const DASHES = /[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/;
// Between two digits these separate digit groups ("4111.1111.1111.1111", "4111·1111…"): read as a hyphen.
const DIGIT_DOTS = /[.\u00B7\u2027\u2219]/;
const ND = /\p{Nd}/u;
const ZS = /\p{Zs}/u;

function isInvisibleCodePoint(cp: number, char: string): boolean {
  if (cp >= 0xe0000 && cp <= 0xe007f) return true; // tag characters
  if (cp >= 0xe0100 && cp <= 0xe01ef) return true; // variation selectors supplement
  return cp <= 0xffff && INVISIBLE.test(char);
}

/** The ASCII digit of any decimal digit ("٤", "𝟒", "４" read as "4"), or null. */
export function digitOf(char: string): string | null {
  const cp = char.codePointAt(0) ?? 0;
  if (cp >= 0x30 && cp <= 0x39) return char;
  if (!ND.test(char)) return null;
  // Decimal digits come in runs of ten (or 5 x 10 for the mathematical digits) that start at zero.
  let zero = cp;
  while (zero > cp - 60 && ND.test(String.fromCodePoint(zero - 1))) zero -= 1;
  return String((cp - zero) % 10);
}

export type NormalizedText = {
  text: string;
  /** For each code unit of text: where it starts in the original. map[text.length] is the original length. */
  map: number[];
  /** For each code unit of text: where the original character it came from ends. */
  ends: number[];
};

/**
 * The text as the detectors read it: invisible characters dropped, any decimal digit as ASCII, full-width forms as
 * ASCII, Unicode spaces and tabs as a space, Unicode dashes as "-", and (for detection) a dot between digits as "-".
 * One output code unit per kept character (two for a kept astral character), so spans map back to the page exactly.
 */
export function normalizeForDetection(text: string, options: { digitSeparators?: boolean } = {}): NormalizedText {
  const digitSeparators = options.digitSeparators !== false;
  let out = "";
  const map: number[] = [];
  const ends: number[] = [];
  const push = (value: string, start: number, end: number): void => {
    for (let unit = 0; unit < value.length; unit += 1) {
      map.push(start);
      ends.push(end);
    }
    out += value;
  };
  let index = 0;
  while (index < text.length) {
    const cp = text.codePointAt(index) ?? 0;
    const char = String.fromCodePoint(cp);
    const width = char.length;
    const next = index + width;
    if (isInvisibleCodePoint(cp, char)) {
      index = next;
      continue;
    }
    const digit = digitOf(char);
    if (digit !== null) push(digit, index, next);
    else if (char === "\t" || ZS.test(char)) push(" ", index, next);
    else if (DASHES.test(char)) push("-", index, next);
    else if (digitSeparators && DIGIT_DOTS.test(char) && /\d$/.test(out) && digitOf(String.fromCodePoint(text.codePointAt(next) ?? 0)) !== null) push("-", index, next);
    else if (cp >= 0xff01 && cp <= 0xff5e) push(String.fromCharCode(cp - 0xfee0), index, next);
    else push(char, index, next);
    index = next;
  }
  map.push(text.length);
  return { text: out, map, ends };
}

function detectWindowed(text: string): SensitiveSpan[] {
  const wanted = (span: SensitiveSpan) => RESPONSE_CATEGORIES.has(span.category);
  if (text.length <= DETECTION_WINDOW) return findSensitiveSpans(text).filter(wanted);
  // Windows are read in order and each window's spans are sorted and do not overlap, so a span of the next window that
  // starts before the end of what was already accepted is in the overlap (seen already): skipped in one pass.
  const accepted: SensitiveSpan[] = [];
  let acceptedEnd = 0;
  const step = DETECTION_WINDOW - DETECTION_OVERLAP;
  for (let offset = 0; offset < text.length; offset += step) {
    let windowEnd = acceptedEnd;
    for (const span of findSensitiveSpans(text.slice(offset, offset + DETECTION_WINDOW))) {
      if (!wanted(span)) continue;
      const start = span.start + offset;
      const end = span.end + offset;
      if (start < acceptedEnd) continue;
      accepted.push({ ...span, start, end });
      windowEnd = Math.max(windowEnd, end);
    }
    acceptedEnd = windowEnd;
    if (offset + DETECTION_WINDOW >= text.length) break;
  }
  return accepted;
}

/** Sensitive spans of a reply: the response categories only, with offsets in the reply's own text. */
export function findResponseSpans(text: string): SensitiveSpan[] {
  const normalized = normalizeForDetection(text);
  return detectWindowed(normalized.text).map((span) => ({
    ...span,
    start: normalized.map[span.start],
    // The end maps after the last character of the value (not after invisible characters that follow it).
    end: normalized.ends[span.end - 1],
  }));
}

/** Lower case, one code unit for one (so offsets still map), with runs of white space read as one space. */
function keywordForm(normalized: NormalizedText): NormalizedText {
  let out = "";
  const map: number[] = [];
  const ends: number[] = [];
  for (let unit = 0; unit < normalized.text.length; unit += 1) {
    const char = normalized.text[unit];
    if (/\s/.test(char)) {
      if (out.endsWith(" ")) {
        ends[ends.length - 1] = normalized.ends[unit];
        continue;
      }
      out += " ";
    } else {
      const lower = char.toLowerCase();
      // "İ" lower-cases to two code units: the first one stands for it, so the text keeps its length.
      out += lower.length === 1 ? lower : lower[0];
    }
    map.push(normalized.map[unit]);
    ends.push(normalized.ends[unit]);
  }
  map.push(normalized.map[normalized.text.length]);
  return { text: out, map, ends };
}

/** A policy keyword as it is looked for: the same normalisation as the reply's text, trimmed. */
function normalizeKeyword(keyword: string): string {
  return keywordForm(normalizeForDetection(String(keyword || ""), { digitSeparators: false })).text.trim();
}

/** Policy keywords in a reply: distinct keywords found and where (case-insensitive, invisible characters ignored). */
export function findKeywordSpans(text: string, keywords: string[]): { distinct: number; spans: Array<{ start: number; end: number }> } {
  const list = Array.from(new Set(keywords.map(normalizeKeyword).filter(Boolean)));
  if (!list.length) return { distinct: 0, spans: [] };
  const form = keywordForm(normalizeForDetection(text, { digitSeparators: false }));
  const lower = form.text;
  const spans: Array<{ start: number; end: number }> = [];
  let distinct = 0;
  for (const keyword of list) {
    let from = 0;
    let found = false;
    let guard = 0;
    while (guard < 10_000) {
      guard += 1;
      const at = lower.indexOf(keyword, from);
      if (at < 0) break;
      found = true;
      spans.push({ start: form.map[at], end: form.ends[at + keyword.length - 1] });
      from = at + keyword.length;
    }
    if (found) distinct += 1;
  }
  spans.sort((a, b) => a.start - b.start);
  const merged: Array<{ start: number; end: number }> = [];
  for (const span of spans) {
    const last = merged[merged.length - 1];
    if (last && span.start < last.end) last.end = Math.max(last.end, span.end);
    else merged.push({ ...span });
  }
  return { distinct, spans: merged };
}

/** A string with ranges replaced (used for attribute values). */
function replaceInString(value: string, ranges: Array<{ start: number; end: number; replacement: string }>): string {
  let out = value;
  for (const range of [...ranges].sort((a, b) => b.start - a.start)) {
    out = out.slice(0, range.start) + range.replacement + out.slice(range.end);
  }
  return out;
}

/** Replace character ranges of the reply's text nodes (each range in its first node, its other parts emptied). */
function replaceRanges(slices: TextSlice[], ranges: Array<{ start: number; end: number; replacement: string }>): void {
  const edits = new Map<Text, Array<{ from: number; to: number; replacement: string }>>();
  for (const range of ranges) {
    let first = true;
    for (const slice of slices) {
      if (slice.end <= range.start || slice.start >= range.end) continue;
      const from = Math.max(range.start, slice.start) - slice.start;
      const to = Math.min(range.end, slice.end) - slice.start;
      const list = edits.get(slice.node) || [];
      list.push({ from, to, replacement: first ? range.replacement : "" });
      edits.set(slice.node, list);
      first = false;
    }
  }
  for (const [node, list] of edits) {
    let value = node.nodeValue || "";
    for (const edit of list.sort((a, b) => b.from - a.from)) {
      value = value.slice(0, edit.from) + edit.replacement + value.slice(edit.to);
    }
    node.nodeValue = value;
  }
}

/**
 * Replace each span in the text nodes with its placeholder (the same value gets the same placeholder). A span that
 * crosses nodes ("<b>4111</b> 1111 ...") gets the placeholder in its first node and its other parts emptied.
 */
function maskSpans(text: string, slices: TextSlice[], spans: SensitiveSpan[]): void {
  const counters: Partial<Record<RedactionCategory, number>> = {};
  const assigned = new Map<string, string>();
  const ranges: Array<{ start: number; end: number; replacement: string }> = [];
  for (const span of spans) {
    const key = `${span.category}\u0000${text.slice(span.start, span.end)}`;
    let placeholder = assigned.get(key);
    if (!placeholder) {
      counters[span.category] = (counters[span.category] || 0) + 1;
      placeholder = `[${span.category}-${counters[span.category]}]`;
      assigned.set(key, placeholder);
    }
    ranges.push({ start: span.start, end: span.end, replacement: placeholder });
  }
  replaceRanges(slices, ranges);
}

function countDistinct(text: string, spans: SensitiveSpan[]): Partial<Record<RedactionCategory, number>> {
  const seen = new Map<RedactionCategory, Set<string>>();
  for (const span of spans) {
    const set = seen.get(span.category) || new Set<string>();
    set.add(text.slice(span.start, span.end));
    seen.set(span.category, set);
  }
  const out: Partial<Record<RedactionCategory, number>> = {};
  for (const [category, set] of seen) out[category] = set.size;
  return out;
}

function countSeen(seen: Set<string>): Partial<Record<RedactionCategory, number>> {
  const out: Partial<Record<RedactionCategory, number>> = {};
  for (const key of seen) {
    const category = key.split("\u0000", 1)[0] as RedactionCategory;
    out[category] = (out[category] || 0) + 1;
  }
  return out;
}

/** The notice under a masked reply. It has nothing to reveal: the values are gone from the page. */
function upsertNotice(root: Element, counts: Partial<Record<RedactionCategory, number>>, termsOnly = false): void {
  const doc = root.ownerDocument;
  let notice = Array.from(root.children).find((child) => child.hasAttribute(RESPONSE_NOTICE_ATTRIBUTE)) as HTMLElement | undefined;
  if (!notice) {
    notice = doc.createElement("div");
    notice.setAttribute(RESPONSE_NOTICE_ATTRIBUTE, "true");
    notice.setAttribute("role", "note");
    notice.setAttribute("contenteditable", "false");
    notice.style.cssText = [
      "margin:8px 0 0",
      "padding:6px 10px",
      "border-radius:6px",
      "border:1px solid rgba(217,119,6,0.45)",
      "background:rgba(217,119,6,0.08)",
      "font:12px/1.4 system-ui,-apple-system,Segoe UI,sans-serif",
      "color:inherit",
      "user-select:none",
    ].join(";");
    root.appendChild(notice);
  }
  notice.textContent = termsOnly
    ? "Hawk AI masked terms in this reply that your organisation's policy does not allow to be shown."
    : `Hawk AI masked sensitive data in this reply (${describeRedaction(counts)}). Your organisation's policy does not allow it to be shown.`;
}

type HoldState = {
  since: number;
  cover: HTMLElement;
  saved: Array<[string, string, string]>;
  /** checking | blocked | unchecked */
  mode: string;
  /** A reply whose text ends in what looks like the start of a value got one more settle period before release. */
  tailGrace?: boolean;
};

// While a reply is held it is collapsed and transparent: opacity applies to everything inside and cannot be undone by a
// child (unlike visibility), contain: paint and overflow clip children that are positioned, and the reply takes no
// room. It is also not selectable, and hidden from assistive technology. The status is shown just before it, as a
// sibling, so nothing of the reply can be drawn over it. The same rule is in a style sheet keyed on the hold attribute,
// so a page that rewrites the reply's style attribute does not show it; the inline styles are put back as well.
const HOLD_STYLES: Array<[string, string]> = [
  ["visibility", "hidden"],
  ["opacity", "0"],
  ["max-height", "0px"],
  ["overflow", "hidden"],
  ["contain", "paint"],
  ["user-select", "none"],
];
export const HOLD_STYLE_SHEET_ATTRIBUTE = "data-hawk-ai-hold-style";
export const ACTION_HIDDEN_ATTRIBUTE = "data-hawk-ai-actions-hidden";
const HOLD_STYLE_SHEET = `[${HOLD_ATTRIBUTE}]{${HOLD_STYLES.map(([name, value]) => `${name}:${value} !important`).join(";")}}`
  + `[${ACTION_HIDDEN_ATTRIBUTE}]{display:none !important}`;

function ensureHoldStyleSheet(doc: Document): void {
  try {
    if (doc.querySelector(`style[${HOLD_STYLE_SHEET_ATTRIBUTE}]`)) return;
    const style = doc.createElement("style");
    style.setAttribute(HOLD_STYLE_SHEET_ATTRIBUTE, "true");
    style.textContent = HOLD_STYLE_SHEET;
    (doc.head || doc.documentElement).appendChild(style);
  } catch {
    // The inline styles still hold the reply.
  }
}

function createCover(doc: Document, text: string): HTMLElement {
  const cover = doc.createElement("div");
  cover.setAttribute(HOLD_COVER_ATTRIBUTE, "true");
  cover.setAttribute("role", "status");
  cover.setAttribute("contenteditable", "false");
  cover.style.cssText = [
    "visibility:visible !important",
    "display:flex !important",
    "align-items:center",
    "box-sizing:border-box",
    "min-height:2.75em",
    "margin:0 0 4px",
    "padding:0 10px",
    "border-radius:6px",
    "border:1px dashed rgba(100,116,139,0.55)",
    "background:rgba(100,116,139,0.08)",
    "font:12px/1.4 system-ui,-apple-system,Segoe UI,sans-serif",
    "color:inherit",
    "user-select:none",
    "overflow:hidden",
  ].join(";");
  cover.textContent = text;
  return cover;
}

/** The text ends in what may be the first part of a value still being written (digits, a long token, a key header). */
export function looksLikePartialValue(text: string): boolean {
  const tail = normalizeForDetection(text.slice(-200)).text.replace(/\s+$/, "");
  if (/-----BEGIN [A-Z ]*$/.test(tail) || /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*$/.test(tail) && !/-----END/.test(tail)) return true;
  const digits = /(?:\d[ -]?){4,}$/.exec(tail);
  if (digits && digits[0].replace(/\D/g, "").length < 19) {
    // A whole value already at the end (a complete card number) is not waited for: it is masked or blocked now.
    const found = findResponseSpans(tail);
    return !found.some((span) => span.end >= tail.length);
  }
  return /[A-Za-z0-9_\-+/=]{12,}$/.test(tail) && /\d/.test(tail.slice(-24));
}

// Buttons next to a reply that hand its original text on (the site's copy, share, read-aloud and export actions).
const ACTION_LABEL = /\b(copy|share|read aloud|speak|listen|export|download|send to|more actions)\b/i;

/** Block mode: the site's own actions on the reply (copy, share, read aloud) are hidden too. */
function hideReplyActions(root: Element, selector: string): void {
  let scope: Element | null = root.parentElement;
  for (let level = 0; scope && level < 5; level += 1, scope = scope.parentElement) {
    if (scope === root.ownerDocument.body) return;
    // Only within this reply's own turn: a scope holding another reply would hide that reply's actions as well.
    let replies = 0;
    for (const other of safeQueryAll(scope, selector)) {
      if (!root.contains(other) && !other.contains(root)) replies += 1;
    }
    if (replies > 0) return;
    const buttons = safeQueryAll(scope, "button, [role='button'], a[download]").filter((button) => {
      if (root.contains(button) || button.closest(OWN_UI_SELECTOR)) return false;
      const label = [
        button.getAttribute("aria-label"),
        button.getAttribute("title"),
        button.getAttribute("data-testid"),
        (button.textContent || "").slice(0, 40),
      ].filter(Boolean).join(" ").replace(/[-_]/g, " ");
      return ACTION_LABEL.test(label);
    });
    if (buttons.length) {
      for (const button of buttons) button.setAttribute(ACTION_HIDDEN_ATTRIBUTE, "true");
      return;
    }
  }
}

export type ResponseInspection = (() => void) & {
  /**
   * Text being copied from the page (the site's copy button, a selection): if it holds a value or term of a reply that
   * was masked or blocked, the text to copy instead (masked, or a notice for a blocked reply); otherwise null.
   */
  sanitizeCopiedText: (text: string) => string | null;
};

const BLOCKED_COPY_TEXT = "[Hawk AI blocked this reply: your organisation's policy does not allow it to be shown.]";
const MAX_PROTECTED_VALUES = 500;

/** A value compared loosely (the copied text may lose spaces, dashes or invisible characters). */
function compact(value: string): string {
  return normalizeForDetection(value).text.replace(/[\s-]+/g, "").toLowerCase();
}

/** Inspect assistant replies as they finish rendering. Returns a function that stops the inspection. */
export function installResponseInspector(options: ResponseInspectorOptions): ResponseInspection {
  const selectors = options.selectors?.length ? options.selectors : GENERIC_ASSISTANT_MESSAGE_SELECTORS;
  const fallbackSelectors = (options.fallbackSelectors || []).filter((item) => !selectors.includes(item));
  // "selectors||fallback": messageRootFor tries the reply containers first, then the broader fallback.
  const selector = fallbackSelectors.length ? `${selectors.join(", ")}||${fallbackSelectors.join(", ")}` : selectors.join(", ");
  const anyReply = [...selectors, ...fallbackSelectors].join(", ");
  const streamingList = options.streamingSelectors?.length ? options.streamingSelectors : GENERIC_STREAMING_SELECTORS;
  const streaming = streamingList.join(", ");
  const isStreaming = (root: Element): boolean => {
    if (!streaming) return false;
    try {
      return Boolean(root.closest(streaming) || root.querySelector(streaming));
    } catch {
      return false;
    }
  };
  // The attributes that can end a streaming marker, those that make an element a reply (a container that gets
  // data-message-author-role or its class after its text is in is held as soon as it appears), the shown attributes
  // of a reply's elements, and the hold's own attribute and style (put back if the page removes them).
  const streamingNames = streamingAttributes(streamingList);
  const selectorNames = streamingAttributes([...selectors, ...fallbackSelectors]);
  const attributeFilter = Array.from(new Set([...streamingNames, ...selectorNames, ...CHECKED_ATTRIBUTES, "style", HOLD_ATTRIBUTE]));
  const settleMs = Math.max(50, Number(options.settleMs ?? DEFAULT_RESPONSE_SETTLE_MS));
  const holdBack = options.hold || null;
  const maxHoldMs = Math.max(1000, Number(holdBack?.maxHoldMs ?? DEFAULT_MAX_HOLD_MS));
  const keywords = (options.keywords || []).map((item) => String(item || "").trim().toLowerCase()).filter(Boolean);
  const now = options.now || (() => Date.now());
  const observeRoot = options.root || document.body;
  const timers = new Map<Element, number>();
  const lastText = new WeakMap<Element, string>();
  const seenValues = new WeakMap<Element, Set<string>>();
  const seenKeywords = new WeakMap<Element, number>();
  const keys = new WeakMap<Element, string>();
  const held = new Map<Element, HoldState>();
  const blocked = new WeakSet<Element>();
  const sawStreaming = new WeakSet<Element>();
  // Values and terms of replies that were masked or blocked (in memory, on this page only), for copies of them.
  const protectedValues: Array<{ value: string; blocked: boolean }> = [];
  let protectedKeywords: "none" | "masked" | "blocked" = "none";
  let nextKey = 1;
  let stopped = false;
  if (holdBack) ensureHoldStyleSheet((observeRoot.ownerDocument || document) as Document);

  const keyFor = (root: Element): string => {
    let key = keys.get(root);
    if (!key) {
      key = root.getAttribute("data-message-id") || `response-${nextKey++}`;
      keys.set(root, key);
    }
    return key;
  };

  const protect = (values: string[], isBlocked: boolean): void => {
    for (const value of values) {
      const key = compact(value);
      if (key.length < 4 || protectedValues.some((item) => item.value === key && item.blocked === isBlocked)) continue;
      protectedValues.push({ value: key, blocked: isBlocked });
      if (protectedValues.length > MAX_PROTECTED_VALUES) protectedValues.shift();
    }
  };

  const setCover = (root: Element, text: string): void => {
    const state = held.get(root);
    if (state && state.cover.textContent !== text) state.cover.textContent = text;
  };

  /** Put the hold back if the page took any of it away (its style attribute rewritten, the attribute or status removed). */
  const enforceHold = (root: Element): void => {
    const state = held.get(root);
    if (!state) return;
    const element = root as HTMLElement;
    try {
      if (root.getAttribute(HOLD_ATTRIBUTE) !== state.mode) root.setAttribute(HOLD_ATTRIBUTE, state.mode);
      for (const [name, value] of HOLD_STYLES) {
        if (element.style.getPropertyValue(name) !== value || element.style.getPropertyPriority(name) !== "important") {
          element.style.setProperty(name, value, "important");
        }
      }
      if (!state.cover.isConnected && root.parentNode) root.parentNode.insertBefore(state.cover, root);
    } catch {
      // The style sheet rule still holds it.
    }
  };

  /** Hide a reply until it has been checked. Runs in the mutation callback, before the page is painted again. */
  const hold = (root: Element): void => {
    if (!holdBack || held.has(root)) return;
    const element = root as HTMLElement;
    if (!element.style) return;
    const doc = root.ownerDocument;
    const saved: Array<[string, string, string]> = HOLD_STYLES.map(([name]) => [
      name,
      element.style.getPropertyValue(name),
      element.style.getPropertyPriority(name),
    ]);
    const state: HoldState = { since: now(), cover: createCover(doc, HOLD_CHECKING_TEXT), saved, mode: "checking" };
    // The state first, so whatever fails below leaves a reply that is either held and tracked or shown and checked.
    held.set(root, state);
    try {
      root.setAttribute(HOLD_ATTRIBUTE, "checking");
      root.setAttribute("aria-busy", "true");
      for (const [name, value] of HOLD_STYLES) element.style.setProperty(name, value, "important");
      if (root.parentNode) root.parentNode.insertBefore(state.cover, root);
    } catch {
      // Could not hide it: undo what was done; it is still checked when it settles and masked in place.
      held.delete(root);
      try {
        state.cover.remove();
        root.removeAttribute(HOLD_ATTRIBUTE);
        root.removeAttribute("aria-busy");
        for (const [name, value, priority] of saved) {
          if (value) element.style.setProperty(name, value, priority);
          else element.style.removeProperty(name);
        }
      } catch {
        // Nothing more can be done.
      }
    }
  };

  const release = (root: Element): void => {
    const state = held.get(root);
    if (!state) return;
    held.delete(root);
    const element = root as HTMLElement;
    try {
      for (const [name, value, priority] of state.saved) {
        if (value) element.style.setProperty(name, value, priority);
        else element.style.removeProperty(name);
      }
      state.cover.remove();
      root.removeAttribute(HOLD_ATTRIBUTE);
      root.removeAttribute("aria-busy");
    } catch {
      // The page must keep working whatever happens here.
    }
  };

  const setMode = (root: Element, mode: string): void => {
    const state = held.get(root);
    if (state) state.mode = mode;
    root.setAttribute(HOLD_ATTRIBUTE, mode);
  };

  /** Held replies whose element the site removed: their status goes too (a new element is held on its own). */
  const sweep = (): void => {
    for (const [root, state] of Array.from(held.entries())) {
      if (root.isConnected) continue;
      state.cover.remove();
      held.delete(root);
      const timer = timers.get(root);
      if (timer !== undefined) window.clearTimeout(timer);
      timers.delete(root);
    }
  };

  const report = (finding: ResponseFinding): void => {
    void Promise.resolve(options.onFinding(finding)).catch(() => undefined);
  };

  const failClosed = (root: Element): void => {
    if (!held.has(root)) return;
    setMode(root, "unchecked");
    root.removeAttribute("aria-busy");
    setCover(root, HOLD_UNCHECKED_TEXT);
    report({
      messageKey: keyFor(root),
      counts: {},
      categories: [],
      obfuscatedCount: 0,
      masked: false,
      textLength: 0,
      checkFailed: true,
      heldMs: Math.max(0, now() - (held.get(root)?.since ?? now())),
    });
  };

  const check = (root: Element): void => {
    enforceHold(root);
    const content = collectText(root);
    const { text, slices, attributes } = content;
    const signature = contentSignature(content);
    const heldSince = held.get(root)?.since;
    if (!text.trim() && !attributes.length) {
      lastText.set(root, signature);
      if (!blocked.has(root)) release(root);
      return;
    }
    if (lastText.get(root) === signature && !held.has(root)) return;
    const spans = findResponseSpans(text);
    const keywordHits = keywords.length ? findKeywordSpans(text, keywords) : { distinct: 0, spans: [] };
    // The shown attributes are checked one by one (a value in alt text, a tooltip or a link counts like one in the text).
    const attributeHits = attributes
      .map((slot) => ({
        slot,
        spans: findResponseSpans(slot.value),
        keywords: keywords.length ? findKeywordSpans(slot.value, keywords) : { distinct: 0, spans: [] },
      }))
      .filter((hit) => hit.spans.length || hit.keywords.distinct);
    const attributeKeywordDistinct = new Set<string>();
    for (const hit of attributeHits) {
      for (const span of hit.keywords.spans) attributeKeywordDistinct.add(normalizeKeyword(hit.slot.value.slice(span.start, span.end)));
    }
    if (!spans.length && !keywordHits.distinct && !attributeHits.length) {
      lastText.set(root, signature);
      if (!blocked.has(root)) release(root);
      return;
    }
    // Values already seen in this message (in memory, on this page only): a re-render that brings the same values
    // back is masked again but not reported again.
    const seen = seenValues.get(root) || new Set<string>();
    seenValues.set(root, seen);
    const allValues: Array<{ category: RedactionCategory; value: string; obfuscated?: boolean }> = [
      ...spans.map((span) => ({ category: span.category, value: text.slice(span.start, span.end), obfuscated: span.obfuscated })),
      ...attributeHits.flatMap((hit) => hit.spans.map((span) => ({
        category: span.category,
        value: hit.slot.value.slice(span.start, span.end),
        obfuscated: span.obfuscated,
      }))),
    ];
    const fresh = allValues.filter((item) => {
      const key = `${item.category}\u0000${item.value}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    const keywordDistinct = Math.max(keywordHits.distinct, attributeKeywordDistinct.size);
    const freshKeywords = Math.max(0, keywordDistinct - (seenKeywords.get(root) || 0));
    seenKeywords.set(root, Math.max(keywordDistinct, seenKeywords.get(root) || 0));
    const blocking = Boolean(holdBack?.block);
    if (options.mask || blocking) {
      try {
        protect(allValues.map((item) => item.value), blocking);
        if (keywordHits.distinct || attributeKeywordDistinct.size) {
          protectedKeywords = blocking ? "blocked" : protectedKeywords === "blocked" ? "blocked" : "masked";
        }
        // The values and terms leave the page in every case; in Block mode the whole reply also stays hidden.
        if (spans.length) maskSpans(text, slices, spans);
        if (keywordHits.spans.length) {
          const after = collectText(root);
          const again = findKeywordSpans(after.text, keywords);
          replaceRanges(after.slices, again.spans.map((range) => ({ ...range, replacement: "[BLOCKED-TERM]" })));
        }
        for (const hit of attributeHits) {
          if (blocking) {
            hit.slot.element.removeAttribute(hit.slot.name);
            continue;
          }
          const counters: Partial<Record<RedactionCategory, number>> = {};
          const ranges = [
            ...hit.spans.map((span) => {
              counters[span.category] = (counters[span.category] || 0) + 1;
              return { start: span.start, end: span.end, replacement: `[${span.category}-${counters[span.category]}]` };
            }),
            ...hit.keywords.spans.map((span) => ({ ...span, replacement: "[BLOCKED-TERM]" })),
          ].sort((a, b) => a.start - b.start)
            .filter((range, index, list) => index === 0 || range.start >= list[index - 1].end);
          hit.slot.element.setAttribute(hit.slot.name, replaceInString(hit.slot.value, ranges));
        }
        if (blocking) {
          blocked.add(root);
          if (!held.has(root)) hold(root);
          setMode(root, "blocked");
          enforceHold(root);
          root.removeAttribute("aria-busy");
          hideReplyActions(root, anyReply);
          const kinds = describeRedaction(countSeen(seen));
          const what = [kinds, (seenKeywords.get(root) || 0) ? "a term your organisation does not allow" : ""].filter(Boolean).join(" and ");
          setCover(root, `Hawk AI blocked this reply: it contained ${what}. Your organisation's policy does not allow it to be shown.`);
        } else if (spans.length || attributeHits.some((hit) => hit.spans.length)) {
          upsertNotice(root, countSeen(seen));
        } else {
          upsertNotice(root, {}, true);
        }
      } catch {
        if (holdBack) {
          failClosed(root);
          return;
        }
      }
      lastText.set(root, contentSignature(collectText(root)));
      if (!blocking) release(root);
    } else {
      lastText.set(root, signature);
    }
    if (!fresh.length && !freshKeywords) return;
    const counts: Partial<Record<RedactionCategory, number>> = {};
    for (const item of fresh) counts[item.category] = (counts[item.category] || 0) + 1;
    report({
      messageKey: keyFor(root),
      counts,
      categories: Object.keys(counts) as RedactionCategory[],
      obfuscatedCount: fresh.filter((item) => item.obfuscated).length,
      masked: options.mask || blocking,
      textLength: text.length,
      keywordCount: freshKeywords,
      ...(blocking ? { blocked: true } : {}),
      ...(heldSince !== undefined ? { heldMs: Math.max(0, now() - heldSince) } : {}),
    });
  };

  const evaluate = (root: Element): void => {
    timers.delete(root);
    if (stopped) return;
    if (!root.isConnected) {
      sweep();
      return;
    }
    const state = held.get(root);
    const heldFor = state ? now() - state.since : 0;
    // Still streaming (Claude marks its message while it writes): wait for the end, but a held reply is checked as it
    // stands once it has been hidden for the longest hold (it is held again if more text arrives).
    if (isStreaming(root)) {
      sawStreaming.add(root);
      if (!state || heldFor < maxHoldMs) {
        schedule(root);
        return;
      }
    }
    // A held reply that may have stopped in the middle of a value (a pause in the stream, or the longest hold reached)
    // gets one more settle period before it can be shown, so the first digits of a card are not shown on their own.
    if (state && !state.tailGrace && !blocked.has(root)) {
      let partial = false;
      try {
        partial = looksLikePartialValue(collectText(root).text);
      } catch {
        partial = false;
      }
      if (partial) {
        state.tailGrace = true;
        timers.set(root, window.setTimeout(() => evaluate(root), settleMs));
        return;
      }
    }
    try {
      check(root);
    } catch {
      // A held reply is never shown unchecked (fail closed); otherwise the page just keeps working.
      if (holdBack) failClosed(root);
    }
  };

  const schedule = (root: Element): void => {
    const pending = timers.get(root);
    if (pending !== undefined) window.clearTimeout(pending);
    let delay = sawStreaming.has(root) && !isStreaming(root) ? Math.min(settleMs, STREAM_END_SETTLE_MS) : settleMs;
    const state = held.get(root);
    if (state) delay = Math.min(delay, Math.max(0, maxHoldMs - (now() - state.since)));
    timers.set(root, window.setTimeout(() => evaluate(root), delay));
  };

  /** A reply seen changing: held again (if it was shown and its content is not what was checked) and checked later. */
  const touch = (root: Element): void => {
    if (holdBack && !held.has(root)) {
      let unchanged = false;
      try {
        unchanged = lastText.get(root) === contentSignature(collectText(root));
      } catch {
        // Cannot tell: hold it (fail closed); the check decides.
      }
      if (unchanged) return;
      hold(root);
    } else if (!holdBack && blocked.has(root)) {
      return;
    }
    const state = held.get(root);
    if (state) state.tailGrace = false;
    if (isStreaming(root)) sawStreaming.add(root);
    schedule(root);
  };

  const observer = new MutationObserver((mutations) => {
    const roots = new Set<Element>();
    let removed = false;
    for (const mutation of mutations) {
      if (mutation.type === "childList" && mutation.removedNodes.length) removed = true;
      if (mutation.type === "attributes") {
        const target = mutation.target as Element;
        const name = mutation.attributeName || "";
        // The hold's own attribute or the style of a held reply changed: put the hold back (nothing else to do).
        if (name === "style" || name === HOLD_ATTRIBUTE) {
          if (held.has(target)) enforceHold(target);
          continue;
        }
        const root = messageRootFor(target, selector);
        if (root) roots.add(root);
        // A streaming marker set or cleared on a wrapper around the reply (Claude's data-is-streaming).
        if (streamingNames.includes(name) && target.nodeType === 1) {
          for (const inner of safeQueryAll(target, anyReply)) {
            const innerRoot = messageRootFor(inner, selector);
            if (innerRoot) roots.add(innerRoot);
          }
        }
        continue;
      }
      const root = messageRootFor(mutation.target, selector);
      if (root) roots.add(root);
      for (const added of Array.from(mutation.addedNodes || [])) {
        const addedRoot = messageRootFor(added, selector);
        if (addedRoot) roots.add(addedRoot);
        if (added.nodeType === 1) {
          for (const inner of safeQueryAll(added as Element, anyReply)) {
            const innerRoot = messageRootFor(inner, selector);
            if (innerRoot) roots.add(innerRoot);
          }
        }
      }
    }
    if (removed && held.size) sweep();
    for (const root of roots) touch(root);
  });
  observer.observe(observeRoot, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter,
  });
  // Replies already on the page (a reopened conversation, or a reply rendered before the policy arrived).
  for (const element of safeQueryAll(observeRoot, anyReply)) {
    const root = messageRootFor(element, selector);
    if (root) touch(root);
  }

  const sanitizeCopiedText = (copied: string): string | null => {
    if (!copied || (!protectedValues.length && protectedKeywords === "none")) return null;
    const loose = compact(copied);
    const valueHit = protectedValues.filter((item) => loose.includes(item.value));
    const keywordHit = protectedKeywords !== "none" && keywords.length ? findKeywordSpans(copied, keywords) : { distinct: 0, spans: [] };
    if (!valueHit.length && !keywordHit.distinct) return null;
    if (valueHit.some((item) => item.blocked) || (keywordHit.distinct && protectedKeywords === "blocked")) return BLOCKED_COPY_TEXT;
    const spans = findResponseSpans(copied);
    const counters: Partial<Record<RedactionCategory, number>> = {};
    const ranges = [
      ...spans.map((span) => {
        counters[span.category] = (counters[span.category] || 0) + 1;
        return { start: span.start, end: span.end, replacement: `[${span.category}-${counters[span.category]}]` };
      }),
      ...keywordHit.spans.map((span) => ({ ...span, replacement: "[BLOCKED-TERM]" })),
    ].sort((a, b) => a.start - b.start)
      .filter((range, index, list) => index === 0 || range.start >= list[index - 1].end);
    const masked = replaceInString(copied, ranges);
    // A protected value the detectors no longer see in the copy (reformatted): nothing safe to copy.
    if (valueHit.some((item) => compact(masked).includes(item.value))) return BLOCKED_COPY_TEXT;
    return masked;
  };

  const stop = (() => {
    stopped = true;
    observer.disconnect();
    for (const timer of timers.values()) window.clearTimeout(timer);
    timers.clear();
    // Replies still being checked are shown again when the inspection stops (a policy change); blocked ones stay hidden.
    for (const root of Array.from(held.keys())) {
      if (!blocked.has(root)) release(root);
    }
  }) as ResponseInspection;
  stop.sanitizeCopiedText = sanitizeCopiedText;
  return stop;
}
