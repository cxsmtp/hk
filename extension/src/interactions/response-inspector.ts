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

/** The outermost matching assistant container of a node (nested matches belong to the same message). */
function messageRootFor(node: Node | null, selector: string): Element | null {
  const element = elementOf(node);
  if (!element || safeClosest(element, OWN_UI_SELECTOR)) return null;
  let root = safeClosest(element, selector);
  while (root?.parentElement) {
    const outer = safeClosest(root.parentElement, selector);
    if (!outer) break;
    root = outer;
  }
  return root;
}

type TextSlice = { node: Text; start: number; end: number };

/** The message's text nodes and their offsets in the concatenated text, skipping Hawk's own notice. */
function collectText(root: Element): { text: string; slices: TextSlice[] } {
  const slices: TextSlice[] = [];
  let text = "";
  const walker = root.ownerDocument.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode: (node) => {
      const parent = node.parentElement;
      if (!parent) return NodeFilter.FILTER_REJECT;
      if (parent.closest(`${OWN_UI_SELECTOR}, script, style, noscript`)) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  let current = walker.nextNode();
  while (current) {
    const value = (current as Text).nodeValue || "";
    slices.push({ node: current as Text, start: text.length, end: text.length + value.length });
    text += value;
    current = walker.nextNode();
  }
  return { text, slices };
}

// Characters that render as nothing (zero-width spaces and joiners, word joiners, soft hyphens, bidi marks, the BOM)
// and could be put between the digits of a value to hide it from the detectors. They are left out for detection; the
// spans found are mapped back to the page's text.
const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/;

/** The text as the detectors read it: invisible characters dropped, full-width digits and letters as ASCII. */
export function normalizeForDetection(text: string): { text: string; map: number[] } {
  let out = "";
  const map: number[] = [];
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (INVISIBLE.test(char)) continue;
    const code = char.charCodeAt(0);
    // Full-width forms (U+FF01..U+FF5E) are ASCII shifted by 0xFEE0: "４１１１" reads as "4111".
    out += code >= 0xff01 && code <= 0xff5e ? String.fromCharCode(code - 0xfee0) : char;
    map.push(index);
  }
  map.push(text.length);
  return { text: out, map };
}

function detectWindowed(text: string): SensitiveSpan[] {
  if (text.length <= DETECTION_WINDOW) return findSensitiveSpans(text);
  const accepted: SensitiveSpan[] = [];
  const step = DETECTION_WINDOW - DETECTION_OVERLAP;
  for (let offset = 0; offset < text.length; offset += step) {
    for (const span of findSensitiveSpans(text.slice(offset, offset + DETECTION_WINDOW))) {
      const start = span.start + offset;
      const end = span.end + offset;
      if (accepted.some((other) => start < other.end && end > other.start)) continue;
      accepted.push({ ...span, start, end });
    }
    if (offset + DETECTION_WINDOW >= text.length) break;
  }
  return accepted.sort((a, b) => a.start - b.start);
}

/** Sensitive spans of a reply: the response categories only, with offsets in the reply's own text. */
export function findResponseSpans(text: string): SensitiveSpan[] {
  const normalized = normalizeForDetection(text);
  return detectWindowed(normalized.text)
    .filter((span) => RESPONSE_CATEGORIES.has(span.category))
    .map((span) => ({
      ...span,
      start: normalized.map[span.start],
      // The end maps after the last character of the value (not after invisible characters that follow it).
      end: normalized.map[span.end - 1] + 1,
    }));
}

/** Policy keywords in a reply: distinct keywords found and where (case-insensitive, invisible characters ignored). */
export function findKeywordSpans(text: string, keywords: string[]): { distinct: number; spans: Array<{ start: number; end: number }> } {
  const list = Array.from(new Set(keywords.map((item) => String(item || "").trim().toLowerCase()).filter(Boolean)));
  if (!list.length) return { distinct: 0, spans: [] };
  const normalized = normalizeForDetection(text);
  const lower = normalized.text.toLowerCase();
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
      spans.push({ start: normalized.map[at], end: normalized.map[at + keyword.length - 1] + 1 });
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
};

// While a reply is held it is collapsed and transparent: opacity applies to everything inside and cannot be undone by a
// child (unlike visibility), contain: paint and overflow clip children that are positioned, and the reply takes no
// room. It is also not selectable, and hidden from assistive technology. The status is shown just before it, as a
// sibling, so nothing of the reply can be drawn over it.
const HOLD_STYLES: Array<[string, string]> = [
  ["visibility", "hidden"],
  ["opacity", "0"],
  ["max-height", "0px"],
  ["overflow", "hidden"],
  ["contain", "paint"],
  ["user-select", "none"],
];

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

/** Inspect assistant replies as they finish rendering. Returns a function that stops the inspection. */
export function installResponseInspector(options: ResponseInspectorOptions): () => void {
  const selectors = options.selectors?.length ? options.selectors : GENERIC_ASSISTANT_MESSAGE_SELECTORS;
  const selector = selectors.join(", ");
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
  // The attributes that can end a streaming marker, and those that make an element a reply (a container that gets
  // data-message-author-role after its text is in is held as soon as the attribute appears).
  const attributeFilter = Array.from(new Set([...streamingAttributes(streamingList), ...streamingAttributes(selectors)]))
    .filter((name) => name !== "class" || streamingAttributes(streamingList).includes("class"));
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
  let nextKey = 1;
  let stopped = false;

  const keyFor = (root: Element): string => {
    let key = keys.get(root);
    if (!key) {
      key = root.getAttribute("data-message-id") || `response-${nextKey++}`;
      keys.set(root, key);
    }
    return key;
  };

  const setCover = (root: Element, text: string): void => {
    const state = held.get(root);
    if (state && state.cover.textContent !== text) state.cover.textContent = text;
  };

  /** Hide a reply until it has been checked. Runs in the mutation callback, before the page is painted again. */
  const hold = (root: Element): void => {
    if (!holdBack || held.has(root)) return;
    const element = root as HTMLElement;
    if (!element.style) return;
    try {
      const saved: Array<[string, string, string]> = HOLD_STYLES.map(([name]) => [
        name,
        element.style.getPropertyValue(name),
        element.style.getPropertyPriority(name),
      ]);
      for (const [name, value] of HOLD_STYLES) element.style.setProperty(name, value, "important");
      const cover = createCover(root.ownerDocument, HOLD_CHECKING_TEXT);
      if (root.parentNode) root.parentNode.insertBefore(cover, root);
      root.setAttribute(HOLD_ATTRIBUTE, "checking");
      root.setAttribute("aria-busy", "true");
      held.set(root, { since: now(), cover, saved });
    } catch {
      // Could not hide it: it is still checked when it settles and masked in place.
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

  const report = (finding: ResponseFinding): void => {
    void Promise.resolve(options.onFinding(finding)).catch(() => undefined);
  };

  const failClosed = (root: Element): void => {
    if (!held.has(root)) return;
    root.setAttribute(HOLD_ATTRIBUTE, "unchecked");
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
    const { text, slices } = collectText(root);
    const heldSince = held.get(root)?.since;
    if (!text.trim()) {
      lastText.set(root, text);
      if (!blocked.has(root)) release(root);
      return;
    }
    if (lastText.get(root) === text && !held.has(root)) return;
    const spans = findResponseSpans(text);
    const keywordHits = keywords.length ? findKeywordSpans(text, keywords) : { distinct: 0, spans: [] };
    if (!spans.length && !keywordHits.distinct) {
      lastText.set(root, text);
      if (!blocked.has(root)) release(root);
      return;
    }
    // Values already seen in this message (in memory, on this page only): a re-render that brings the same values
    // back is masked again but not reported again.
    const seen = seenValues.get(root) || new Set<string>();
    seenValues.set(root, seen);
    const fresh = spans.filter((span) => {
      const key = `${span.category}\u0000${text.slice(span.start, span.end)}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    const freshKeywords = Math.max(0, keywordHits.distinct - (seenKeywords.get(root) || 0));
    seenKeywords.set(root, Math.max(keywordHits.distinct, seenKeywords.get(root) || 0));
    const blocking = Boolean(holdBack?.block);
    if (options.mask || blocking) {
      try {
        // The values leave the page in every case; in Block mode the whole reply also stays hidden.
        if (spans.length) maskSpans(text, slices, spans);
        if (keywordHits.spans.length && !blocking) {
          const after = collectText(root);
          const again = findKeywordSpans(after.text, keywords);
          replaceRanges(after.slices, again.spans.map((range) => ({ ...range, replacement: "[BLOCKED-TERM]" })));
        }
        if (blocking) {
          blocked.add(root);
          if (!held.has(root)) hold(root);
          root.setAttribute(HOLD_ATTRIBUTE, "blocked");
          root.removeAttribute("aria-busy");
          const kinds = describeRedaction(countSeen(seen));
          const what = [kinds, (seenKeywords.get(root) || 0) ? "a term your organisation does not allow" : ""].filter(Boolean).join(" and ");
          setCover(root, `Hawk AI blocked this reply: it contained ${what}. Your organisation's policy does not allow it to be shown.`);
        } else if (spans.length) {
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
      lastText.set(root, collectText(root).text);
      if (!blocking) release(root);
    } else {
      lastText.set(root, text);
    }
    if (!fresh.length && !freshKeywords) return;
    const counts = countDistinct(text, fresh);
    report({
      messageKey: keyFor(root),
      counts,
      categories: Object.keys(counts) as RedactionCategory[],
      obfuscatedCount: fresh.filter((span) => span.obfuscated).length,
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
      // The site replaced the reply's element: its status goes too (the new element is held on its own).
      held.get(root)?.cover.remove();
      held.delete(root);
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

  /** A reply seen changing: held again (if it was shown and its text is not what was checked) and checked later. */
  const touch = (root: Element): void => {
    if (holdBack && !held.has(root)) {
      let unchanged = false;
      try {
        unchanged = lastText.get(root) === collectText(root).text;
      } catch {
        // Cannot tell: hold it (fail closed); the check decides.
      }
      if (unchanged) return;
      hold(root);
    } else if (!holdBack && blocked.has(root)) {
      return;
    }
    if (isStreaming(root)) sawStreaming.add(root);
    schedule(root);
  };

  const observer = new MutationObserver((mutations) => {
    const roots = new Set<Element>();
    for (const mutation of mutations) {
      const root = messageRootFor(mutation.target, selector);
      if (root) roots.add(root);
      // A streaming marker set or cleared on a wrapper around the reply (Claude's data-is-streaming).
      if (mutation.type === "attributes" && mutation.target.nodeType === 1) {
        for (const inner of safeQueryAll(mutation.target as Element, selector)) {
          const innerRoot = messageRootFor(inner, selector);
          if (innerRoot) roots.add(innerRoot);
        }
      }
      for (const added of Array.from(mutation.addedNodes || [])) {
        const addedRoot = messageRootFor(added, selector);
        if (addedRoot) roots.add(addedRoot);
        if (added.nodeType === 1) {
          for (const inner of safeQueryAll(added as Element, selector)) {
            const innerRoot = messageRootFor(inner, selector);
            if (innerRoot) roots.add(innerRoot);
          }
        }
      }
    }
    for (const root of roots) touch(root);
  });
  observer.observe(observeRoot, {
    childList: true,
    subtree: true,
    characterData: true,
    ...(attributeFilter.length ? { attributes: true, attributeFilter } : {}),
  });
  // Replies already on the page (a reopened conversation).
  for (const element of safeQueryAll(observeRoot, selector)) {
    const root = messageRootFor(element, selector);
    if (root) touch(root);
  }

  return () => {
    stopped = true;
    observer.disconnect();
    for (const timer of timers.values()) window.clearTimeout(timer);
    timers.clear();
    // Replies still being checked are shown again when the inspection stops (a policy change); blocked ones stay hidden.
    for (const root of Array.from(held.keys())) {
      if (!blocked.has(root)) release(root);
    }
  };
}
