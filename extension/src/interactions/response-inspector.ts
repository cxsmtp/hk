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
export const RESPONSE_NOTICE_ATTRIBUTE = "data-hawk-ai-response-notice";
const OWN_UI_SELECTOR = `[id^='ai-control-plane-'], [${RESPONSE_NOTICE_ATTRIBUTE}]`;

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

/** Sensitive spans of a reply: the response categories only. */
export function findResponseSpans(text: string): SensitiveSpan[] {
  return findSensitiveSpans(text).filter((span) => RESPONSE_CATEGORIES.has(span.category));
}

/**
 * Replace each span in the text nodes with its placeholder (the same value gets the same placeholder). A span that
 * crosses nodes ("<b>4111</b> 1111 ...") gets the placeholder in its first node and its other parts emptied.
 */
function maskSpans(text: string, slices: TextSlice[], spans: SensitiveSpan[]): void {
  const counters: Partial<Record<RedactionCategory, number>> = {};
  const assigned = new Map<string, string>();
  const edits = new Map<Text, Array<{ from: number; to: number; replacement: string }>>();
  for (const span of spans) {
    const key = `${span.category}\u0000${text.slice(span.start, span.end)}`;
    let placeholder = assigned.get(key);
    if (!placeholder) {
      counters[span.category] = (counters[span.category] || 0) + 1;
      placeholder = `[${span.category}-${counters[span.category]}]`;
      assigned.set(key, placeholder);
    }
    let first = true;
    for (const slice of slices) {
      if (slice.end <= span.start || slice.start >= span.end) continue;
      const from = Math.max(span.start, slice.start) - slice.start;
      const to = Math.min(span.end, slice.end) - slice.start;
      const list = edits.get(slice.node) || [];
      list.push({ from, to, replacement: first ? placeholder : "" });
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
function upsertNotice(root: Element, counts: Partial<Record<RedactionCategory, number>>): void {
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
  notice.textContent = `Hawk AI masked sensitive data in this reply (${describeRedaction(counts)}). Your organisation's policy does not allow it to be shown.`;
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
  const streamingAttributeFilter = streamingAttributes(streamingList);
  const settleMs = Math.max(50, Number(options.settleMs ?? DEFAULT_RESPONSE_SETTLE_MS));
  const observeRoot = options.root || document.body;
  const timers = new Map<Element, number>();
  const lastText = new WeakMap<Element, string>();
  const seenValues = new WeakMap<Element, Set<string>>();
  const keys = new WeakMap<Element, string>();
  let nextKey = 1;

  const keyFor = (root: Element): string => {
    let key = keys.get(root);
    if (!key) {
      key = root.getAttribute("data-message-id") || `response-${nextKey++}`;
      keys.set(root, key);
    }
    return key;
  };

  const evaluate = (root: Element): void => {
    timers.delete(root);
    if (!root.isConnected) return;
    // Still streaming (Claude marks its message while it writes): wait for the end.
    if (isStreaming(root)) {
      schedule(root);
      return;
    }
    const { text, slices } = collectText(root);
    if (!text.trim() || lastText.get(root) === text) return;
    const spans = findResponseSpans(text);
    if (!spans.length) {
      lastText.set(root, text);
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
    if (options.mask) {
      try {
        maskSpans(text, slices, spans);
        upsertNotice(root, countSeen(seen));
      } catch {
        // The page must keep working whatever happens here.
      }
      lastText.set(root, collectText(root).text);
    } else {
      lastText.set(root, text);
    }
    if (!fresh.length) return;
    const counts = countDistinct(text, fresh);
    const obfuscatedCount = fresh.filter((span) => span.obfuscated).length;
    void Promise.resolve(options.onFinding({
      messageKey: keyFor(root),
      counts,
      categories: Object.keys(counts) as RedactionCategory[],
      obfuscatedCount,
      masked: options.mask,
      textLength: text.length,
    })).catch(() => undefined);
  };

  const schedule = (root: Element): void => {
    const pending = timers.get(root);
    if (pending !== undefined) window.clearTimeout(pending);
    timers.set(root, window.setTimeout(() => evaluate(root), settleMs));
  };

  const observer = new MutationObserver((mutations) => {
    const roots = new Set<Element>();
    for (const mutation of mutations) {
      const root = messageRootFor(mutation.target, selector);
      if (root) roots.add(root);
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
    for (const root of roots) schedule(root);
  });
  observer.observe(observeRoot, {
    childList: true,
    subtree: true,
    characterData: true,
    ...(streamingAttributeFilter.length ? { attributes: true, attributeFilter: streamingAttributeFilter } : {}),
  });
  // Replies already on the page (a reopened conversation).
  for (const element of safeQueryAll(observeRoot, selector)) {
    const root = messageRootFor(element, selector);
    if (root) schedule(root);
  }

  return () => {
    observer.disconnect();
    for (const timer of timers.values()) window.clearTimeout(timer);
    timers.clear();
  };
}
