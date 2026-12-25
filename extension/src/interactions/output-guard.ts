import type { ExtensionPolicy } from "../policy-sync";

export type OutputFlag = {
  reason: string;
  /** Stable per answer: one flag (one event, one banner) per message. */
  messageKey: string;
  inputSignalTypes: string[];
  /** Counts only: the response text itself never leaves the page. */
  matchedKeywordCount: number;
  textLength: number;
};

type OutputGuardOptions = {
  policy: ExtensionPolicy;
  domain: string;
  onFlag: (payload: OutputFlag) => Promise<void>;
  /** How long a streamed answer must stay unchanged before it is evaluated (default 1200 ms). */
  settleMs?: number;
};

// Containers of one assistant answer on the common AI apps; anything else falls back to the nearest block element.
export const OUTPUT_MESSAGE_ROOT_SELECTORS = [
  "[data-message-author-role='assistant']",
  "[data-message-id]",
  "[data-testid^='conversation-turn']",
  "[data-testid*='bot-message']",
  "[data-test-render-count]",
  ".font-claude-message",
  "model-response",
  "message-content",
  "article",
];
const MESSAGE_ROOT_SELECTOR = OUTPUT_MESSAGE_ROOT_SELECTORS.join(", ");
// The extension's own banners and dialogs.
const OWN_UI_SELECTOR = "[id^='ai-control-plane-']";
export const DEFAULT_OUTPUT_SETTLE_MS = 1200;

function elementOf(node: Node | null): Element | null {
  if (!node) return null;
  if (node.nodeType === 1) return node as Element;
  return node.parentElement;
}

function messageRootFor(node: Node | null): Element | null {
  const element = elementOf(node);
  if (!element) return null;
  if (element.closest(OWN_UI_SELECTOR)) return null;
  const root = element.closest(MESSAGE_ROOT_SELECTOR);
  if (root) return root;
  if (element === document.body || element === document.documentElement) return null;
  return element.closest("p, li, pre, div") || element;
}

// Answer-settled evaluation: each answer is evaluated once its text has stopped changing (a streamed answer is
// evaluated when the stream ends, not on every token), and flagged at most once. On AI sites whose site profile names
// its reply containers, in Mask and Block mode, the reply inspection (response-inspector.ts) holds each answer back
// until these keywords and the sensitive-data checks have run, and this after-the-fact banner is not installed there.
// On other AI sites it stays as the keyword check of last resort (its fallback finds a reply on any page layout).
export function installOutputGuard(options: OutputGuardOptions): () => void {
  if (!options.policy.interaction_rules.output_checks_enabled) {
    return () => undefined;
  }
  const settleMs = Math.max(50, Number(options.settleMs ?? DEFAULT_OUTPUT_SETTLE_MS));
  const keywords = options.policy.interaction_rules.blocked_keywords
    .map((item) => String(item || "").trim().toLowerCase())
    .filter(Boolean);
  const timers = new Map<Element, number>();
  const lastEvaluatedText = new WeakMap<Element, string>();
  const flagged = new WeakSet<Element>();
  const messageKeys = new WeakMap<Element, string>();
  let nextKey = 1;

  const keyFor = (root: Element): string => {
    let key = messageKeys.get(root);
    if (!key) {
      key = root.getAttribute("data-message-id") || `output-${nextKey++}`;
      messageKeys.set(root, key);
    }
    return key;
  };

  const evaluate = (root: Element): void => {
    timers.delete(root);
    if (!root.isConnected || flagged.has(root)) return;
    const text = String(root.textContent || "").trim();
    if (!text || lastEvaluatedText.get(root) === text) return;
    lastEvaluatedText.set(root, text);
    const lower = text.toLowerCase();
    const matched = keywords.filter((keyword) => lower.includes(keyword));
    if (!matched.length) return;
    flagged.add(root);
    void options.onFlag({
      reason: "output_keyword_match",
      messageKey: keyFor(root),
      inputSignalTypes: ["tool_output", "output_keyword_match"],
      matchedKeywordCount: matched.length,
      textLength: text.length,
    }).catch(() => undefined);
  };

  const schedule = (root: Element): void => {
    if (flagged.has(root)) return;
    const pending = timers.get(root);
    if (pending !== undefined) window.clearTimeout(pending);
    timers.set(root, window.setTimeout(() => evaluate(root), settleMs));
  };

  const observer = new MutationObserver((mutations) => {
    const roots = new Set<Element>();
    for (const mutation of mutations) {
      const root = messageRootFor(mutation.target);
      if (root) roots.add(root);
      for (const added of Array.from(mutation.addedNodes || [])) {
        const addedRoot = messageRootFor(added);
        if (addedRoot) roots.add(addedRoot);
      }
    }
    for (const root of roots) schedule(root);
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });

  return () => {
    observer.disconnect();
    for (const timer of timers.values()) window.clearTimeout(timer);
    timers.clear();
  };
}
