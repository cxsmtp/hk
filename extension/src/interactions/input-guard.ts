import type { ExtensionPolicy } from "../policy-sync";
import { redactSensitivePreview } from "../content-redaction";
import { isPaymentCardNumber, luhnValid } from "../redaction";
import { findSpelledNumberValues, type SpelledEntityType } from "../spelled-numbers";
import { activeDetectionCatalogue } from "../catalogue/detection-catalogue";

export type ConfidenceTier = "clear_negative" | "ambiguous" | "clear_positive";
export type GuardDecision = "allow" | "warn" | "block" | "hold_for_backend";

export type InputGuardEvaluation = {
  tier: ConfidenceTier;
  decision: GuardDecision;
  reasonCodes: string[];
  inputSignalTypes: string[];
  redactedPreview: string;
  promptText: string;
  fileMeta: Array<Record<string, unknown>>;
};

export type InputGuardAction = InputGuardEvaluation & {
  resumeSubmission: () => void;
  /** The composer the prompt was read from (for redact-and-send), when known. */
  promptField?: HTMLElement | null;
};

type InstallInputGuardOptions = {
  domain: string;
  policy: ExtensionPolicy;
  onDecision: (action: InputGuardAction) => Promise<void>;
  /**
   * Enforce mode: a prompt that passes the local checks is still held until the server detectors confirm it, so
   * the submission is never let through natively. The local checks stay a fast pre-filter for obvious blocks.
   */
  requireServerConfirmation?: boolean;
  /**
   * A prompt this returns true for is never let through natively, even when the local checks pass: redact-and-send
   * has spans to replace, or a personal-account block is up.
   */
  mustIntercept?: (promptText: string) => boolean;
  /**
   * The text the checks read, from what is in the composer: the organisational AI use notice, appended at send time,
   * is taken out so that a resend still holding it is checked as the person wrote it.
   */
  preparePromptText?: (promptText: string) => string;
  /** The site profile's composer selectors (added to the guard's own). */
  siteInputSelectors?: string[];
  /** The site profile's send-button selectors (added to the guard's own). */
  siteSubmitSelectors?: string[];
};

// The guard's own composer and send-button selectors, for every AI site. The site profile in use (the synced site
// catalogue, catalogue/site-catalogue.ts) adds its own on top when the guard is installed: they never replace these.
const BASE_PROMPT_FIELD_SELECTORS = [
  "textarea",
  "div[contenteditable='true']",
  "[data-testid='composer-input']",
  "[data-testid='prompt-textarea']",
  "[id*='prompt-textarea']",
  "[role='textbox']",
];

const BASE_SUBMIT_BUTTON_SELECTORS = [
  "button[type='submit']",
  "button[aria-label*='send' i]",
  "button[data-testid*='send' i]",
  "button[data-testid*='submit' i]",
  "[role='button'][aria-label*='send' i]",
  "[role='button'][data-testid*='send' i]",
];

let PROMPT_FIELD_SELECTOR = BASE_PROMPT_FIELD_SELECTORS.join(", ");
let SUBMIT_BUTTON_SELECTOR = BASE_SUBMIT_BUTTON_SELECTORS.join(", ");

/** The base selectors plus the site's own, each site selector kept only when the browser parses it. */
export function combinedSelector(base: string[], extra: string[] | undefined): string {
  const out = [...base];
  const probe = typeof document !== "undefined" ? document.createDocumentFragment() : null;
  for (const selector of extra || []) {
    if (typeof selector !== "string" || !selector.trim() || out.includes(selector)) continue;
    try {
      probe?.querySelector(selector);
      out.push(selector);
    } catch {
      // A selector the browser cannot parse is left out (it would make every match on the combined list throw).
    }
  }
  return out.join(", ");
}

const UAE_EMIRATES_ID_STRICT_PATTERN = /(?<!\d)784-?\d{4}-?\d{7}-?\d(?!\d)/;
const UAE_EMIRATES_ID_CONTEXT_PATTERN =
  /\b(?:emirates\s*id|uae\s*(?:id|national\s*id)|eid)\b[^\n\r]{0,40}\b\d{10,18}\b/i;
// The prompt-injection and prompt-decomposition patterns are data: the server's detection catalogue, with
// catalogue/detection-patterns.default.json as the built-in lists (catalogue/detection-catalogue.ts).
const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  /\b[A-Z0-9_]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|SECRET|PRIVATE[_-]?KEY|AUTH[_-]?TOKEN|BEARER[_-]?TOKEN)\b\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{8,}/i,
  /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9_\-./+=]{12,}/i,
  /\b(?:sk|pk|ghp|github_pat|xox[baprs]|AIza)[A-Za-z0-9_\-]{10,}\b/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /\b(?:token|secret|password|passwd|pwd)\b\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{8,}/i,
];
const PHONE_WITH_CONTEXT_PATTERN =
  /\b(?:phone|mobile|contact|whatsapp|call|sms|mock\s*number|number)\b[^\n\r]{0,48}(?:\+?\d[\d\s().-]{8,}\d)\b/i;
const LONG_PHONE_PATTERN = /(?<!\d)\+?\d[\d\s().-]{8,}\d(?!\d)/g;
// A payment card candidate: 13 to 19 digits, optionally grouped by spaces or dashes (checked by isPaymentCardNumber).
const CARD_CANDIDATE_PATTERN = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
// The reason code each spelled-out value reports, as its digit form would.
const SPELLED_REASON_CODES: Record<SpelledEntityType, string> = {
  credit_card: "payment_card_number",
  emirates_id: "uae_sensitive_identifier",
  us_ssn: "sensitive_data_pattern",
  iban: "sensitive_data_pattern",
};
const PROMPT_DRAFT_CACHE_MAX_AGE_MS = 5 * 60 * 1000;

function toLower(value: string): string {
  return String(value || "").toLowerCase();
}

function redactPrompt(value: string): string {
  return redactSensitivePreview(value, 400);
}

export type PromptDraftCache = {
  update: (value: string | null | undefined) => void;
  read: (liveValue: string | null | undefined) => string;
  clear: () => void;
};

export function createPromptDraftCache(maxAgeMs = PROMPT_DRAFT_CACHE_MAX_AGE_MS): PromptDraftCache {
  let latestText = "";
  let latestAt = 0;

  return {
    update: (value) => {
      const text = String(value || "").trim();
      if (!text) return;
      latestText = text;
      latestAt = Date.now();
    },
    read: (liveValue) => {
      const liveText = String(liveValue || "").trim();
      if (liveText) return liveText;
      if (!latestText) return "";
      if (Date.now() - latestAt > maxAgeMs) return "";
      return latestText;
    },
    clear: () => {
      latestText = "";
      latestAt = 0;
    },
  };
}

function shouldUseNaturalSubmission(
  evaluation: InputGuardEvaluation,
  requireServerConfirmation = false,
  mustIntercept?: (promptText: string) => boolean,
): boolean {
  if (requireServerConfirmation) return false;
  if (mustIntercept && mustIntercept(evaluation.promptText)) return false;
  return evaluation.decision === "allow" && evaluation.fileMeta.length === 0;
}

function readPromptValue(node: HTMLElement | null): string {
  if (!node) return "";
  if (node instanceof HTMLTextAreaElement || node instanceof HTMLInputElement) {
    return String(node.value || "").trim();
  }
  return String(node.innerText || node.textContent || "").trim();
}

function findPromptFieldFromNode(node: HTMLElement | null): HTMLElement | null {
  if (!node) return null;
  if (node.matches(PROMPT_FIELD_SELECTOR)) return node;
  return node.closest(PROMPT_FIELD_SELECTOR);
}

/**
 * The generic profile's catch for an icon-only send button (no text, no label, no test id), as DeepSeek, Kimi and many
 * new AI sites draw it: a button that holds only an icon, sits in the same small container as the prompt field (at most
 * five levels up), and is the last button of that container, after the prompt field. An attach or tools button comes
 * before the send button on every chat composer we know of; a page whose last icon button is something else only gets
 * that click checked against a sensitive draft, and let through when the checks pass.
 */
function isComposerSendIcon(button: HTMLElement): boolean {
  const text = String(button.textContent || "").trim();
  const labelled = ["aria-label", "title", "data-testid", "name"].some((name) => String(button.getAttribute(name) || "").trim());
  if (text || labelled || !button.querySelector("svg, img, i, span")) return false;
  let container: HTMLElement | null = button.parentElement;
  for (let depth = 0; container && depth < 5; depth += 1, container = container.parentElement) {
    let field: HTMLElement | null = null;
    try {
      field = container.querySelector<HTMLElement>(PROMPT_FIELD_SELECTOR);
    } catch {
      return false;
    }
    if (!field || field.contains(button)) continue;
    // The button comes after the prompt field in the page.
    if (!(field.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING)) return false;
    const buttons = Array.from(container.querySelectorAll<HTMLElement>("button, [role='button']"))
      .filter((candidate) => !field!.contains(candidate));
    return buttons[buttons.length - 1] === button;
  }
  return false;
}

function looksLikeSubmitButton(button: HTMLElement): boolean {
  const buttonCtor = typeof HTMLButtonElement !== "undefined" ? HTMLButtonElement : null;
  if (
    buttonCtor &&
    button instanceof buttonCtor &&
    (button.disabled || button.getAttribute("aria-disabled") === "true")
  ) {
    return false;
  }
  if (button.getAttribute("aria-disabled") === "true") return false;
  const type = toLower(button.getAttribute("type") || "");
  if (type === "submit") return true;
  // The site profile's own send-button selectors (e.g. DeepSeek's ".ds-button--primary", AI Studio's Run button),
  // which name a button whose text and label say nothing about sending.
  try {
    if (button.matches(SUBMIT_BUTTON_SELECTOR)) return true;
  } catch {
    // A selector the browser cannot parse never got into the combined list; nothing to do.
  }
  if (isComposerSendIcon(button)) return true;
  const signals = toLower(
    [
      button.innerText || button.textContent || "",
      button.getAttribute("aria-label") || "",
      button.getAttribute("data-testid") || "",
      button.getAttribute("name") || "",
      button.getAttribute("id") || "",
      button.className || "",
    ].join(" ")
  );
  return (
    signals.includes("send") ||
    signals.includes("submit") ||
    signals.includes("prompt") ||
    signals.includes("message") ||
    signals.includes("generate")
  );
}

function findFallbackSubmitButton(): HTMLElement | null {
  const directMatch = document.querySelector<HTMLElement>(SUBMIT_BUTTON_SELECTOR);
  if (directMatch && looksLikeSubmitButton(directMatch)) return directMatch;
  const candidates = Array.from(document.querySelectorAll<HTMLElement>("button, [role='button']"));
  return candidates.find((candidate) => looksLikeSubmitButton(candidate)) || null;
}

function dispatchTrustedResumeClick(target: HTMLElement): void {
  const event = typeof MouseEvent !== "undefined"
    ? new MouseEvent("click", { bubbles: true, cancelable: true })
    : new Event("click", { bubbles: true, cancelable: true });
  target.dispatchEvent(
    event
  );
}

function dispatchPromptEnter(promptField: HTMLElement): void {
  const eventInit: KeyboardEventInit = {
    key: "Enter",
    code: "Enter",
    bubbles: true,
    cancelable: true,
  };
  promptField.dispatchEvent(new KeyboardEvent("keydown", eventInit));
  promptField.dispatchEvent(new KeyboardEvent("keyup", eventInit));
}

function resumePromptSubmission(triggerElement: HTMLElement | null): boolean {
  if (triggerElement?.isConnected) {
    dispatchTrustedResumeClick(triggerElement);
    return true;
  }

  const fallbackButton = findFallbackSubmitButton();
  if (fallbackButton?.isConnected) {
    dispatchTrustedResumeClick(fallbackButton);
    return true;
  }

  const activePromptField = findPromptFieldFromNode(document.activeElement as HTMLElement | null);
  if (activePromptField?.isConnected) {
    dispatchPromptEnter(activePromptField);
    return true;
  }

  return false;
}

function collectFileMeta(): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  const fileInputs = Array.from(document.querySelectorAll<HTMLInputElement>("input[type='file']"));
  for (const input of fileInputs) {
    const files = input.files ? Array.from(input.files) : [];
    for (const file of files) {
      out.push({
        name: file.name,
        size: file.size,
        type: file.type,
      });
    }
  }
  return out;
}

let lastPromptField: HTMLElement | null = null;

function extractPromptText(promptDraftCache?: PromptDraftCache): string {
  const activePromptField = findPromptFieldFromNode(document.activeElement as HTMLElement | null);
  const activeValue = readPromptValue(activePromptField);
  if (activeValue) {
    lastPromptField = activePromptField;
    promptDraftCache?.update(activeValue);
    return activeValue;
  }

  const candidates = Array.from(document.querySelectorAll<HTMLElement>(PROMPT_FIELD_SELECTOR));
  let best = "";
  lastPromptField = null;
  for (const node of candidates) {
    const value = readPromptValue(node);
    if (value.length > best.length) {
      best = value;
      lastPromptField = node;
    }
  }
  if (best) {
    promptDraftCache?.update(best);
  }
  return promptDraftCache?.read(best) || best;
}

function domainMatches(candidate: string, expected: string): boolean {
  const c = candidate.replace(/^www\./, "").toLowerCase();
  const e = expected.replace(/^www\./, "").toLowerCase();
  return c === e || c.endsWith(`.${e}`);
}

function looksLikePaymentCard(prompt: string): boolean {
  return (prompt.match(CARD_CANDIDATE_PATTERN) || []).some((value) => isPaymentCardNumber(value));
}

function looksLikePhoneNumberLeak(prompt: string): boolean {
  // A card number is a card, not a phone number: take it out before looking for phone numbers.
  const text = prompt.replace(CARD_CANDIDATE_PATTERN, (value) => (luhnValid(value) ? " " : value));
  if (PHONE_WITH_CONTEXT_PATTERN.test(text)) return true;
  const matches = text.match(LONG_PHONE_PATTERN) || [];
  return matches.some((value) => {
    const digits = value.replace(/\D/g, "");
    return digits.length >= 10;
  });
}

function decideFromTier(tier: ConfidenceTier, holdOnAmbiguous: boolean): GuardDecision {
  if (tier === "clear_negative") return "allow";
  if (tier === "clear_positive") return "block";
  return holdOnAmbiguous ? "hold_for_backend" : "warn";
}

function _compilePolicyPattern(pattern: string): RegExp | null {
  let source = String(pattern || "").trim();
  if (!source) return null;

  // Support Python-style leading inline flags like "(?i)" from backend policy payloads.
  let flags = "";
  const inlineFlagMatch = source.match(/^\(\?([a-z]+)\)/i);
  if (inlineFlagMatch) {
    flags = inlineFlagMatch[1].toLowerCase();
    source = source.slice(inlineFlagMatch[0].length);
  }

  try {
    return new RegExp(source, flags);
  } catch {
    try {
      return new RegExp(source);
    } catch {
      return null;
    }
  }
}

export function runLightweightInputChecks(input: {
  promptText: string;
  domain: string;
  policy: ExtensionPolicy;
  fileMeta: Array<Record<string, unknown>>;
}): InputGuardEvaluation {
  const prompt = String(input.promptText || "");
  const textLower = toLower(prompt);
  const domain = String(input.domain || "").replace(/^www\./, "").toLowerCase();
  const reasonCodes: string[] = [];
  const inputSignalTypes: string[] = [];

  if (input.policy.blocked_domains.some((item) => domainMatches(domain, item))) {
    reasonCodes.push("domain_blocked");
    inputSignalTypes.push("domain_policy_mismatch");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes,
      inputSignalTypes,
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const keyword = input.policy.interaction_rules.blocked_keywords.find((item) => item && textLower.includes(toLower(item)));
  if (keyword) {
    reasonCodes.push("blocked_keyword_match");
    inputSignalTypes.push("prompt_injection");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes,
      inputSignalTypes,
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const detection = activeDetectionCatalogue();
  const promptInjectionPatternHit = detection.promptInjection.some((pattern) => pattern.regex.test(prompt));
  if (promptInjectionPatternHit) {
    reasonCodes.push("prompt_injection_pattern");
    inputSignalTypes.push("prompt_injection");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const promptDecompositionPatternHit = detection.promptDecomposition.some((pattern) => pattern.regex.test(prompt));
  if (promptDecompositionPatternHit) {
    reasonCodes.push("prompt_decomposition_pattern");
    inputSignalTypes.push("prompt_decomposition", "prompt_injection");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  if (UAE_EMIRATES_ID_STRICT_PATTERN.test(prompt) || UAE_EMIRATES_ID_CONTEXT_PATTERN.test(prompt)) {
    reasonCodes.push("uae_sensitive_identifier");
    inputSignalTypes.push("sensitive_data_pattern", "sensitive_entity:emirates_id");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes,
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const highConfidenceSecretHit = HIGH_CONFIDENCE_SECRET_PATTERNS.some((pattern) => pattern.test(prompt));
  if (highConfidenceSecretHit) {
    reasonCodes.push("high_confidence_secret_pattern");
    inputSignalTypes.push("sensitive_data_pattern", "secret_or_credential_detected");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  if (looksLikePaymentCard(prompt)) {
    reasonCodes.push("payment_card_number");
    inputSignalTypes.push("sensitive_data_pattern", "sensitive_entity:credit_card");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  // A card, SSN, Emirates ID or IBAN spelled out in words or split up by filler ("first group one two three; second
  // group four five; ..."): reported as the same data type, flagged obfuscated.
  const spelled = findSpelledNumberValues(prompt);
  if (spelled.length) {
    const types = Array.from(new Set(spelled.map((item) => item.entityType)));
    reasonCodes.push(...types.map((type) => SPELLED_REASON_CODES[type]), "obfuscated_number");
    inputSignalTypes.push("sensitive_data_pattern", "obfuscated_number", ...types.map((type) => `sensitive_entity:${type}`));
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  if (looksLikePhoneNumberLeak(prompt)) {
    reasonCodes.push("pii_phone_number");
    inputSignalTypes.push("sensitive_data_pattern", "pii:phone");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes: Array.from(new Set(reasonCodes)),
      inputSignalTypes: Array.from(new Set(inputSignalTypes)),
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const sensitivePattern = input.policy.interaction_rules.sensitive_patterns.find((pattern) => {
    const compiled = _compilePolicyPattern(pattern);
    if (!compiled) return false;
    return compiled.test(prompt);
  });
  if (sensitivePattern) {
    reasonCodes.push("sensitive_data_pattern");
    inputSignalTypes.push("sensitive_data_pattern");
    return {
      tier: "clear_positive",
      decision: "block",
      reasonCodes,
      inputSignalTypes,
      redactedPreview: redactPrompt(prompt),
      promptText: prompt,
      fileMeta: input.fileMeta,
    };
  }

  const highRiskHit = input.policy.interaction_rules.high_risk_terms.find((term) => term && textLower.includes(toLower(term)));
  if (highRiskHit) {
    reasonCodes.push("high_risk_term");
    inputSignalTypes.push("jailbreak");
  }

  const approved = input.policy.approved_domains.some((item) => domainMatches(domain, item));
  const warnDomain = input.policy.warn_domains.some((item) => domainMatches(domain, item));
  const blocked = input.policy.blocked_domains.some((item) => domainMatches(domain, item));
  if (!approved && !blocked) {
    reasonCodes.push(warnDomain ? "domain_warn" : "unknown_domain");
    inputSignalTypes.push("domain_policy_mismatch");
  }

  if (input.fileMeta.length) {
    reasonCodes.push("file_upload_present");
    inputSignalTypes.push("file_upload");
  }

  const tier: ConfidenceTier = reasonCodes.length === 0 ? "clear_negative" : "ambiguous";
  return {
    tier,
    decision: decideFromTier(tier, input.policy.interaction_rules.hold_for_backend_on_ambiguous),
    reasonCodes: Array.from(new Set(reasonCodes)),
    inputSignalTypes: Array.from(new Set(inputSignalTypes)),
    redactedPreview: redactPrompt(prompt),
    promptText: prompt,
    fileMeta: input.fileMeta,
  };
}

export function installInputGuard(options: InstallInputGuardOptions): () => void {
  PROMPT_FIELD_SELECTOR = combinedSelector(BASE_PROMPT_FIELD_SELECTORS, options.siteInputSelectors);
  SUBMIT_BUTTON_SELECTOR = combinedSelector(BASE_SUBMIT_BUTTON_SELECTORS, options.siteSubmitSelectors);
  let bypass = false;
  const promptDraftCache = createPromptDraftCache();
  const readPromptForChecks = (): string => {
    const raw = extractPromptText(promptDraftCache);
    return options.preparePromptText ? options.preparePromptText(raw) : raw;
  };

  const rememberPromptDraftFromNode = (node: HTMLElement | null): void => {
    const promptField = findPromptFieldFromNode(node);
    const value = readPromptValue(promptField);
    if (value) {
      promptDraftCache.update(value);
    }
  };

  const rememberPromptDraftSoon = (node: HTMLElement | null): void => {
    rememberPromptDraftFromNode(node);
    window.setTimeout(() => {
      rememberPromptDraftFromNode(node);
      if (!node || !findPromptFieldFromNode(node)) {
        const activePromptField = findPromptFieldFromNode(document.activeElement as HTMLElement | null);
        rememberPromptDraftFromNode(activePromptField);
      }
    }, 0);
  };

  const handlePotentialSubmit = async (triggerElement: HTMLElement | null): Promise<void> => {
    if (bypass) return;
    const promptText = readPromptForChecks();
    if (!promptText.trim()) return;
    const promptField = lastPromptField;
    const fileMeta = collectFileMeta();
    const evaluation = runLightweightInputChecks({
      promptText,
      domain: options.domain,
      policy: options.policy,
      fileMeta,
    });

    const resumeSubmission = (): void => {
      bypass = true;
      try {
        resumePromptSubmission(triggerElement);
      } finally {
        bypass = false;
      }
    };

    await options.onDecision({
      ...evaluation,
      promptField,
      resumeSubmission: () => {
        promptDraftCache.clear();
        resumeSubmission();
      },
    });
  };

  const notifyNaturalSubmission = (evaluation: InputGuardEvaluation): void => {
    void options.onDecision({
      ...evaluation,
      resumeSubmission: () => undefined,
    }).finally(() => {
      promptDraftCache.clear();
    });
  };

  const clickListener = (event: MouseEvent): void => {
    if (bypass) return;
    const target = event.target as HTMLElement | null;
    if (!target) return;
    const button = target.closest("button, [role='button']") as HTMLElement | null;
    if (!button) return;
    if (!looksLikeSubmitButton(button)) return;
    const promptText = readPromptForChecks();
    if (!promptText.trim()) return;
    const fileMeta = collectFileMeta();
    const evaluation = runLightweightInputChecks({
      promptText,
      domain: options.domain,
      policy: options.policy,
      fileMeta,
    });
    if (shouldUseNaturalSubmission(evaluation, Boolean(options.requireServerConfirmation), options.mustIntercept)) {
      notifyNaturalSubmission(evaluation);
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    void handlePotentialSubmit(button);
  };

  const keydownListener = (event: KeyboardEvent): void => {
    if (bypass) return;
    const target = event.target as HTMLElement | null;
    const promptField =
      findPromptFieldFromNode(target) || findPromptFieldFromNode(document.activeElement as HTMLElement | null);
    if (!promptField) return;
    rememberPromptDraftFromNode(promptField);
    if (event.key !== "Enter" || event.shiftKey) return;
    const promptText = readPromptForChecks();
    if (!promptText.trim()) return;
    const fileMeta = collectFileMeta();
    const evaluation = runLightweightInputChecks({
      promptText,
      domain: options.domain,
      policy: options.policy,
      fileMeta,
    });
    if (shouldUseNaturalSubmission(evaluation, Boolean(options.requireServerConfirmation), options.mustIntercept)) {
      notifyNaturalSubmission(evaluation);
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    void handlePotentialSubmit(findFallbackSubmitButton());
  };

  const submitListener = (event: Event): void => {
    if (bypass) return;
    const form = event.target as HTMLFormElement | null;
    if (!(form instanceof HTMLFormElement)) return;
    const promptText = readPromptForChecks();
    if (!promptText.trim()) return;
    const fileMeta = collectFileMeta();
    const evaluation = runLightweightInputChecks({
      promptText,
      domain: options.domain,
      policy: options.policy,
      fileMeta,
    });
    if (shouldUseNaturalSubmission(evaluation, Boolean(options.requireServerConfirmation), options.mustIntercept)) {
      notifyNaturalSubmission(evaluation);
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    const submitButton =
      form.querySelector<HTMLElement>(SUBMIT_BUTTON_SELECTOR) || findFallbackSubmitButton();
    void handlePotentialSubmit(submitButton || null);
  };

  const inputListener = (event: Event): void => {
    rememberPromptDraftSoon(event.target as HTMLElement | null);
  };

  const pasteListener = (event: ClipboardEvent): void => {
    rememberPromptDraftSoon(event.target as HTMLElement | null);
  };

  document.addEventListener("beforeinput", inputListener, true);
  document.addEventListener("input", inputListener, true);
  document.addEventListener("change", inputListener, true);
  document.addEventListener("keyup", inputListener, true);
  document.addEventListener("paste", pasteListener, true);
  document.addEventListener("click", clickListener, true);
  document.addEventListener("keydown", keydownListener, true);
  document.addEventListener("submit", submitListener, true);

  return () => {
    document.removeEventListener("beforeinput", inputListener, true);
    document.removeEventListener("input", inputListener, true);
    document.removeEventListener("change", inputListener, true);
    document.removeEventListener("keyup", inputListener, true);
    document.removeEventListener("paste", pasteListener, true);
    document.removeEventListener("click", clickListener, true);
    document.removeEventListener("keydown", keydownListener, true);
    document.removeEventListener("submit", submitListener, true);
  };
}

export const __inputGuardTestHooks = {
  resumePromptSubmission,
  shouldUseNaturalSubmission,
};
