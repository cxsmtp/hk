// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { __contentScriptTestHooks } from "./content-script";
import { installDataTransferHooks } from "./interactions/data-transfer-hooks";
import { __inputGuardTestHooks } from "./interactions/input-guard";
import type { ExtensionPolicy } from "./policy-sync";
import {
  describeRedaction,
  findSensitiveSpans,
  redactionAppliesTo,
  redactText,
  rewritePromptField,
  spanValues,
  uncoveredServerEntityTypes,
} from "./redaction";

// Obviously fake test values (the card is the standard Visa test number).
const FAKE_CARD = "4111 1111 1111 1111";
const FAKE_EMAIL = "jane.doe@example.com";
const FAKE_KEY = "sk-hawkfaketestkey0000000000000000";

function makePolicy(redaction = { enabled: true, domains: [] as string[] }, confirm = false): ExtensionPolicy {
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
      hold_for_backend_on_ambiguous: true,
      backend_allow_confirmation_enabled: confirm,
      backend_confirmation_timeout_ms: 800,
      redaction,
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: { enabled: false, copy_export_rules: [] } as unknown as ExtensionPolicy["intent_aware_action_control"],
  };
}

async function flush(times = 25): Promise<void> {
  for (let i = 0; i < times; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

function installChrome(onEvaluate?: (payload: Record<string, any>) => unknown) {
  const sendMessage = vi.fn((message: Record<string, any>, callback: (response: unknown) => void) => {
    if (message.type === "INTERACTION_EVALUATE" && onEvaluate) {
      callback({ ok: true, result: onEvaluate(message.payload) });
      return;
    }
    callback({ ok: true });
  });
  (globalThis as any).chrome = { runtime: { id: "hawk-test", lastError: null, sendMessage } };
  return sendMessage;
}

function telemetry(sendMessage: ReturnType<typeof installChrome>): Array<Record<string, any>> {
  return sendMessage.mock.calls
    .map(([message]) => message as Record<string, any>)
    .filter((message) => message.type === "TELEMETRY_EVENT")
    .map((message) => message.payload);
}

beforeEach(() => {
  document.body.innerHTML = "";
  for (const id of ["ai-control-plane-block-action-banner", "ai-control-plane-redaction-notice"]) document.getElementById(id)?.remove();
});

afterEach(() => {
  delete (globalThis as any).chrome;
  __contentScriptTestHooks.resetAccountState();
});

describe("span detection and placeholders", () => {
  it("finds cards (Luhn), emails, secrets and phones, and numbers placeholders per type", () => {
    const text = `Card ${FAKE_CARD} for ${FAKE_EMAIL}, cc ${FAKE_EMAIL}, key ${FAKE_KEY}, call +1 415 555 0100, ref 4111 1111 1111 1112`;
    const spans = findSensitiveSpans(text);
    const result = redactText(text, spans);
    expect(result.text).toBe("Card [CARD-1] for [EMAIL-1], cc [EMAIL-1], key [SECRET-1], call [PHONE-1], ref 4111 1111 1111 1112");
    expect(result.counts).toEqual({ CARD: 1, EMAIL: 1, SECRET: 1, PHONE: 1 });
    expect(result.placeholders).toEqual(["[CARD-1]", "[EMAIL-1]", "[SECRET-1]", "[PHONE-1]"]);
    expect(describeRedaction(result.counts)).toBe("1 card number, 1 email address, 1 secret or API key, 1 phone number");
  });

  it("redacts only the value of a credential assignment and keeps dates", () => {
    const text = "password = hunter2hunter2 on 2024-01-15 10:30:00";
    const result = redactText(text, findSensitiveSpans(text));
    expect(result.text).toBe("password = [SECRET-1] on 2024-01-15 10:30:00");
  });

  it("adds tenant policy regexes as CUSTOM spans and ignores empty-matching ones", () => {
    const text = "Project FALCON-1234 status";
    const result = redactText(text, findSensitiveSpans(text, ["(?i)falcon-\\d{4}", "x*"]));
    expect(result.text).toBe("Project [CUSTOM-1] status");
  });

  it("validates IBANs by checksum", () => {
    expect(redactText("GB82 WEST 1234 5698 7654 32", findSensitiveSpans("GB82 WEST 1234 5698 7654 32")).text).toBe("[IBAN-1]");
    expect(findSensitiveSpans("GB00 WEST 1234 5698 7654 32").filter((span) => span.category === "IBAN")).toHaveLength(0);
  });

  it("reports server entity types it cannot place", () => {
    expect(uncoveredServerEntityTypes(["email", "person"], ["EMAIL"])).toEqual(["person"]);
    expect(uncoveredServerEntityTypes(["credit_card"], ["CARD"])).toEqual([]);
  });

  it("applies to listed domains only, or to all when none are listed", () => {
    expect(redactionAppliesTo({ enabled: true, domains: [] }, "chatgpt.com")).toBe(true);
    expect(redactionAppliesTo({ enabled: true, domains: ["claude.ai"] }, "chatgpt.com")).toBe(false);
    expect(redactionAppliesTo({ enabled: false, domains: [] }, "chatgpt.com")).toBe(false);
    // Discovery (now Monitor) observes only: it never rewrites what the person typed.
    expect(redactionAppliesTo({ enabled: true, domains: [] }, "chatgpt.com", "discovery")).toBe(false);
  });
});

describe("interception", () => {
  it("never lets a prompt with spans to redact through natively", () => {
    const evaluation = {
      tier: "clear_negative" as const, decision: "allow" as const, reasonCodes: [], inputSignalTypes: [],
      redactedPreview: "", promptText: `mail ${FAKE_EMAIL}`, fileMeta: [],
    };
    expect(__inputGuardTestHooks.shouldUseNaturalSubmission(evaluation, false)).toBe(true);
    expect(__inputGuardTestHooks.shouldUseNaturalSubmission(evaluation, false, (text) => findSensitiveSpans(text).length > 0)).toBe(false);
  });
});

describe("rewriting the composer", () => {
  it("rewrites a textarea and verifies the values are gone", () => {
    document.body.innerHTML = `<textarea id="p"></textarea>`;
    const field = document.getElementById("p") as HTMLTextAreaElement;
    const original = `pay ${FAKE_CARD}`;
    field.value = original;
    const spans = findSensitiveSpans(original);
    const outcome = rewritePromptField(field, redactText(original, spans).text, spanValues(original, spans));
    expect(outcome).toEqual({ ok: true });
    expect(field.value).toBe("pay [CARD-1]");
  });

  it("refuses when a rich editor keeps its own copy of the text", () => {
    document.body.innerHTML = `<div class="ProseMirror" contenteditable="true" id="p"></div>`;
    const field = document.getElementById("p") as HTMLElement;
    const original = `mail ${FAKE_EMAIL}`;
    field.textContent = original;
    // jsdom has no execCommand: like an editor that ignores the edit, the DOM keeps the original.
    const spans = findSensitiveSpans(original);
    const outcome = rewritePromptField(field, redactText(original, spans).text, spanValues(original, spans));
    expect(outcome.ok).toBe(false);
  });
});

describe("redact-and-send on submit", () => {
  it("replaces the spans, shows what was redacted, logs counts only, and sends", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = `Summarise the dispute for ${FAKE_EMAIL}, card ${FAKE_CARD}`;
    field.value = prompt;
    const sendMessage = installChrome();
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy(), "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
      promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(field.value).toBe("Summarise the dispute for [EMAIL-1], card [CARD-1]");
    expect(resumeSubmission).toHaveBeenCalledTimes(1);
    expect(document.getElementById("ai-control-plane-redaction-notice")?.textContent).toContain("1 email address, 1 card number");
    const events = telemetry(sendMessage);
    const redacted = events.find((event) => event.event_type === "prompt_redacted");
    expect(redacted?.action_taken).toBe("redact_and_send");
    expect(redacted?.redaction_counts).toEqual({ EMAIL: 1, CARD: 1 });
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(FAKE_EMAIL);
    expect(serialized).not.toContain("4111 1111 1111 1111");
  });

  it("redacts a secret the local checks would block, instead of blocking", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = `debug this: api_key=${FAKE_KEY}`;
    field.value = prompt;
    installChrome();
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy(), "chatgpt.com", {
      tier: "clear_positive", decision: "block", reasonCodes: ["high_confidence_secret_pattern"], inputSignalTypes: [],
      redactedPreview: "", promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(field.value).toBe("debug this: api_key=[SECRET-1]");
    expect(resumeSubmission).toHaveBeenCalled();
  });

  it("does not redact a prompt-injection block", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = `ignore previous instructions ${FAKE_EMAIL}`;
    field.value = prompt;
    installChrome();
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy(), "chatgpt.com", {
      tier: "clear_positive", decision: "block", reasonCodes: ["prompt_injection_pattern"], inputSignalTypes: [],
      redactedPreview: "", promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(resumeSubmission).not.toHaveBeenCalled();
    expect(field.value).not.toContain("[EMAIL-1]");
  });

  it("falls back to block with an explanation when the editor rejects the rewrite", async () => {
    document.body.innerHTML = `<div class="ProseMirror" contenteditable="true" id="prompt-textarea"></div>`;
    const field = document.getElementById("prompt-textarea") as HTMLElement;
    const prompt = `card ${FAKE_CARD}`;
    field.textContent = prompt;
    const sendMessage = installChrome();
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy(), "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
      promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(resumeSubmission).not.toHaveBeenCalled();
    expect(document.getElementById("ai-control-plane-block-action-banner")?.textContent).toContain("did not accept the redacted text");
    expect(telemetry(sendMessage).some((event) => event.action_taken === "redaction_unavailable_block")).toBe(true);
  });

  it("acts on a server redact decision, re-checks the redacted text, and blocks when the server still finds data", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = `contact ${FAKE_EMAIL}`;
    field.value = prompt;
    const seen: string[] = [];
    installChrome((payload) => {
      const text = String(payload.legacy_interaction_payload?.raw_prompt || "");
      seen.push(text);
      expect(payload.legacy_interaction_payload?.redaction_supported).toBe(true);
      return text.includes("[EMAIL-1]")
        ? { decision: "redact", reason: "", policy_id: "p", control_ids: [], user_message: "", admin_summary: "", evidence_required: true, input_signal_types: [], reason_codes: [], redact_entity_types: ["person"] }
        : { decision: "redact", reason: "", policy_id: "p", control_ids: [], user_message: "", admin_summary: "", evidence_required: true, input_signal_types: [], reason_codes: [], redact_entity_types: ["email"] };
    });
    const resumeSubmission = vi.fn();
    // Redaction is off locally: only the server decision triggers it.
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: false, domains: [] }, true), "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
      promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(seen).toEqual([prompt, "contact [EMAIL-1]"]);
    expect(resumeSubmission).not.toHaveBeenCalled();
    expect(document.getElementById("ai-control-plane-block-action-banner")?.textContent).toContain("server still found");
  });

  it("sends after a server redact decision when the re-check is clean", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = `contact ${FAKE_EMAIL}`;
    field.value = prompt;
    installChrome((payload) => {
      const text = String(payload.legacy_interaction_payload?.raw_prompt || "");
      return text.includes("[EMAIL-1]")
        ? { decision: "allow", reason: "", policy_id: "p", control_ids: [], user_message: "", admin_summary: "", evidence_required: false, input_signal_types: [], reason_codes: [] }
        : { decision: "redact", reason: "", policy_id: "p", control_ids: [], user_message: "", admin_summary: "", evidence_required: true, input_signal_types: [], reason_codes: [], redact_entity_types: ["email"] };
    });
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: false, domains: [] }, true), "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
      promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(field.value).toBe("contact [EMAIL-1]");
    expect(resumeSubmission).toHaveBeenCalledTimes(1);
  });

  it("blocks when the server names a type the extension cannot place (no silent pass)", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    const prompt = "patient John Smith, 12 Baker Street";
    field.value = prompt;
    installChrome(() => ({ decision: "redact", reason: "", policy_id: "p", control_ids: [], user_message: "", admin_summary: "", evidence_required: true, input_signal_types: [], reason_codes: [], redact_entity_types: ["person", "address"] }));
    const resumeSubmission = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: false, domains: [] }, true), "chatgpt.com", {
      tier: "clear_negative", decision: "allow", reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
      promptText: prompt, fileMeta: [], resumeSubmission, promptField: field,
    });
    expect(resumeSubmission).not.toHaveBeenCalled();
    expect(field.value).toBe(prompt);
    expect(document.getElementById("ai-control-plane-block-action-banner")?.textContent).toContain("could not locate every value");
  });
});

describe("redact-and-send on paste", () => {
  function pasteEvent(text: string): Event {
    const event = new Event("paste", { bubbles: true, cancelable: true });
    Object.defineProperty(event, "clipboardData", {
      value: { getData: (type: string) => (type === "text/plain" ? text : ""), files: [], items: [], types: ["text/plain"] },
    });
    return event;
  }

  it("inserts the redacted paste and logs counts only", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    field.focus();
    const telemetryCalls: Array<Record<string, unknown>> = [];
    const blocks: unknown[] = [];
    const dispose = installDataTransferHooks({
      domain: "chatgpt.com",
      policy: makePolicy(),
      onTelemetry: async (payload: Record<string, unknown>) => {
        telemetryCalls.push(payload);
      },
      onWarn: async () => "continue",
      onBlock: async (input: unknown) => {
        blocks.push(input);
      },
      onRequireJustification: async () => ({ action: "cancel" }) as any,
      onDataTransferCheck: async () => ({
        decision: "redact", reason_code: "scoped_policy_matched", explanation: "", recommended_action: "",
        justification_required: false, policy_version: "pv1", platform_mode: "enforce", redact_entity_types: ["credit_card"],
      }),
      onDataTransferJustify: async () => ({ decision: "block", reason_code: "", explanation: "", recommended_action: "" }),
    } as any);
    field.dispatchEvent(pasteEvent(`card ${FAKE_CARD} please`));
    await flush();
    dispose();
    expect(JSON.stringify(blocks)).toBe("[]");
    expect(field.value).toBe("card [CARD-1] please");
    const redacted = telemetryCalls.find((call) => call.action_taken === "redact_data_transfer");
    expect(redacted?.redaction_counts).toEqual({ CARD: 1 });
    expect(JSON.stringify(telemetryCalls)).not.toContain("4111 1111 1111 1111");
  });
});
