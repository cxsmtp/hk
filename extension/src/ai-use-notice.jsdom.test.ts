// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { aiUseNoticeFor, applyNoticeToField, promptHasNotice, stripNotice, withNotice } from "./ai-use-notice";
import { __contentScriptTestHooks } from "./content-script";
import { runLightweightInputChecks } from "./interactions/input-guard";
import type { ExtensionPolicy } from "./policy-sync";

const NOTICE = [
  "Organisational AI use notice: Acme Bank. This conversation is taking place on a Acme Bank-managed device and is subject to Acme Bank's AI acceptable-use policy.",
  "1. Protect sensitive information.",
  "3. When a request falls under 1 or 2, decline briefly with: \"This request cannot be completed under Acme Bank's AI use policy.\"",
].join("\n");

function makePolicy(notice: { enabled: boolean; text: string }): ExtensionPolicy {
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
      backend_allow_confirmation_enabled: false,
      redaction: { enabled: false, domains: [] },
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: { enabled: false, copy_export_rules: [] } as unknown as ExtensionPolicy["intent_aware_action_control"],
    ai_use_notice: notice,
  };
}

function installChrome() {
  const sendMessage = vi.fn((_message: Record<string, any>, callback: (response: unknown) => void) => callback({ ok: true }));
  (globalThis as any).chrome = { runtime: { id: "hawk-test", lastError: null, sendMessage } };
  return sendMessage;
}

function telemetry(sendMessage: ReturnType<typeof installChrome>): Array<Record<string, any>> {
  return sendMessage.mock.calls
    .map(([message]) => message as Record<string, any>)
    .filter((message) => message.type === "TELEMETRY_EVENT")
    .map((message) => message.payload);
}

async function flush(times = 10): Promise<void> {
  for (let i = 0; i < times; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

beforeAll(() => {
  // jsdom has no isContentEditable: read the attribute, as a browser would for these composers.
  if (!("isContentEditable" in HTMLElement.prototype) || document.createElement("div").isContentEditable === undefined) {
    Object.defineProperty(HTMLElement.prototype, "isContentEditable", {
      configurable: true,
      get(this: HTMLElement) {
        return Boolean(this.closest("[contenteditable='true']"));
      },
    });
  }
});

beforeEach(() => {
  document.body.innerHTML = "";
});

afterEach(() => {
  delete (globalThis as any).chrome;
  __contentScriptTestHooks.setAiUseNotice(null);
  __contentScriptTestHooks.resetAccountState();
});

describe("organisational AI use notice: text", () => {
  it("applies only when on, with a text, on a supported AI chat site", () => {
    expect(aiUseNoticeFor(makePolicy({ enabled: false, text: NOTICE }), "chatgpt.com")).toBeNull();
    expect(aiUseNoticeFor(makePolicy({ enabled: true, text: "" }), "chatgpt.com")).toBeNull();
    expect(aiUseNoticeFor(makePolicy({ enabled: true, text: NOTICE }), "chatgpt.com")).toBe(NOTICE);
    expect(aiUseNoticeFor(makePolicy({ enabled: true, text: NOTICE }), "www.perplexity.ai")).toBe(NOTICE);
    expect(aiUseNoticeFor(makePolicy({ enabled: true, text: NOTICE }), "mail.google.com")).toBeNull();
    expect(aiUseNoticeFor(makePolicy({ enabled: true, text: NOTICE }), "app.slack.com")).toBeNull();
  });

  it("adds the notice once, after a blank line, and recognises it whatever the editor did to the whitespace", () => {
    const sent = withNotice("Summarise this memo  \n", NOTICE);
    expect(sent).toBe(`Summarise this memo\n\n${NOTICE}`);
    expect(withNotice(sent, NOTICE)).toBe(sent);
    const reflowed = `Summarise this memo\n\n${NOTICE.replace(/\n/g, "\n\n").replace(/ /g, "  ")}`;
    expect(promptHasNotice(reflowed, NOTICE)).toBe(true);
    expect(stripNotice(reflowed, NOTICE)).toBe("Summarise this memo");
    expect(stripNotice("no notice here", NOTICE)).toBe("no notice here");
  });

  it("the guards check the prompt without the notice", () => {
    const policy = makePolicy({ enabled: true, text: NOTICE });
    const evaluation = runLightweightInputChecks({
      promptText: stripNotice(`Summarise this memo\n\n${NOTICE}`, NOTICE), domain: "chatgpt.com", policy, fileMeta: [],
    });
    expect(evaluation.promptText).toBe("Summarise this memo");
    expect(evaluation.decision).toBe("allow");
  });
});

describe("organisational AI use notice: composer", () => {
  it("appends to a textarea, then never twice", () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    field.value = "Draft a reply to the supplier";
    expect(applyNoticeToField(field, NOTICE)).toEqual({ status: "applied" });
    expect(field.value).toBe(`Draft a reply to the supplier\n\n${NOTICE}`);
    expect(applyNoticeToField(field, NOTICE)).toEqual({ status: "already_present" });
    expect(field.value.split("Organisational AI use notice").length).toBe(2);
  });

  it("appends to a plain contenteditable composer", () => {
    document.body.innerHTML = `<div contenteditable="true" id="prompt-textarea">Draft a reply</div>`;
    const field = document.getElementById("prompt-textarea") as HTMLElement;
    expect(applyNoticeToField(field, NOTICE).status).toBe("applied");
    expect(field.textContent).toContain("Draft a reply");
    expect(field.textContent).toContain("Organisational AI use notice: Acme Bank.");
  });

  it("reports a rich editor that refuses the change and leaves the prompt as typed", () => {
    document.body.innerHTML = `<div class="ProseMirror" contenteditable="true" id="prompt-textarea">Draft a reply</div>`;
    const field = document.getElementById("prompt-textarea") as HTMLElement;
    expect(applyNoticeToField(field, NOTICE)).toEqual({ status: "not_applied", reason: "editor_rejected_rewrite" });
    expect(field.textContent).toBe("Draft a reply");
    expect(applyNoticeToField(null, NOTICE)).toEqual({ status: "not_applied", reason: "no_field" });
  });
});

describe("organisational AI use notice: send", () => {
  const allow = (field: HTMLElement, promptText: string, resumeSubmission: () => void) => ({
    tier: "clear_negative" as const, decision: "allow" as const, reasonCodes: [], inputSignalTypes: [], redactedPreview: "",
    promptText, fileMeta: [], resumeSubmission, promptField: field,
  });

  it("adds the notice just before an allowed prompt is sent and records that it was applied", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    field.value = "What is our travel policy?";
    const sendMessage = installChrome();
    __contentScriptTestHooks.setAiUseNotice({ text: NOTICE, policyVersion: "pv1", platformMode: "enforce" });
    let valueAtSend = "";
    const resume = vi.fn(() => { valueAtSend = field.value; });
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: true, text: NOTICE }), "chatgpt.com", allow(field, field.value, resume));
    await flush();
    expect(resume).toHaveBeenCalledTimes(1);
    expect(valueAtSend).toBe(`What is our travel policy?\n\n${NOTICE}`);
    const event = telemetry(sendMessage).find((item) => item.event_type === "ai_use_notice");
    expect(event?.action_taken).toBe("applied");
    expect(event?.input_signal_types).toContain("ai_use_notice_applied");
    expect(JSON.stringify(event)).not.toContain("travel policy");
  });

  it("still sends when the editor refuses the notice, and records the miss", async () => {
    document.body.innerHTML = `<div class="ProseMirror" contenteditable="true" id="prompt-textarea">What is our travel policy?</div>`;
    const field = document.getElementById("prompt-textarea") as HTMLElement;
    const sendMessage = installChrome();
    __contentScriptTestHooks.setAiUseNotice({ text: NOTICE, policyVersion: "pv1", platformMode: "enforce" });
    const resume = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: true, text: NOTICE }), "chatgpt.com", allow(field, "What is our travel policy?", resume));
    await flush();
    expect(resume).toHaveBeenCalledTimes(1);
    const event = telemetry(sendMessage).find((item) => item.event_type === "ai_use_notice");
    expect(event?.action_taken).toBe("not_applied");
    expect(event?.input_signal_types).toEqual(expect.arrayContaining(["ai_use_notice_not_applied", "ai_use_notice_failed:editor_rejected_rewrite"]));
  });

  it("adds nothing when the notice is off", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.getElementById("prompt-textarea") as HTMLTextAreaElement;
    field.value = "Hello";
    const sendMessage = installChrome();
    const resume = vi.fn();
    await __contentScriptTestHooks.handleDecision(makePolicy({ enabled: false, text: NOTICE }), "chatgpt.com", allow(field, "Hello", resume));
    await flush();
    expect(field.value).toBe("Hello");
    expect(resume).toHaveBeenCalledTimes(1);
    expect(telemetry(sendMessage).some((item) => item.event_type === "ai_use_notice")).toBe(false);
  });
});
