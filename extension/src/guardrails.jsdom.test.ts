// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { redactSensitivePreview, sanitizeTelemetryPayload } from "./content-redaction";
import { __contentScriptTestHooks } from "./content-script";
import {
  classifyPasteTimeoutFallback,
  installDataTransferHooks,
  isHawkRedispatchedEvent,
  resolveUnverifiedContentDecision,
} from "./interactions/data-transfer-hooks";
import { installInputGuard, type InputGuardAction } from "./interactions/input-guard";
import { installOutputGuard } from "./interactions/output-guard";
import {
  fileConfirmationBudgetMs,
  serverConfirmationBudgetMs,
  serverConfirmationRequired,
  type ExtensionPolicy,
} from "./policy-sync";

// Obviously fake test values.
const FAKE_SK_KEY = "sk-hawkfaketestkey0000000000000000";
const FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

function makePolicy(overrides: Partial<ExtensionPolicy["interaction_rules"]> = {}, mode: "enforce" | "discovery" = "enforce"): ExtensionPolicy {
  return {
    tenant_id: "t1",
    platform_mode: mode,
    policy_version: "pv1",
    approved_domains: ["chatgpt.com"],
    blocked_domains: [],
    warn_domains: [],
    critical_domains: [],
    unknown_domain_behavior: "warn",
    interaction_rules: {
      input_checks_enabled: true,
      output_checks_enabled: true,
      sensitive_patterns: [],
      blocked_keywords: ["internal codename falcon"],
      high_risk_terms: [],
      hold_for_backend_on_ambiguous: true,
      backend_allow_confirmation_enabled: true,
      backend_confirmation_timeout_ms: 800,
      file_confirmation_timeout_ms: 2500,
      unknown_content_action: "warn",
      ...overrides,
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: {
      enabled: false,
      copy_export_rules: [],
    } as unknown as ExtensionPolicy["intent_aware_action_control"],
  };
}

// jsdom has no DataTransfer / DragEvent: a minimal stand-in, as the browser provides them.
class FakeDataTransfer {
  private list: File[] = [];
  readonly types = ["Files"];
  readonly items = {
    add: (file: File) => {
      this.list.push(file);
    },
  };
  get files(): File[] {
    return this.list;
  }
}

function fileDropEvent(files: File[]): Event {
  const event = new Event("drop", { bubbles: true, cancelable: true });
  const transfer = {
    files: Object.assign([...files], { length: files.length }),
    items: Object.assign(files.map((file) => ({ kind: "file", type: file.type, getAsFile: () => file })), { length: files.length }),
    types: ["Files"],
  };
  Object.defineProperty(event, "dataTransfer", { value: transfer });
  return event;
}

function textPasteEvent(text: string): Event {
  const event = new Event("paste", { bubbles: true, cancelable: true });
  Object.defineProperty(event, "clipboardData", {
    value: { getData: (type: string) => (type === "text/plain" ? text : ""), files: [], items: [], types: ["text/plain"] },
  });
  return event;
}

async function flush(times = 20): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

type HookCalls = {
  telemetry: Array<Record<string, unknown>>;
  checks: Array<Record<string, unknown>>;
  warns: Array<Record<string, unknown>>;
  blocks: Array<Record<string, unknown>>;
  notices: Array<Record<string, unknown>>;
};

function installHooks(
  policy: ExtensionPolicy,
  check: (payload: Record<string, unknown>) => Promise<any>,
  warnChoice: "continue" | "cancel" = "continue",
): { calls: HookCalls; dispose: () => void } {
  const calls: HookCalls = { telemetry: [], checks: [], warns: [], blocks: [], notices: [] };
  const dispose = installDataTransferHooks({
    domain: "chatgpt.com",
    policy,
    onTelemetry: async (payload) => {
      calls.telemetry.push(payload);
    },
    onWarn: async (input) => {
      calls.warns.push(input as unknown as Record<string, unknown>);
      return warnChoice;
    },
    onBlock: async (input) => {
      calls.blocks.push(input as unknown as Record<string, unknown>);
    },
    onNotice: (input) => {
      calls.notices.push(input);
    },
    onRequireJustification: async () => ({ action: "cancel" }),
    onDataTransferCheck: async (payload) => {
      calls.checks.push(payload as unknown as Record<string, unknown>);
      return check(payload as unknown as Record<string, unknown>);
    },
    onDataTransferJustify: async () => ({ decision: "block", reason_code: "x", explanation: "x", recommended_action: "x" }),
  });
  return { calls, dispose };
}

function serverDecision(decision: string, extra: Record<string, unknown> = {}) {
  return {
    decision,
    reason_code: `server_${decision}`,
    explanation: `server said ${decision}`,
    recommended_action: "continue",
    justification_required: false,
    policy_version: "pv1",
    platform_mode: "enforce",
    ...extra,
  };
}

// jsdom's Blob has no text()/arrayBuffer(): read through FileReader, as the browser would.
function readBlob(blob: Blob, as: "text" | "buffer"): Promise<any> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    if (as === "text") reader.readAsText(blob);
    else reader.readAsArrayBuffer(blob);
  });
}
if (!(Blob.prototype as any).text) {
  (Blob.prototype as any).text = function text(this: Blob) {
    return readBlob(this, "text");
  };
}
if (!(Blob.prototype as any).arrayBuffer) {
  (Blob.prototype as any).arrayBuffer = function arrayBuffer(this: Blob) {
    return readBlob(this, "buffer");
  };
}

beforeEach(() => {
  document.body.innerHTML = "";
  document.getElementById("ai-control-plane-protection-inactive-banner")?.remove();
  document.getElementById("ai-control-plane-block-action-banner")?.remove();
  (globalThis as any).DataTransfer = FakeDataTransfer;
});

afterEach(() => {
  vi.useRealTimers();
  delete (globalThis as any).DataTransfer;
  delete (globalThis as any).chrome;
});

describe("policy helpers", () => {
  it("requires server confirmation in enforce mode only, with the latency budgets", () => {
    expect(serverConfirmationRequired(makePolicy())).toBe(true);
    expect(serverConfirmationRequired(makePolicy({}, "discovery"))).toBe(false);
    expect(serverConfirmationRequired(makePolicy({ backend_allow_confirmation_enabled: false }))).toBe(false);
    expect(serverConfirmationBudgetMs(makePolicy())).toBe(800);
    expect(serverConfirmationBudgetMs(makePolicy({ backend_confirmation_timeout_ms: undefined }))).toBe(1500);
    expect(fileConfirmationBudgetMs(makePolicy())).toBe(2500);
  });

  it("fails a timed-out paste to an AI site closed in enforce mode", () => {
    expect(classifyPasteTimeoutFallback({
      destination_surface_type: "ai_tool",
      source_classification_hint: "public",
      sensitive: false,
      platform_mode: "enforce",
      server_confirmation_required: true,
    })).toBe("block");
    expect(classifyPasteTimeoutFallback({
      destination_surface_type: "ai_tool",
      source_classification_hint: "public",
      sensitive: false,
      platform_mode: "discovery",
      server_confirmation_required: false,
    })).toBe("warn");
  });
});

describe("telemetry never carries raw content", () => {
  it("masks secrets in previews and strips file content", () => {
    const preview = redactSensitivePreview(`my key ${FAKE_SK_KEY} and ${FAKE_AWS_KEY}`);
    expect(preview).not.toContain(FAKE_SK_KEY);
    expect(preview).not.toContain(FAKE_AWS_KEY);
    const safe = sanitizeTelemetryPayload({
      event_type: "file_upload_detected",
      raw_prompt: FAKE_SK_KEY,
      pasted_text: FAKE_SK_KEY,
      prompt_preview_redacted: `p ${FAKE_SK_KEY}`,
      file_meta: [{ name: "a.txt", size: 10, type: "text/plain", text_preview: FAKE_SK_KEY, content_b64: "QUJD", content_sha256: "ab" }],
      source_context: { copied_text_preview_redacted: FAKE_AWS_KEY, pasted_text: FAKE_AWS_KEY },
    });
    const text = JSON.stringify(safe);
    expect(text).not.toContain(FAKE_SK_KEY);
    expect(text).not.toContain(FAKE_AWS_KEY);
    expect(text).not.toContain("QUJD");
    expect((safe.file_meta as Array<Record<string, unknown>>)[0]).toEqual({ name: "a.txt", size: 10, type: "text/plain", content_sha256: "ab" });
  });
});

describe("input guard with server confirmation (jsdom)", () => {
  function setupComposer(text: string): HTMLTextAreaElement {
    document.body.innerHTML = `<form><textarea id="prompt-textarea"></textarea><button type="submit" aria-label="Send">Send</button></form>`;
    const textarea = document.querySelector("textarea") as HTMLTextAreaElement;
    textarea.value = text;
    textarea.focus();
    return textarea;
  }

  it("holds a locally clean prompt for the server in enforce mode", async () => {
    const textarea = setupComposer("summarise our quarterly plan");
    const decisions: InputGuardAction[] = [];
    const dispose = installInputGuard({
      domain: "chatgpt.com",
      policy: makePolicy(),
      requireServerConfirmation: true,
      onDecision: async (action) => {
        decisions.push(action);
      },
    });
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    textarea.dispatchEvent(enter);
    await flush();
    expect(enter.defaultPrevented).toBe(true);
    expect(decisions).toHaveLength(1);
    expect(decisions[0].decision).toBe("allow");
    expect(decisions[0].tier).toBe("clear_negative");
    dispose();
  });

  it("lets a clean prompt through natively when server confirmation is off", async () => {
    const textarea = setupComposer("summarise our quarterly plan");
    const decisions: InputGuardAction[] = [];
    const dispose = installInputGuard({
      domain: "chatgpt.com",
      policy: makePolicy({ backend_allow_confirmation_enabled: false }),
      requireServerConfirmation: false,
      onDecision: async (action) => {
        decisions.push(action);
      },
    });
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    textarea.dispatchEvent(enter);
    await flush();
    expect(enter.defaultPrevented).toBe(false);
    dispose();
  });

  it("still blocks an obvious secret locally and redacts its preview", async () => {
    const textarea = setupComposer(`deploy with ${FAKE_SK_KEY}`);
    const decisions: InputGuardAction[] = [];
    const dispose = installInputGuard({
      domain: "chatgpt.com",
      policy: makePolicy(),
      requireServerConfirmation: true,
      onDecision: async (action) => {
        decisions.push(action);
      },
    });
    textarea.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    await flush();
    expect(decisions[0].decision).toBe("block");
    expect(decisions[0].redactedPreview).not.toContain(FAKE_SK_KEY);
    dispose();
  });
});

describe("server confirmation latency budget", () => {
  it("rejects once the budget is spent", async () => {
    vi.useFakeTimers();
    const pending = __contentScriptTestHooks.withLatencyBudget(new Promise(() => undefined), 800);
    const assertion = expect(pending).rejects.toThrow(/800 ms budget/);
    await vi.advanceTimersByTimeAsync(801);
    await assertion;
  });

  it("blocks a prompt in enforce mode when the server does not answer in time, and keeps it in the composer", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea">quarterly plan</textarea>`;
    const sendMessage = vi.fn((message: Record<string, unknown>, callback: (response: unknown) => void) => {
      if (message.type === "TELEMETRY_EVENT") callback({ ok: true });
      // INTERACTION_EVALUATE never answers.
    });
    (globalThis as any).chrome = { runtime: { id: "hawk-test", lastError: null, sendMessage } };
    const resumeSubmission = vi.fn();
    const handling = __contentScriptTestHooks.handleDecision(makePolicy({ backend_confirmation_timeout_ms: 200 }), "chatgpt.com", {
      tier: "clear_negative",
      decision: "allow",
      reasonCodes: [],
      inputSignalTypes: [],
      redactedPreview: "quarterly plan",
      promptText: "quarterly plan",
      fileMeta: [],
      resumeSubmission,
    });
    await handling;
    expect(resumeSubmission).not.toHaveBeenCalled();
    const banner = document.getElementById("ai-control-plane-block-action-banner");
    expect(banner?.textContent || "").toContain("within 200 ms");
    expect((document.querySelector("textarea") as HTMLTextAreaElement).value).toBe("quarterly plan");
    const blocked = sendMessage.mock.calls
      .map(([message]) => message as Record<string, any>)
      .find((message) => message.type === "TELEMETRY_EVENT" && message.payload?.event_type === "prompt_blocked");
    expect(blocked?.payload.action_taken).toBe("backend_confirmation_timeout_block");
  });
});

describe("paste goes to the server with its full text, telemetry does not", () => {
  it("sends the pasted text on the evaluation call only", async () => {
    document.body.innerHTML = `<div contenteditable="true" id="prompt-textarea"></div>`;
    const field = document.getElementById("prompt-textarea") as HTMLElement;
    field.focus();
    const pasted = `notes for the demo ${FAKE_AWS_KEY}`;
    const { calls, dispose } = installHooks(makePolicy(), async () => serverDecision("block"));
    const event = textPasteEvent(pasted);
    field.dispatchEvent(event);
    await flush();
    expect(event.defaultPrevented).toBe(true);
    expect(calls.checks[0]?.pasted_text).toBe(pasted);
    expect(JSON.stringify(calls.telemetry)).not.toContain(FAKE_AWS_KEY);
    expect(calls.blocks).toHaveLength(1);
    dispose();
  });

  it("blocks with a clear message when the paste check times out in enforce mode", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const field = document.querySelector("textarea") as HTMLTextAreaElement;
    field.focus();
    const { calls, dispose } = installHooks(makePolicy(), async () => {
      throw new Error("budget exceeded");
    });
    field.dispatchEvent(textPasteEvent("plain public text"));
    await flush();
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain("could not check this paste with the server in time");
    dispose();
  });
});

describe("drag-drop and images go to the server and the original drop proceeds", () => {
  function setupDropZone(): { zone: HTMLElement; received: Array<File[]> } {
    document.body.innerHTML = `<form><div id="drop-zone"><textarea id="prompt-textarea"></textarea></div></form>`;
    const zone = document.getElementById("drop-zone") as HTMLElement;
    const received: Array<File[]> = [];
    // The page's own (React-style) drop handler: reads event.dataTransfer.files and calls preventDefault.
    zone.addEventListener("drop", (event) => {
      const transfer = (event as unknown as { dataTransfer?: { files?: ArrayLike<File> } }).dataTransfer;
      received.push(Array.from(transfer?.files || []));
      event.preventDefault();
    });
    return { zone, received };
  }

  it("re-sends an allowed dropped file to the page instead of asking for a re-attach", async () => {
    const { zone, received } = setupDropZone();
    const file = new File(["meeting notes"], "notes.txt", { type: "text/plain" });
    const { calls, dispose } = installHooks(makePolicy(), async () => serverDecision("allow"));
    const drop = fileDropEvent([file]);
    zone.dispatchEvent(drop);
    expect(drop.defaultPrevented).toBe(true);
    expect(received).toHaveLength(0);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(received).toHaveLength(1);
    expect(received[0][0]).toBe(file);
    expect(calls.warns).toHaveLength(0);
    expect(calls.notices).toHaveLength(0);
    // The evaluation call had the content; telemetry has only the structural fields.
    const checkedMeta = (calls.checks[0].file_meta as Array<Record<string, unknown>>)[0];
    expect(checkedMeta.text_preview).toBe("meeting notes");
    for (const payload of calls.telemetry) {
      for (const item of (payload.file_meta as Array<Record<string, unknown>>) || []) {
        expect(item.text_preview).toBeUndefined();
        expect(item.content_b64).toBeUndefined();
        expect(item.name).toBe("notes.txt");
      }
    }
    dispose();
  });

  it("sends a dropped image to the server and asks for a justification (Block mode) when it cannot be read", async () => {
    const { zone, received } = setupDropZone();
    const image = new File([new Uint8Array([137, 80, 78, 71, 0, 0, 0, 0])], "screenshot.png", { type: "image/png" });
    const { calls, dispose } = installHooks(makePolicy(), async () => serverDecision("allow", { content_unverified: true }));
    try {
      zone.dispatchEvent(fileDropEvent([image]));
      await flush();
      const checkedMeta = (calls.checks[0].file_meta as Array<Record<string, unknown>>)[0];
      expect(checkedMeta.content_b64).toBeTruthy();
      // Not a click-through warning: the person must give a reason (the harness cancels), so nothing reaches the page.
      expect(calls.warns).toHaveLength(0);
      expect(received).toHaveLength(0);
      expect(JSON.stringify(calls.telemetry)).toContain("require_justification_cancel");
      expect(JSON.stringify(calls.telemetry)).not.toContain(String(checkedMeta.content_b64));
    } finally {
      dispose();
    }
  });

  it("warns on an unreadable image in Monitor (legacy discovery), where the upload goes anyway", async () => {
    const { zone, received } = setupDropZone();
    const image = new File([new Uint8Array([137, 80, 78, 71, 0, 0, 0, 0])], "screenshot.png", { type: "image/png" });
    expect(resolveUnverifiedContentDecision(
      { decision: "allow", reason_code: "ok", explanation: "ok", content_unverified: true },
      makePolicy({}, "discovery"),
    ).decision).toBe("warn");
    const { calls, dispose } = installHooks(makePolicy({}, "discovery"), async () => serverDecision("allow"));
    try {
      zone.dispatchEvent(fileDropEvent([image]));
      await flush();
      // Monitor does not hold the drop at all.
      expect(calls.checks).toHaveLength(0);
      expect(received).toHaveLength(1);
    } finally {
      dispose();
    }
  });

  it("blocks an unreadable image when the policy's unknown-content action is block", async () => {
    const { zone, received } = setupDropZone();
    const image = new File([new Uint8Array([1, 2, 3])], "photo.png", { type: "image/png" });
    const { calls, dispose } = installHooks(
      makePolicy({ unknown_content_action: "block" }),
      async () => serverDecision("allow", { content_unverified: true }),
    );
    zone.dispatchEvent(fileDropEvent([image]));
    await flush();
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain("could not read the text");
    expect(received).toHaveLength(0);
    dispose();
  });

  it("fails closed in enforce mode when the server check of a dropped image times out", async () => {
    const { zone, received } = setupDropZone();
    const image = new File([new Uint8Array([1, 2, 3])], "photo.png", { type: "image/png" });
    const { calls, dispose } = installHooks(makePolicy(), async () => {
      throw new Error("budget exceeded");
    });
    zone.dispatchEvent(fileDropEvent([image]));
    await flush();
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain("in time");
    expect(received).toHaveLength(0);
    dispose();
  });

  it("tells the person to attach the file when the page does not take the re-sent drop", async () => {
    document.body.innerHTML = `<textarea id="prompt-textarea"></textarea>`;
    const file = new File(["meeting notes"], "notes.txt", { type: "text/plain" });
    const { calls, dispose } = installHooks(makePolicy(), async () => serverDecision("allow"));
    (document.querySelector("textarea") as HTMLElement).dispatchEvent(fileDropEvent([file]));
    await flush();
    expect(calls.notices).toHaveLength(1);
    expect(String(calls.notices[0].message)).toContain("Attach it again");
    dispose();
  });

  it("marks only Hawk's re-sent events as re-sent", () => {
    expect(isHawkRedispatchedEvent(new Event("drop"))).toBe(false);
  });

  it("resolves an unreadable file to the configured action", () => {
    const base = { decision: "allow", reason_code: "ok", explanation: "ok", content_unverified: true };
    expect(resolveUnverifiedContentDecision(base, makePolicy()).decision).toBe("require_justification");
    expect(resolveUnverifiedContentDecision(base, makePolicy({}, "discovery")).decision).toBe("warn");
    expect(resolveUnverifiedContentDecision(base, makePolicy({ unknown_content_action: "block" })).decision).toBe("block");
    expect(resolveUnverifiedContentDecision(base, makePolicy({ unknown_content_action: "allow" })).decision).toBe("allow");
    expect(resolveUnverifiedContentDecision({ ...base, content_unverified: false }, makePolicy()).reason_code).toBe("ok");
    // A warning does not let unchecked (cut off, too large) content through either; a block stays a block.
    const warned = { ...base, decision: "warn" };
    expect(resolveUnverifiedContentDecision(warned, makePolicy()).decision).toBe("require_justification");
    expect(resolveUnverifiedContentDecision(warned, makePolicy({ unknown_content_action: "allow" }))).toEqual(warned);
    expect(resolveUnverifiedContentDecision({ ...base, decision: "block" }, makePolicy()).decision).toBe("block");
  });
});

describe("output guard (jsdom)", () => {
  it("evaluates a streamed answer once it settles and flags it once, without its text", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = `<main><div data-message-author-role="assistant" data-message-id="m1"></div></main>`;
    const message = document.querySelector("[data-message-id='m1']") as HTMLElement;
    const flags: Array<Record<string, unknown>> = [];
    const dispose = installOutputGuard({
      domain: "chatgpt.com",
      policy: makePolicy(),
      settleMs: 500,
      onFlag: async (flag) => {
        flags.push(flag as unknown as Record<string, unknown>);
      },
    });
    for (const token of ["The ", "internal ", "codename ", "falcon ", "is ", "secret."]) {
      message.append(document.createTextNode(token));
      await vi.advanceTimersByTimeAsync(100);
    }
    expect(flags).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(600);
    expect(flags).toHaveLength(1);
    expect(flags[0].messageKey).toBe("m1");
    expect(JSON.stringify(flags[0])).not.toContain("falcon");
    // More tokens or re-renders of the same answer: no second event or banner.
    message.append(document.createTextNode(" More internal codename falcon."));
    await vi.advanceTimersByTimeAsync(1000);
    expect(flags).toHaveLength(1);
    dispose();
  });

  it("flags separate answers separately and ignores Hawk's own banners", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = `<div data-message-id="a1"></div><div data-message-id="a2"></div><div id="ai-control-plane-warn-banner"></div>`;
    const flags: Array<Record<string, unknown>> = [];
    const dispose = installOutputGuard({
      domain: "chatgpt.com",
      policy: makePolicy(),
      settleMs: 200,
      onFlag: async (flag) => {
        flags.push(flag as unknown as Record<string, unknown>);
      },
    });
    (document.getElementById("ai-control-plane-warn-banner") as HTMLElement).textContent = "internal codename falcon";
    (document.querySelector("[data-message-id='a1']") as HTMLElement).textContent = "internal codename falcon";
    (document.querySelector("[data-message-id='a2']") as HTMLElement).textContent = "internal codename falcon again";
    await vi.advanceTimersByTimeAsync(300);
    expect(flags.map((flag) => flag.messageKey).sort()).toEqual(["a1", "a2"]);
    dispose();
  });
});

describe("protection not active (jsdom)", () => {
  it("shows a persistent sign-in banner on AI sites and reports the state", async () => {
    const sent: Array<Record<string, unknown>> = [];
    (globalThis as any).chrome = {
      runtime: {
        id: "hawk-test",
        lastError: null,
        sendMessage: (message: Record<string, unknown>, callback: (response: unknown) => void) => {
          sent.push(message);
          callback({ ok: true });
        },
      },
      storage: { local: { get: async () => ({}) }, managed: { get: async () => ({}) } },
    };
    await __contentScriptTestHooks.reportProtectionInactive("chatgpt.com", true);
    const banner = document.getElementById("ai-control-plane-protection-inactive-banner");
    expect(banner?.textContent || "").toContain("Hawk AI protection is not active");
    expect(banner?.textContent || "").toContain("sign in");
    expect(sent).toContainEqual(expect.objectContaining({ type: "PROTECTION_STATE", active: false, reason: "not_signed_in" }));
    (banner?.querySelector("button") as HTMLButtonElement).click();
    expect(sent).toContainEqual(expect.objectContaining({ type: "OPEN_OPTIONS" }));
  });

  it("does not show the banner on non-AI sites", async () => {
    (globalThis as any).chrome = {
      runtime: { id: "hawk-test", lastError: null, sendMessage: (_m: unknown, cb: (r: unknown) => void) => cb({ ok: true }) },
      storage: { local: { get: async () => ({}) }, managed: { get: async () => ({}) } },
    };
    await __contentScriptTestHooks.reportProtectionInactive("example.org", true);
    expect(document.getElementById("ai-control-plane-protection-inactive-banner")).toBeNull();
  });
});
