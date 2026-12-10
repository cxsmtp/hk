// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
//
// File uploads that policy blocks must never reach the page, on a ChatGPT-like page: the "+" button that clicks a
// hidden file input (also created on demand, inside a shadow root, or never added to the page), drag and drop,
// pasting files into the ProseMirror composer, showOpenFilePicker, a file attached while the extension is starting,
// and the server check failing. In Block mode, and in Mask mode, where a file cannot be masked.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { __contentScriptTestHooks } from "./content-script";
import { buildRuntimeControlFileMeta, FILE_INPUT_ARMED_EVENT, installDataTransferHooks } from "./interactions/data-transfer-hooks";
import { CUSTOMER_ROWS, makeDocx, makePdf } from "./interactions/document-text.fixtures";
import { installEarlyUploadHold } from "./interactions/early-upload-hold";
import { FILE_INPUT_ARMED_EVENT as PAGE_WORLD_ARMED_EVENT, installFilePickerHook } from "./page-world/file-picker-hook";
import {
  fileDecisionUnderMode,
  fileUploadsEnforced,
  MASK_MODE_FILE_BLOCK_MESSAGE,
  policyForHost,
  type ExtensionPolicy,
  type ProtectionMode,
} from "./policy-sync";

function makePolicy(mode: ProtectionMode, rules: Partial<ExtensionPolicy["interaction_rules"]> = {}): ExtensionPolicy {
  return {
    tenant_id: "t1",
    platform_mode: mode === "block" ? "enforce" : "discovery",
    protection_mode: mode,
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
      backend_confirmation_timeout_ms: 800,
      file_confirmation_timeout_ms: 2500,
      unknown_content_action: "warn",
      ...rules,
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: { enabled: false, copy_export_rules: [] } as unknown as ExtensionPolicy["intent_aware_action_control"],
  };
}

// jsdom has no DataTransfer: a minimal stand-in, as the browser provides it.
class FakeDataTransfer {
  private list: File[] = [];
  readonly types = ["Files"];
  readonly items = { add: (file: File) => void this.list.push(file) };
  get files(): File[] {
    return this.list;
  }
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
if (!(Blob.prototype as any).text) (Blob.prototype as any).text = function text(this: Blob) { return readBlob(this, "text"); };
if (!(Blob.prototype as any).arrayBuffer) (Blob.prototype as any).arrayBuffer = function arrayBuffer(this: Blob) { return readBlob(this, "buffer"); };

/**
 * File inputs that behave like the browser's: input.files is what the person picked, `value = ""` clears it, and a
 * page (or Hawk) can set input.files from a DataTransfer. jsdom accepts only a real FileList, which tests cannot make.
 */
const pickedFiles = new WeakMap<HTMLInputElement, File[]>();
const nativeFiles = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "files")!;
const nativeValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!;
beforeAll(() => {
  Object.defineProperty(HTMLInputElement.prototype, "files", {
    configurable: true,
    get(this: HTMLInputElement) {
      if (this.type !== "file") return nativeFiles.get!.call(this);
      const files = pickedFiles.get(this) || [];
      return Object.assign([...files], { item: (index: number) => files[index] || null });
    },
    set(this: HTMLInputElement, value: ArrayLike<File> | null) {
      if (this.type !== "file") return nativeFiles.set!.call(this, value);
      pickedFiles.set(this, Array.from(value || []));
    },
  });
  Object.defineProperty(HTMLInputElement.prototype, "value", {
    configurable: true,
    get(this: HTMLInputElement) {
      if (this.type !== "file") return nativeValue.get!.call(this);
      const files = pickedFiles.get(this) || [];
      return files[0] ? `C:\\fakepath\\${files[0].name}` : "";
    },
    set(this: HTMLInputElement, value: string) {
      if (this.type !== "file") return nativeValue.set!.call(this, value);
      if (value === "") pickedFiles.set(this, []);
    },
  });
});
afterAll(() => {
  Object.defineProperty(HTMLInputElement.prototype, "files", nativeFiles);
  Object.defineProperty(HTMLInputElement.prototype, "value", nativeValue);
});

type Pickable = HTMLInputElement & { pick: (files: File[]) => void };

/** The person picks files in the input's picker: the browser sets input.files and fires "input" then "change". */
function pickable(input: HTMLInputElement): Pickable {
  return Object.assign(input, {
    pick(next: File[]) {
      pickedFiles.set(input, [...next]);
      input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    },
  });
}

function transferOf(files: File[]) {
  return {
    files: Object.assign([...files], { length: files.length }),
    items: Object.assign(files.map((file) => ({ kind: "file", type: file.type, getAsFile: () => file })), { length: files.length }),
    types: ["Files"],
    getData: () => "",
  };
}

function dropEvent(files: File[]): Event {
  const event = new Event("drop", { bubbles: true, cancelable: true, composed: true });
  Object.defineProperty(event, "dataTransfer", { value: transferOf(files) });
  return event;
}

function pasteEvent(files: File[]): Event {
  const event = new Event("paste", { bubbles: true, cancelable: true, composed: true });
  Object.defineProperty(event, "clipboardData", { value: transferOf(files) });
  return event;
}

function names(list: ArrayLike<File> | null | undefined): string[] {
  return Array.from(list || []).map((file) => file.name);
}

/**
 * A ChatGPT-like composer: React 17+ handles events with one listener per type on its root container, the "+" button
 * clicks a hidden input[type=file], and ProseMirror takes pasted files. `seen` is everything the page got.
 */
function chatgptPage() {
  document.body.innerHTML = `
    <div id="__next">
      <form>
        <div id="prompt-textarea" class="ProseMirror" contenteditable="true"></div>
        <button id="composer-plus-btn" type="button" aria-label="Add photos and files">+</button>
        <input id="upload-files" type="file" class="hidden" multiple tabindex="-1">
      </form>
    </div>`;
  const root = document.getElementById("__next")!;
  const input = pickable(document.getElementById("upload-files") as HTMLInputElement);
  const seen = { changes: [] as string[][], inputs: [] as string[][], drops: [] as string[][], pastes: [] as string[][], peeks: [] as string[][] };
  for (const type of ["change", "input"] as const) {
    root.addEventListener(type, (event) => {
      const target = event.target as HTMLInputElement;
      if (target.type !== "file") return;
      (type === "change" ? seen.changes : seen.inputs).push(names(target.files));
    });
  }
  // A page handler on the document too (some upload libraries listen there).
  document.addEventListener("change", (event) => {
    const target = event.target as HTMLInputElement;
    if (target.type === "file") seen.peeks.push(names(target.files));
  });
  root.addEventListener("drop", (event) => {
    event.preventDefault();
    seen.drops.push(names((event as DragEvent).dataTransfer?.files));
  });
  root.addEventListener("paste", (event) => {
    event.preventDefault();
    seen.pastes.push(names((event as ClipboardEvent).clipboardData?.files));
  });
  document.getElementById("composer-plus-btn")!.addEventListener("click", () => input.click());
  return { root, input, seen, composer: document.getElementById("prompt-textarea")! };
}

type Calls = {
  checks: Array<Record<string, any>>;
  blocks: Array<Record<string, any>>;
  warns: Array<Record<string, any>>;
  justifications: Array<Record<string, any>>;
  notices: Array<Record<string, any>>;
};

function serverDecision(decision: string, extra: Record<string, unknown> = {}) {
  return {
    decision,
    reason_code: `server_${decision}`,
    explanation: `Customer data found (server said ${decision}).`,
    recommended_action: "route_to_governance",
    justification_required: decision === "require_justification",
    policy_version: "pv1",
    platform_mode: "enforce",
    ...extra,
  };
}

let disposers: Array<() => void> = [];

function installHooks(
  mode: ProtectionMode,
  check: (payload: Record<string, any>) => Promise<any> | any,
  options: { justification?: "cancel" | "submit"; warnChoice?: "continue" | "cancel"; rules?: Partial<ExtensionPolicy["interaction_rules"]> } = {},
): Calls {
  const calls: Calls = { checks: [], blocks: [], warns: [], justifications: [], notices: [] };
  const policy = policyForHost(makePolicy(mode, options.rules), "chatgpt.com");
  const dispose = installDataTransferHooks({
    domain: "chatgpt.com",
    policy,
    onTelemetry: async () => undefined,
    onWarn: async (input) => {
      calls.warns.push(input as any);
      return options.warnChoice || "continue";
    },
    onBlock: async (input) => {
      calls.blocks.push(input as any);
    },
    onNotice: (input) => calls.notices.push(input as any),
    onRequireJustification: async (input) => {
      calls.justifications.push(input as any);
      return options.justification === "submit"
        ? { action: "submit", justification: "Approved customer analysis" }
        : { action: "cancel" };
    },
    onDataTransferCheck: async (payload) => {
      calls.checks.push(payload as any);
      return check(payload as any);
    },
    onDataTransferJustify: async () => ({ decision: "allow", reason_code: "justification_accepted", explanation: "ok", recommended_action: "monitor" }),
  });
  disposers.push(dispose);
  return calls;
}

async function flush(times = 30): Promise<void> {
  for (let i = 0; i < times; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

// The local checks let this through, so the server's verdict (customer data it found) decides.
const customerNote = () => new File(["Review notes for our largest client"], "meeting-notes.txt", { type: "text/plain" });
const customerCsv = () => new File([CUSTOMER_ROWS.join("\n")], "customers.csv", { type: "text/csv" });
const customerPdf = () => new File([makePdf(CUSTOMER_ROWS).buffer as ArrayBuffer], "q3-customers.pdf", { type: "application/pdf" });
const customerDocx = () => new File([makeDocx(CUSTOMER_ROWS).buffer as ArrayBuffer], "q3-customers.docx", {
  type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
});

beforeEach(() => {
  (globalThis as any).DataTransfer = FakeDataTransfer;
});

afterEach(() => {
  for (const dispose of disposers.splice(0)) dispose();
  delete (globalThis as any).DataTransfer;
  delete (globalThis as any).chrome;
  document.body.innerHTML = "";
});

describe("the mode for files", () => {
  it("holds files in Mask and Block; Monitor allows and records", () => {
    expect(fileUploadsEnforced(makePolicy("block"))).toBe(true);
    expect(fileUploadsEnforced(makePolicy("mask"))).toBe(true);
    expect(fileUploadsEnforced(makePolicy("monitor"))).toBe(false);
    expect(fileDecisionUnderMode(makePolicy("mask"), "block")).toBe("block");
    expect(fileDecisionUnderMode(makePolicy("mask"), "require_justification")).toBe("require_justification");
    expect(fileDecisionUnderMode(makePolicy("monitor"), "block")).toBe("allow");
  });
});

describe("Mask mode keeps a sensitive file blocked (a file cannot be masked)", () => {
  it("blocks it from the + button's hidden input before ChatGPT's handlers see the files", async () => {
    const page = chatgptPage();
    const calls = installHooks("mask", () => serverDecision("block"));
    document.getElementById("composer-plus-btn")!.click();
    page.input.pick([customerNote()]);
    // Held synchronously: neither React's root listener, the document listener nor an "input" listener got the files,
    // and the input is empty while the check runs.
    expect(page.seen.changes).toEqual([]);
    expect(page.seen.inputs).toEqual([]);
    expect(page.seen.peeks).toEqual([]);
    expect(names(page.input.files)).toEqual([]);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain(MASK_MODE_FILE_BLOCK_MESSAGE);
    expect(calls.warns).toHaveLength(0);
    expect(page.seen.changes).toEqual([]);
    expect(names(page.input.files)).toEqual([]);
  });

  it("blocks a dropped file", async () => {
    const page = chatgptPage();
    const calls = installHooks("mask", () => serverDecision("block"));
    const drop = dropEvent([customerNote()]);
    page.composer.dispatchEvent(drop);
    expect(drop.defaultPrevented).toBe(true);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(String(calls.blocks[0]?.reason)).toContain("can't be masked");
    expect(page.seen.drops).toEqual([]);
  });

  it("blocks a file pasted into the composer", async () => {
    const page = chatgptPage();
    const calls = installHooks("mask", () => serverDecision("block"));
    page.composer.dispatchEvent(pasteEvent([customerNote()]));
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
    expect(page.seen.pastes).toEqual([]);
  });

  it("blocks a customer spreadsheet on the local check, without waiting for the server", async () => {
    const page = chatgptPage();
    const calls = installHooks("mask", () => serverDecision("allow"));
    page.input.pick([customerCsv()]);
    await flush();
    expect(calls.checks).toHaveLength(0);
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain(MASK_MODE_FILE_BLOCK_MESSAGE);
    expect(page.seen.changes).toEqual([]);
  });

  it("keeps a justification rule a justification prompt, not a click-through warning", async () => {
    const page = chatgptPage();
    const calls = installHooks("mask", () => serverDecision("require_justification"), { justification: "cancel" });
    page.input.pick([customerNote()]);
    await flush();
    expect(calls.justifications).toHaveLength(1);
    expect(calls.warns).toHaveLength(0);
    expect(page.seen.changes).toEqual([]);
  });

  it("hands an allowed file to the page once, with its files", async () => {
    const page = chatgptPage();
    installHooks("mask", () => serverDecision("allow"));
    page.input.pick([new File(["agenda"], "agenda.txt", { type: "text/plain" })]);
    expect(page.seen.changes).toEqual([]);
    await flush();
    expect(page.seen.changes).toEqual([["agenda.txt"]]);
    expect(page.seen.inputs).toEqual([["agenda.txt"]]);
  });

  it("Monitor lets the dropped file through to the page (allow and record)", async () => {
    const page = chatgptPage();
    const calls = installHooks("monitor", () => serverDecision("allow"));
    page.composer.dispatchEvent(dropEvent([customerNote()]));
    await flush();
    expect(calls.blocks).toHaveLength(0);
    expect(page.seen.drops).toEqual([["meeting-notes.txt"]]);
  });
});

describe("Block mode on a ChatGPT-like page", () => {
  it("checks and blocks a non-image file pasted into ProseMirror (it used to reach the page unchecked)", async () => {
    const page = chatgptPage();
    const calls = installHooks("block", () => serverDecision("block"));
    const paste = pasteEvent([customerDocx()]);
    page.composer.dispatchEvent(paste);
    expect(paste.defaultPrevented).toBe(true);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
    expect(page.seen.pastes).toEqual([]);
  });

  it("gates a hidden input the + menu renders on demand inside a shadow root", async () => {
    const page = chatgptPage();
    const calls = installHooks("block", () => serverDecision("block"));
    const host = document.createElement("div");
    page.root.append(host);
    const shadow = host.attachShadow({ mode: "open" });
    await flush(2);
    const late = pickable(document.createElement("input"));
    late.type = "file";
    const shadowSeen: string[][] = [];
    shadow.append(late);
    await flush(2);
    late.addEventListener("change", () => shadowSeen.push(names(late.files)));
    late.pick([customerNote()]);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
    expect(shadowSeen).toEqual([]);
  });

  it("gates an input added later inside a shadow root that existed before the checks were installed", async () => {
    const page = chatgptPage();
    const host = document.createElement("div");
    host.attachShadow({ mode: "open" });
    page.root.append(host);
    await flush(2);
    const calls = installHooks("block", () => serverDecision("block"));
    const late = pickable(document.createElement("input"));
    late.type = "file";
    host.shadowRoot!.append(late);
    await flush(2);
    late.pick([customerNote()]);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
  });

  it("gates a file input the page never adds to the document (announced by the page-world hook)", async () => {
    chatgptPage();
    installFilePickerHook(window);
    const calls = installHooks("block", () => serverDecision("block"));
    const detached = pickable(document.createElement("input"));
    detached.type = "file";
    const got: string[][] = [];
    detached.addEventListener("change", () => got.push(names(detached.files)));
    detached.click();
    detached.pick([customerNote()]);
    await flush();
    expect(calls.checks).toHaveLength(1);
    expect(calls.blocks).toHaveLength(1);
    expect(got).toEqual([]);
    expect(PAGE_WORLD_ARMED_EVENT).toBe(FILE_INPUT_ARMED_EVENT);
  });

  it("checks files from showOpenFilePicker: a blocked pick reads as a cancelled picker", async () => {
    chatgptPage();
    const file = customerNote();
    const scope = { showOpenFilePicker: vi.fn(async () => [{ getFile: async () => file }]) } as any;
    // The hook patches the page's window; a stand-in scope keeps the test's jsdom window untouched.
    Object.assign(scope, { HTMLInputElement: undefined });
    installFilePickerHook(scope);
    const blocked = installHooks("block", () => serverDecision("block"));
    await expect(scope.showOpenFilePicker()).rejects.toMatchObject({ name: "AbortError" });
    expect(blocked.blocks).toHaveLength(1);
  });

  it("returns the handles from showOpenFilePicker when the check allows the files", async () => {
    chatgptPage();
    const file = new File(["agenda"], "agenda.txt", { type: "text/plain" });
    const handles = [{ getFile: async () => file }];
    const scope = { showOpenFilePicker: vi.fn(async () => handles), HTMLInputElement: undefined } as any;
    installFilePickerHook(scope);
    const calls = installHooks("block", () => serverDecision("allow"));
    await expect(scope.showOpenFilePicker()).resolves.toBe(handles);
    expect(calls.checks).toHaveLength(1);
  });

  it("asks for a justification, not a click-through warning, when the file's text cannot be read", async () => {
    const page = chatgptPage();
    const calls = installHooks("block", () => serverDecision("allow", { content_unverified: true }), { justification: "cancel" });
    page.input.pick([new File([new Uint8Array([1, 2, 3])], "scan.pdf", { type: "application/pdf" })]);
    await flush();
    expect(calls.warns).toHaveLength(0);
    expect(calls.justifications).toHaveLength(1);
    expect(page.seen.changes).toEqual([]);
  });

  it("blocks the file when the server check fails", async () => {
    const page = chatgptPage();
    const calls = installHooks("block", () => {
      throw new Error("data_transfer_check_unavailable");
    });
    page.input.pick([customerNote()]);
    await flush();
    expect(calls.blocks).toHaveLength(1);
    expect(String(calls.blocks[0].reason)).toContain("not uploaded");
    expect(page.seen.changes).toEqual([]);
  });

  it("holds a file attached before the checks are installed, then checks and blocks it", async () => {
    const page = chatgptPage();
    const hold = installEarlyUploadHold();
    page.input.pick([customerNote()]);
    page.composer.dispatchEvent(dropEvent([customerNote()]));
    expect(hold.heldCount()).toBe(2);
    expect(page.seen.changes).toEqual([]);
    expect(page.seen.drops).toEqual([]);
    const calls = installHooks("block", () => serverDecision("block"));
    hold.release();
    await flush();
    expect(calls.checks).toHaveLength(2);
    expect(calls.blocks).toHaveLength(2);
    expect(page.seen.changes).toEqual([]);
    expect(page.seen.drops).toEqual([]);
  });
});

describe("document content goes to the check, not only the file name", () => {
  it("sends a PDF's bytes to the server check, and reads a PDF too large to send in the browser", async () => {
    const small = await buildRuntimeControlFileMeta([customerPdf()]);
    expect(small[0].content_b64).toBeTruthy();
    const largeBytes = makePdf(CUSTOMER_ROWS, { padTo: 1_500_000 });
    const large = await buildRuntimeControlFileMeta([new File([largeBytes.buffer as ArrayBuffer], "q3-customers-full.pdf", { type: "application/pdf" })]);
    expect(large[0].content_b64).toBeUndefined();
    expect(String(large[0].text_preview)).toContain("jane.doe@acme-customer.example");
    expect(large[0].inline_text_source).toBe("pdf_local");
  });

  it("reads a Word document's text in the browser", async () => {
    const meta = await buildRuntimeControlFileMeta([customerDocx()]);
    expect(String(meta[0].text_preview)).toContain("4111 1111 1111 1111");
    expect(meta[0].inline_text_source).toBe("docx_local");
  });

  it("a large customer PDF picked in Block mode is checked on its text and blocked locally (card numbers)", async () => {
    const page = chatgptPage();
    const calls = installHooks("block", () => serverDecision("allow"));
    const largeBytes = makePdf(CUSTOMER_ROWS, { padTo: 1_500_000 });
    page.input.pick([new File([largeBytes.buffer as ArrayBuffer], "q3-customers-full.pdf", { type: "application/pdf" })]);
    await flush(60);
    expect(calls.blocks).toHaveLength(1);
    expect(page.seen.changes).toEqual([]);
  });
});

describe("the content script's server check for files", () => {
  function chromeAnswering(response: unknown) {
    const sendMessage = vi.fn((_message: Record<string, any>, callback: (response: unknown) => void) => callback(response));
    (globalThis as any).chrome = { runtime: { id: "hawk-test", lastError: null, sendMessage } };
    return sendMessage;
  }
  const filePayload = { copy_context: {}, paste_context: {}, file_meta: [{ name: "q3.pdf" }] } as any;
  const textPayload = { copy_context: {}, paste_context: {}, pasted_text: "x" } as any;

  it("Mask keeps the server's file block and justification, and still turns a text block into a warning", async () => {
    const policy = policyForHost(makePolicy("mask"), "chatgpt.com");
    chromeAnswering({ ok: true, result: serverDecision("block") });
    expect((await __contentScriptTestHooks.checkDataTransferForPage(policy, "mask", filePayload)).decision).toBe("block");
    chromeAnswering({ ok: true, result: serverDecision("require_justification") });
    expect((await __contentScriptTestHooks.checkDataTransferForPage(policy, "mask", filePayload)).decision).toBe("require_justification");
    chromeAnswering({ ok: true, result: serverDecision("block") });
    expect((await __contentScriptTestHooks.checkDataTransferForPage(policy, "mask", textPayload)).decision).toBe("warn");
  });

  it("fails closed for a file in Block and Mask when the extension gets no answer, instead of allowing it", async () => {
    for (const mode of ["block", "mask"] as const) {
      const policy = policyForHost(makePolicy(mode), "chatgpt.com");
      chromeAnswering(undefined);
      await expect(__contentScriptTestHooks.checkDataTransferForPage(policy, mode, filePayload)).rejects.toThrow();
    }
    const monitor = policyForHost(makePolicy("monitor"), "chatgpt.com");
    chromeAnswering(undefined);
    expect((await __contentScriptTestHooks.checkDataTransferForPage(monitor, "monitor", filePayload)).decision).toBe("allow");
  });

  it("does not let a file through when its justification cannot be recorded", async () => {
    const policy = policyForHost(makePolicy("block"), "chatgpt.com");
    chromeAnswering(undefined);
    expect((await __contentScriptTestHooks.justifyDataTransferForPage(policy, "block", filePayload)).decision).toBe("block");
  });
});
