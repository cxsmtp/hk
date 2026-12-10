// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chat.deepseek.com/a/chat/s/demo"}
//
// The AI sites of 0.3.39 on pages shaped like theirs: a prompt typed and sent with Enter or with an icon-only send
// button, a file pasted into the composer, dropped on the page or picked in a hidden file input, are all held before the
// page gets them. DeepSeek (textarea, an unlabelled send icon), Kimi (a contenteditable editor, div.send-button) and an
// unknown AI site on the generic profile only (no site selectors at all).
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { resolveSiteCatalogue } from "./catalogue/site-catalogue";
import { installDataTransferHooks } from "./interactions/data-transfer-hooks";
import { installInputGuard, type InputGuardAction } from "./interactions/input-guard";
import { policyForHost, type ExtensionPolicy } from "./policy-sync";

function makePolicy(domain: string): ExtensionPolicy {
  return policyForHost({
    tenant_id: "t1",
    platform_mode: "enforce",
    protection_mode: "block",
    policy_version: "pv1",
    approved_domains: [domain],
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
    },
    browser_automation_control: {} as ExtensionPolicy["browser_automation_control"],
    intent_aware_action_control: { enabled: false, copy_export_rules: [] } as unknown as ExtensionPolicy["intent_aware_action_control"],
  }, domain);
}

const profile = (appId: string) => resolveSiteCatalogue(null).profiles.find((item) => item.app_id === appId)!;

// File inputs as the browser has them: input.files is what the person picked (jsdom only takes a real FileList).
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
  if (!(Blob.prototype as any).text) {
    (Blob.prototype as any).text = function text(this: Blob) {
      return new Promise((resolve) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.readAsText(this);
      });
    };
  }
  (globalThis as any).DataTransfer = class {
    private list: File[] = [];
    readonly types = ["Files"];
    readonly items = { add: (file: File) => void this.list.push(file) };
    get files(): File[] {
      return this.list;
    }
  };
});
afterAll(() => {
  Object.defineProperty(HTMLInputElement.prototype, "files", nativeFiles);
  Object.defineProperty(HTMLInputElement.prototype, "value", nativeValue);
  delete (globalThis as any).DataTransfer;
});

function transferOf(files: File[]) {
  return {
    files: Object.assign([...files], { length: files.length }),
    items: Object.assign(files.map((file) => ({ kind: "file", type: file.type, getAsFile: () => file })), { length: files.length }),
    types: ["Files"],
    getData: () => "",
  };
}

const names = (list: ArrayLike<File> | null | undefined) => Array.from(list || []).map((file) => file.name);
const secretFile = () => new File(["AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"], "prod.env", { type: "text/plain" });

async function flush(times = 30): Promise<void> {
  for (let i = 0; i < times; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

/** DeepSeek's composer as it is drawn: a textarea, icon-only buttons (attach first, send last) and a hidden input. */
function deepseekPage() {
  document.body.innerHTML = `
    <div id="root">
      <div class="composer">
        <textarea id="chat-input" placeholder="Message DeepSeek"></textarea>
        <div class="bar">
          <div class="ds-button ds-button--capsule" role="button">DeepThink</div>
          <div class="ds-icon-button" role="button" id="attach"><svg></svg></div>
          <input type="file" multiple style="display:none">
          <div class="ds-icon-button" role="button" aria-disabled="false" id="send"><svg></svg></div>
        </div>
      </div>
    </div>`;
  const root = document.getElementById("root")!;
  const seen = { clicks: 0, keys: 0, changes: [] as string[][], drops: [] as string[][], pastes: [] as string[][] };
  document.getElementById("send")!.addEventListener("click", () => void (seen.clicks += 1));
  root.addEventListener("keydown", (event) => {
    if ((event as KeyboardEvent).key === "Enter") seen.keys += 1;
  });
  root.addEventListener("change", (event) => {
    const target = event.target as HTMLInputElement;
    if (target.type === "file") seen.changes.push(names(target.files));
  });
  root.addEventListener("drop", (event) => {
    event.preventDefault();
    seen.drops.push(names((event as DragEvent).dataTransfer?.files));
  });
  root.addEventListener("paste", (event) => {
    event.preventDefault();
    seen.pastes.push(names((event as ClipboardEvent).clipboardData?.files));
  });
  const composer = document.getElementById("chat-input") as HTMLTextAreaElement;
  const input = root.querySelector("input[type='file']") as HTMLInputElement;
  return { root, composer, input, seen };
}

let disposers: Array<() => void> = [];
afterEach(() => {
  for (const dispose of disposers.splice(0)) dispose();
  document.body.innerHTML = "";
});

/** The input guard as the content script installs it in Block mode (server confirmation), with a site's selectors. */
function guard(domain: string, appId?: string) {
  const decisions: InputGuardAction[] = [];
  const site = appId ? profile(appId) : null;
  disposers.push(installInputGuard({
    domain,
    policy: makePolicy(domain),
    requireServerConfirmation: true,
    ...(site ? { siteInputSelectors: site.known_input_selectors, siteSubmitSelectors: site.submit_selectors } : {}),
    onDecision: async (action) => {
      decisions.push(action);
    },
  }));
  return decisions;
}

function fileHooks(domain: string) {
  const calls = { checks: 0, blocks: 0 };
  disposers.push(installDataTransferHooks({
    domain,
    policy: makePolicy(domain),
    onTelemetry: async () => undefined,
    onWarn: async () => "cancel",
    onBlock: async () => void (calls.blocks += 1),
    onNotice: () => undefined,
    onRequireJustification: async () => ({ action: "cancel" }),
    onDataTransferCheck: async () => {
      calls.checks += 1;
      return { decision: "block" as const, reason_code: "server_block", explanation: "A secret.", recommended_action: "block", justification_required: false, policy_version: "pv1", platform_mode: "enforce" as const };
    },
    onDataTransferJustify: async () => ({ decision: "allow", reason_code: "ok", explanation: "ok", recommended_action: "monitor" }),
  }) as () => void);
  return calls;
}

function type(field: HTMLTextAreaElement | HTMLElement, text: string): void {
  if (field instanceof HTMLTextAreaElement) field.value = text;
  else field.textContent = text;
  field.focus();
  field.dispatchEvent(new Event("input", { bubbles: true }));
}

describe("DeepSeek", () => {
  it("holds a prompt sent with Enter", async () => {
    const page = deepseekPage();
    const decisions = guard("chat.deepseek.com", "deepseek");
    type(page.composer, "Summarise this contract for ACME");
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    page.composer.dispatchEvent(enter);
    expect(enter.defaultPrevented).toBe(true);
    expect(page.seen.keys).toBe(0);
    await flush();
    expect(decisions).toHaveLength(1);
    expect(decisions[0].promptText).toBe("Summarise this contract for ACME");
  });

  it("holds a prompt sent with the unlabelled send icon, and not the attach icon before it", async () => {
    const page = deepseekPage();
    const decisions = guard("chat.deepseek.com", "deepseek");
    type(page.composer, "Customer list: jane.doe@example.com");
    const attach = new MouseEvent("click", { bubbles: true, cancelable: true });
    document.getElementById("attach")!.dispatchEvent(attach);
    expect(attach.defaultPrevented).toBe(false);
    const send = new MouseEvent("click", { bubbles: true, cancelable: true });
    document.getElementById("send")!.dispatchEvent(send);
    expect(send.defaultPrevented).toBe(true);
    expect(page.seen.clicks).toBe(0);
    await flush();
    expect(decisions).toHaveLength(1);
  });

  it("holds a file pasted into the composer", async () => {
    const page = deepseekPage();
    const calls = fileHooks("chat.deepseek.com");
    const paste = new Event("paste", { bubbles: true, cancelable: true, composed: true });
    Object.defineProperty(paste, "clipboardData", { value: transferOf([secretFile()]) });
    page.composer.dispatchEvent(paste);
    expect(paste.defaultPrevented).toBe(true);
    await flush();
    expect(page.seen.pastes).toEqual([]);
    expect(calls.blocks).toBe(1);
  });

  it("holds a file dropped on the page", async () => {
    const page = deepseekPage();
    const calls = fileHooks("chat.deepseek.com");
    const drop = new Event("drop", { bubbles: true, cancelable: true, composed: true });
    Object.defineProperty(drop, "dataTransfer", { value: transferOf([secretFile()]) });
    page.root.querySelector(".composer")!.dispatchEvent(drop);
    expect(drop.defaultPrevented).toBe(true);
    await flush();
    expect(page.seen.drops).toEqual([]);
    expect(calls.blocks).toBe(1);
  });

  it("holds a file picked in the hidden file input", async () => {
    const page = deepseekPage();
    const calls = fileHooks("chat.deepseek.com");
    pickedFiles.set(page.input, [secretFile()]);
    page.input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    page.input.dispatchEvent(new Event("change", { bubbles: true }));
    expect(page.seen.changes).toEqual([]);
    await flush();
    expect(calls.blocks).toBe(1);
    expect(page.seen.changes).toEqual([]);
    expect(names(page.input.files)).toEqual([]);
  });
});

describe("Kimi (a contenteditable editor and a div send button)", () => {
  it("holds a prompt sent with the site's send button", async () => {
    document.body.innerHTML = `
      <div class="chat-input">
        <div class="chat-input-editor" contenteditable="true"></div>
        <div class="send-button-container"><div class="send-button">发送</div></div>
      </div>`;
    const decisions = guard("www.kimi.com", "kimi");
    let clicked = 0;
    const send = document.querySelector(".send-button") as HTMLElement;
    send.setAttribute("role", "button");
    send.addEventListener("click", () => void (clicked += 1));
    type(document.querySelector(".chat-input-editor") as HTMLElement, "Draft a reply to the board");
    const click = new MouseEvent("click", { bubbles: true, cancelable: true });
    send.dispatchEvent(click);
    expect(click.defaultPrevented).toBe(true);
    expect(clicked).toBe(0);
    await flush();
    expect(decisions.map((item) => item.promptText)).toEqual(["Draft a reply to the board"]);
  });
});

describe("an AI site on the generic profile only", () => {
  it("holds Enter and an icon-only send button with no site selectors", async () => {
    document.body.innerHTML = `
      <main>
        <div class="box">
          <div contenteditable="plaintext-only" role="textbox"></div>
          <button type="button" id="tools"><svg></svg></button>
          <button type="button" id="go"><svg></svg></button>
        </div>
      </main>`;
    const decisions = guard("ai.newsite.example");
    const field = document.querySelector("[role='textbox']") as HTMLElement;
    type(field, "Quarterly numbers before release");
    const tools = new MouseEvent("click", { bubbles: true, cancelable: true });
    document.getElementById("tools")!.dispatchEvent(tools);
    expect(tools.defaultPrevented).toBe(false);
    const go = new MouseEvent("click", { bubbles: true, cancelable: true });
    document.getElementById("go")!.dispatchEvent(go);
    expect(go.defaultPrevented).toBe(true);
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    field.dispatchEvent(enter);
    expect(enter.defaultPrevented).toBe(true);
    await flush();
    expect(decisions).toHaveLength(2);
  });
});
