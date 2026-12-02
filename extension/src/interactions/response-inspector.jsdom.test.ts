// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getAllAppProfiles } from "../app-profiles";
import {
  RESPONSE_NOTICE_ATTRIBUTE,
  installResponseInspector,
  streamingAttributes,
  type ResponseFinding,
} from "./response-inspector";

// Made-up test values: a Visa test number, an example AWS key id, the demo SSN spelled out.
const CARD = "4111 1111 1111 1111";
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const SETTLE_MS = 100;

const CHATGPT = getAllAppProfiles().find((profile) => profile.app_id === "chatgpt")!.assistant_message_selectors;
const CLAUDE = getAllAppProfiles().find((profile) => profile.app_id === "claude")!.assistant_message_selectors;

function chatgptTurn(html: string, role = "assistant"): HTMLElement {
  const turn = document.createElement("article");
  turn.innerHTML = `<div data-message-author-role="${role}" data-message-id="m-${role}"><div class="markdown">${html}</div></div>`;
  document.body.appendChild(turn);
  return turn.querySelector<HTMLElement>("[data-message-author-role]")!;
}

async function settle(ms = SETTLE_MS + 20): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
}

describe("AI response inspection", () => {
  let stop: (() => void) | null = null;
  let findings: ResponseFinding[] = [];

  beforeEach(() => {
    vi.useFakeTimers();
    document.body.innerHTML = "";
    findings = [];
  });

  afterEach(() => {
    stop?.();
    stop = null;
    vi.useRealTimers();
  });

  it("masks a card and a key in a finished ChatGPT reply, adds a notice and reports kinds and counts only", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn(`<p>Your card is <strong>${CARD}</strong>.</p><p>Key: <code>${AWS_KEY}</code></p>`);
    await settle();

    const text = message.textContent || "";
    expect(text).not.toContain("4111");
    expect(text).not.toContain(AWS_KEY);
    expect(message.querySelector("strong")!.textContent).toBe("[CARD-1]");
    expect(message.querySelector("code")!.textContent).toBe("[SECRET-1]");
    const notice = message.querySelector(`[${RESPONSE_NOTICE_ATTRIBUTE}]`)!;
    expect(notice.textContent).toContain("1 card number");
    expect(notice.querySelector("button, a")).toBeNull(); // nothing to reveal

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ messageKey: "m-assistant", counts: { CARD: 1, SECRET: 1 }, masked: true });
    expect(JSON.stringify(findings[0])).not.toContain("4111");
    expect(JSON.stringify(findings[0])).not.toContain(AWS_KEY);
  });

  it("waits until streaming stops before reading the reply", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn("<p>Card: 4111</p>");
    const paragraph = message.querySelector("p")!;
    for (const chunk of [" 1111", " 1111", " 1111"]) {
      await settle(SETTLE_MS / 2);
      paragraph.firstChild!.nodeValue += chunk;
    }
    expect(findings).toHaveLength(0);
    await settle();
    expect(paragraph.textContent).toBe("Card: [CARD-1]");
    expect(findings).toHaveLength(1);
  });

  it("masks a value split across text nodes without removing the site's nodes", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn("<p><span>4111 1111</span> <em>1111 1111</em> is the number</p>");
    const span = message.querySelector("span")!;
    const em = message.querySelector("em")!;
    await settle();
    expect(span.isConnected && em.isConnected).toBe(true);
    expect(message.querySelector("p")!.textContent).toBe("[CARD-1] is the number");
  });

  it("catches a spelled-out SSN in a reply and flags it obfuscated", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn("<p>first group one two three; second group four five; final group six seven eight nine</p>");
    await settle();
    expect(message.querySelector("p")!.textContent).toBe("first group [SSN-1]");
    expect(findings[0]).toMatchObject({ counts: { SSN: 1 }, obfuscatedCount: 1 });
  });

  it("leaves the person's own messages, ordinary replies and emails alone", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const user = chatgptTurn(`<p>my card ${CARD}</p>`, "user");
    const reply = chatgptTurn("<p>Here are one or two ideas in three steps. Write to help@example.com or call +1 415 555 0100.</p>");
    await settle();
    expect(user.textContent).toContain(CARD);
    expect(reply.textContent).toContain("help@example.com");
    expect(reply.querySelector(`[${RESPONSE_NOTICE_ATTRIBUTE}]`)).toBeNull();
    expect(findings).toHaveLength(0);
  });

  it("only reports in discovery mode: the page is not changed", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: false, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn(`<p>${CARD}</p>`);
    await settle();
    expect(message.textContent).toContain(CARD);
    expect(message.querySelector(`[${RESPONSE_NOTICE_ATTRIBUTE}]`)).toBeNull();
    expect(findings[0]).toMatchObject({ counts: { CARD: 1 }, masked: false });
  });

  it("masks again but does not report again when the site re-renders the same values", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const message = chatgptTurn(`<p>${CARD}</p>`);
    await settle();
    message.querySelector("p")!.textContent = CARD; // the framework renders the original text again
    await settle();
    expect(message.querySelector("p")!.textContent).toBe("[CARD-1]");
    expect(message.querySelectorAll(`[${RESPONSE_NOTICE_ATTRIBUTE}]`)).toHaveLength(1);
    expect(findings).toHaveLength(1);
  });

  it("waits for Claude's streaming flag to clear", async () => {
    stop = installResponseInspector({ selectors: CLAUDE, mask: true, settleMs: SETTLE_MS, onFinding: (f) => { findings.push(f); } });
    const wrapper = document.createElement("div");
    wrapper.setAttribute("data-is-streaming", "true");
    wrapper.innerHTML = `<div class="font-claude-response"><p>${CARD}</p></div>`;
    document.body.appendChild(wrapper);
    await settle(SETTLE_MS * 3);
    expect(findings).toHaveLength(0);
    wrapper.setAttribute("data-is-streaming", "false");
    await settle(SETTLE_MS * 2);
    expect(wrapper.querySelector("p")!.textContent).toBe("[CARD-1]");
    expect(findings).toHaveLength(1);
  });

  it("waits for a streaming marker given by the site catalogue (a class)", async () => {
    expect(streamingAttributes([".result-streaming", "[data-state='writing']"])).toEqual(["class", "data-state"]);
    stop = installResponseInspector({
      selectors: [".answer"],
      streamingSelectors: [".result-streaming"],
      mask: true,
      settleMs: SETTLE_MS,
      onFinding: (f) => { findings.push(f); },
    });
    const answer = document.createElement("div");
    answer.className = "answer result-streaming";
    answer.innerHTML = `<p>${CARD}</p>`;
    document.body.appendChild(answer);
    await settle(SETTLE_MS * 3);
    expect(findings).toHaveLength(0);
    answer.classList.remove("result-streaming");
    await settle(SETTLE_MS * 2);
    expect(answer.querySelector("p")!.textContent).toBe("[CARD-1]");
    expect(findings).toHaveLength(1);
  });
});
