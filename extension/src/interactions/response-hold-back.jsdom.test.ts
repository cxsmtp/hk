// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getAllAppProfiles } from "../app-profiles";
import {
  HOLD_ATTRIBUTE,
  HOLD_CHECKING_TEXT,
  HOLD_COVER_ATTRIBUTE,
  HOLD_UNCHECKED_TEXT,
  RESPONSE_NOTICE_ATTRIBUTE,
  findResponseSpans,
  installResponseInspector,
  normalizeForDetection,
  type ResponseFinding,
} from "./response-inspector";

// Made-up test values: a Visa test number, an example AWS key id.
const CARD = "4111 1111 1111 1111";
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const SETTLE_MS = 100;
const CHATGPT = getAllAppProfiles().find((profile) => profile.app_id === "chatgpt")!.assistant_message_selectors;
const CLAUDE = getAllAppProfiles().find((profile) => profile.app_id === "claude")!.assistant_message_selectors;

function emptyTurn(): { message: HTMLElement; paragraph: HTMLElement } {
  const turn = document.createElement("article");
  turn.innerHTML = `<div data-message-author-role="assistant" data-message-id="m-1"><div class="markdown"><p></p></div></div>`;
  document.body.appendChild(turn);
  const message = turn.querySelector<HTMLElement>("[data-message-author-role]")!;
  return { message, paragraph: message.querySelector("p")! };
}

async function microtasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

async function settle(ms = SETTLE_MS + 20): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
}

/** The status shown in the reply's place (a sibling just before it, so nothing of the reply can cover it). */
function cover(message: HTMLElement): HTMLElement | null {
  const before = message.previousElementSibling as HTMLElement | null;
  return before?.hasAttribute(HOLD_COVER_ATTRIBUTE) ? before : null;
}

describe("Output-guard hold-back: AI replies hidden until checked", () => {
  let stop: (() => void) | null = null;
  let findings: ResponseFinding[] = [];
  let clock = 0;

  const install = (block: boolean, extra: Partial<Parameters<typeof installResponseInspector>[0]> = {}) => {
    stop = installResponseInspector({
      selectors: CHATGPT,
      mask: true,
      settleMs: SETTLE_MS,
      hold: { block, maxHoldMs: 5000 },
      now: () => clock,
      onFinding: (f) => { findings.push(f); },
      ...extra,
    });
  };

  beforeEach(() => {
    vi.useFakeTimers();
    document.body.innerHTML = "";
    findings = [];
    clock = 0;
  });

  afterEach(() => {
    stop?.();
    stop = null;
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("hides a reply from its first chunk, before the page is painted, and shows it once it is checked and clean", async () => {
    install(false);
    const { message, paragraph } = emptyTurn();
    message.style.setProperty("visibility", "visible"); // the site's own inline style comes back afterwards
    await microtasks();
    paragraph.textContent = "Here is";
    await microtasks(); // the mutation callback runs in the same turn, before rendering
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    expect(message.style.getPropertyValue("visibility")).toBe("hidden");
    expect(message.style.getPropertyPriority("visibility")).toBe("important");
    expect(message.style.getPropertyValue("opacity")).toBe("0");
    expect(message.style.getPropertyValue("max-height")).toBe("0px");
    expect(cover(message)?.textContent).toBe(HOLD_CHECKING_TEXT);
    expect(message.getAttribute("aria-busy")).toBe("true");
    for (const chunk of [" a plan", " in three", " steps."]) {
      await settle(SETTLE_MS / 2);
      paragraph.firstChild!.nodeValue += chunk;
      await microtasks();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    }
    await settle();
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    expect(message.style.getPropertyValue("visibility")).toBe("visible");
    expect(message.style.getPropertyValue("max-height")).toBe("");
    expect(cover(message)).toBeNull();
    expect(paragraph.textContent).toBe("Here is a plan in three steps.");
    expect(findings).toHaveLength(0);
  });

  it("Mask: a card split across streamed chunks is masked before the reply is shown", async () => {
    install(false);
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = "Card: 4111";
    for (const chunk of [" 1111", " 11", "11 1111", " ok"]) {
      await settle(SETTLE_MS / 2);
      paragraph.firstChild!.nodeValue += chunk;
      await microtasks();
      expect(message.style.getPropertyValue("visibility")).toBe("hidden");
    }
    clock = 700;
    await settle();
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    expect(paragraph.textContent).toBe("Card: [CARD-1] ok");
    expect(message.querySelector(`[${RESPONSE_NOTICE_ATTRIBUTE}]`)?.textContent).toContain("1 card number");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ counts: { CARD: 1 }, masked: true, heldMs: 700 });
    expect(findings[0].blocked).toBeUndefined();
  });

  it("Block: a reply with a secret stays hidden, its value leaves the page and the reason is shown", async () => {
    install(true);
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = `Use key ${AWS_KEY} for the account.`;
    await settle();
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
    expect(message.style.getPropertyValue("visibility")).toBe("hidden");
    expect(message.textContent).not.toContain(AWS_KEY);
    expect(message.parentElement!.textContent).not.toContain(AWS_KEY);
    expect(cover(message)?.textContent).toMatch(/^Hawk AI blocked this reply: it contained 1 secret/);
    expect(findings[0]).toMatchObject({ counts: { SECRET: 1 }, blocked: true, masked: true });
    expect(JSON.stringify(findings)).not.toContain(AWS_KEY);
    // The site renders the reply again: it stays blocked and is not reported twice.
    paragraph.textContent = `Use key ${AWS_KEY} for the account.`;
    await settle();
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
    expect(message.textContent).not.toContain(AWS_KEY);
    expect(findings).toHaveLength(1);
  });

  it("checks the policy's blocked keywords: masked in Mask mode, the reply blocked in Block mode", async () => {
    install(false, { keywords: ["Project Falcon"] });
    const first = emptyTurn();
    first.paragraph.textContent = "The PROJECT FALCON budget is approved.";
    await settle();
    expect(first.paragraph.textContent).toBe("The [BLOCKED-TERM] budget is approved.");
    expect(first.message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    expect(findings[0]).toMatchObject({ keywordCount: 1, categories: [] });
    stop?.();
    document.body.innerHTML = "";
    findings = [];
    install(true, { keywords: ["project falcon"] });
    const second = emptyTurn();
    second.paragraph.textContent = "The Project Falcon budget is approved.";
    await settle();
    expect(second.message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
    expect(cover(second.message)?.textContent).toContain("a term your organisation does not allow");
    expect(findings[0]).toMatchObject({ keywordCount: 1, blocked: true });
  });

  it("is not fooled by invisible characters or full-width digits inside a value", async () => {
    const hidden = "4\u200b111 11\u00ad11 1111 \u20601111";
    const wide = "\uff14\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11";
    expect(normalizeForDetection(hidden).text).toBe(CARD);
    expect(findResponseSpans(`a ${hidden} b`)).toMatchObject([{ category: "CARD", start: 2, end: 2 + hidden.length }]);
    expect(findResponseSpans(wide)).toMatchObject([{ category: "CARD" }]);
    install(false);
    const { paragraph } = emptyTurn();
    paragraph.textContent = `x ${hidden} y`;
    await settle();
    expect(paragraph.textContent).toBe("x [CARD-1] y");
  });

  it("finds a real value after thousands of decoys that would use up a detector's match limit", () => {
    // 3000 card-shaped numbers that fail the checksum, then a real one.
    const decoys = Array.from({ length: 3000 }, () => "4111 1111 1111 1112").join(" ; ");
    const spans = findResponseSpans(`${decoys} ; real ${CARD}`);
    expect(spans).toHaveLength(1);
    expect(spans[0].category).toBe("CARD");
  });

  it("checks a reply still being written once it has been hidden for the longest hold, then holds again", async () => {
    stop = installResponseInspector({
      selectors: CLAUDE,
      mask: true,
      settleMs: SETTLE_MS,
      hold: { block: false, maxHoldMs: 2000 },
      now: () => clock,
      onFinding: (f) => { findings.push(f); },
    });
    const wrapper = document.createElement("div");
    wrapper.setAttribute("data-is-streaming", "true");
    wrapper.innerHTML = `<div class="font-claude-response"><p>Plain text so far</p></div>`;
    document.body.appendChild(wrapper);
    await microtasks();
    const message = wrapper.querySelector<HTMLElement>(".font-claude-response")!;
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    clock = 1000;
    await settle(1000);
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    clock = 2100;
    await settle(1100);
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    // More text arrives: hidden again at once, and the card is masked before it is shown.
    message.querySelector("p")!.textContent += ` and ${CARD}`;
    await microtasks();
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    wrapper.setAttribute("data-is-streaming", "false");
    await settle(400);
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    expect(message.querySelector("p")!.textContent).toBe("Plain text so far and [CARD-1]");
  });

  it("reads a reply soon after the site's streaming marker clears", async () => {
    stop = installResponseInspector({
      selectors: CLAUDE,
      mask: true,
      settleMs: 1500,
      hold: { block: false, maxHoldMs: 60_000 },
      onFinding: (f) => { findings.push(f); },
    });
    const wrapper = document.createElement("div");
    wrapper.setAttribute("data-is-streaming", "true");
    wrapper.innerHTML = `<div class="font-claude-response"><p>Done.</p></div>`;
    document.body.appendChild(wrapper);
    await settle(1600);
    const message = wrapper.querySelector<HTMLElement>(".font-claude-response")!;
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    wrapper.setAttribute("data-is-streaming", "false");
    await settle(250);
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
  });

  it("fails closed: a reply that cannot be checked stays hidden", async () => {
    install(false);
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = `Card ${CARD}`;
    await microtasks();
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    vi.spyOn(document, "createTreeWalker").mockImplementation(() => {
      throw new Error("boom");
    });
    await settle();
    expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("unchecked");
    expect(message.style.getPropertyValue("visibility")).toBe("hidden");
    expect(cover(message)?.textContent).toBe(HOLD_UNCHECKED_TEXT);
    expect(findings[0]).toMatchObject({ checkFailed: true });
  });

  it("removes its status when the site replaces the reply's element", async () => {
    install(false);
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = "writing";
    await microtasks();
    const status = cover(message)!;
    expect(status.isConnected).toBe(true);
    message.remove();
    await settle();
    expect(status.isConnected).toBe(false);
  });

  it("holds a new reply even when its text cannot be read at first (fail closed)", async () => {
    install(false);
    vi.spyOn(document, "createTreeWalker").mockImplementation(() => {
      throw new Error("boom");
    });
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = `Card ${CARD}`;
    await microtasks();
    expect(message.style.getPropertyValue("visibility")).toBe("hidden");
  });

  it("shows replies still being checked again when the inspection stops; blocked ones stay hidden", async () => {
    install(true);
    const clean = emptyTurn();
    clean.paragraph.textContent = "still writing";
    const turn = document.createElement("article");
    turn.innerHTML = `<div data-message-author-role="assistant" data-message-id="m-2"><p>Card ${CARD}</p></div>`;
    document.body.appendChild(turn);
    const bad = turn.querySelector<HTMLElement>("[data-message-author-role]")!;
    await settle();
    clean.paragraph.textContent = "still writing more";
    await microtasks();
    expect(clean.message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    expect(bad.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
    stop?.();
    stop = null;
    expect(clean.message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    expect(clean.message.style.getPropertyValue("visibility")).toBe("");
    expect(bad.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
  });

  it("Monitor (no hold-back) never hides a reply", async () => {
    stop = installResponseInspector({ selectors: CHATGPT, mask: false, settleMs: SETTLE_MS, hold: null, onFinding: (f) => { findings.push(f); } });
    const { message, paragraph } = emptyTurn();
    paragraph.textContent = `Card ${CARD}`;
    await microtasks();
    expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    await settle();
    expect(message.textContent).toContain(CARD);
    expect(findings[0]).toMatchObject({ masked: false });
  });
});
