// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://chatgpt.com/c/demo"}
// Review fixes of the output-guard hold-back (HK-00.03.79): each case below was a way past the first version.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getAllAppProfiles } from "../app-profiles";
import { CLIPBOARD_CHECK_EVENT, CLIPBOARD_REPLY_ATTRIBUTE, CLIPBOARD_REQUEST_ATTRIBUTE, askContentScript, installClipboardHook } from "../page-world/clipboard-hook";
import { OUTPUT_MESSAGE_ROOT_SELECTORS } from "./output-guard";
import {
  ACTION_HIDDEN_ATTRIBUTE,
  HOLD_ATTRIBUTE,
  HOLD_COVER_ATTRIBUTE,
  HOLD_STYLE_SHEET_ATTRIBUTE,
  findKeywordSpans,
  findResponseSpans,
  installResponseInspector,
  looksLikePartialValue,
  normalizeForDetection,
  type ResponseFinding,
  type ResponseInspection,
} from "./response-inspector";

// Made-up test values: the Visa test number, an example AWS key id, a made-up SSN in the valid range.
const CARD = "4111 1111 1111 1111";
const CARD_DIGITS = "4111111111111111";
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const SETTLE_MS = 100;
const CHATGPT = getAllAppProfiles().find((profile) => profile.app_id === "chatgpt")!.assistant_message_selectors;
const CLAUDE = getAllAppProfiles().find((profile) => profile.app_id === "claude")!.assistant_message_selectors;
const GENERIC = getAllAppProfiles().find((profile) => profile.app_id === "generic_ai_app")!.assistant_message_selectors;

async function microtasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

async function settle(ms = SETTLE_MS + 20): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
}

function turnWith(html: string, id = "m-1"): { turn: HTMLElement; message: HTMLElement } {
  const turn = document.createElement("article");
  turn.innerHTML = `<div data-message-author-role="assistant" data-message-id="${id}">${html}</div>`;
  document.body.appendChild(turn);
  return { turn, message: turn.querySelector<HTMLElement>("[data-message-author-role]")! };
}

describe("hold-back review fixes", () => {
  let stop: ResponseInspection | null = null;
  let findings: ResponseFinding[] = [];

  const install = (block: boolean, extra: Partial<Parameters<typeof installResponseInspector>[0]> = {}) => {
    stop = installResponseInspector({
      selectors: CHATGPT,
      mask: true,
      settleMs: SETTLE_MS,
      hold: { block, maxHoldMs: 5000 },
      onFinding: (f) => { findings.push(f); },
      ...extra,
    });
    return stop;
  };

  beforeEach(() => {
    vi.useFakeTimers();
    document.head.innerHTML = "";
    document.body.innerHTML = "";
    findings = [];
  });

  afterEach(() => {
    stop?.();
    stop = null;
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  describe("H1: sites whose profile names no reply containers", () => {
    it("holds and checks a reply found only by the output guard's broader containers", async () => {
      install(false, { selectors: GENERIC, fallbackSelectors: OUTPUT_MESSAGE_ROOT_SELECTORS, keywords: ["zeus"] });
      const article = document.createElement("article");
      document.body.appendChild(article);
      article.innerHTML = "<p>the zeus plan</p>";
      await microtasks();
      expect(article.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
      await settle();
      expect(article.textContent).toContain("[BLOCKED-TERM]");
      expect(article.textContent).not.toContain("zeus");
      expect(findings[0]?.keywordCount).toBe(1);
    });

    it("prefers a precise reply container over a broad one around it", async () => {
      install(false, { selectors: GENERIC, fallbackSelectors: OUTPUT_MESSAGE_ROOT_SELECTORS });
      const { turn, message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = "hello";
      await microtasks();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
      expect(turn.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    });

    it("never holds a container the person types in", async () => {
      install(true, { selectors: GENERIC, fallbackSelectors: OUTPUT_MESSAGE_ROOT_SELECTORS });
      const article = document.createElement("article");
      article.innerHTML = `<div contenteditable="true"></div>`;
      document.body.appendChild(article);
      article.querySelector("div")!.textContent = `my card ${CARD}`;
      await microtasks();
      await settle();
      expect(article.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
      expect(article.textContent).toContain(CARD);
    });
  });

  describe("M1: keyword offsets", () => {
    it("characters that lower-case to two code units do not move the masked range", () => {
      const text = "İİİİİİİİİİ secret zeus plan here";
      const { spans } = findKeywordSpans(text, ["zeus"]);
      expect(spans).toHaveLength(1);
      expect(text.slice(spans[0].start, spans[0].end)).toBe("zeus");
      const end = "İİİİİİİİİİİİİİİİİİİİ end zeus";
      const last = findKeywordSpans(end, ["ZEUS"]).spans[0];
      expect(end.slice(last.start, last.end)).toBe("zeus");
    });

    it("Mask masks the keyword itself, not the text after it", async () => {
      install(false, { keywords: ["zeus"] });
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = "İİİİİİİİİİ secret zeus plan here";
      await microtasks();
      await settle();
      expect(message.textContent).toContain("[BLOCKED-TERM] plan here");
      expect(message.textContent).not.toContain("zeus");
    });

    it("keywords match across double spaces, non-breaking spaces and line breaks", () => {
      for (const text of ["project  zeus", "project\u00a0zeus", "project\nzeus"]) {
        expect(findKeywordSpans(text, ["project zeus"]).distinct).toBe(1);
      }
    });
  });

  describe("M2: Block mode leaves nothing, and the hold survives the page rewriting the style", () => {
    it("removes keywords from a blocked reply as well", async () => {
      install(true, { keywords: ["zeus"] });
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = "plan zeus now";
      await microtasks();
      await settle();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
      expect(message.textContent).not.toContain("zeus");
    });

    it("puts the hold back when the site rewrites the reply's style attribute, and a style sheet backs it", async () => {
      install(true);
      expect(document.querySelector(`style[${HOLD_STYLE_SHEET_ATTRIBUTE}]`)?.textContent).toContain(`[${HOLD_ATTRIBUTE}]`);
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
      message.setAttribute("style", "color: red");
      await microtasks();
      expect(message.style.getPropertyValue("opacity")).toBe("0");
      expect(message.style.getPropertyValue("visibility")).toBe("hidden");
      message.removeAttribute(HOLD_ATTRIBUTE);
      await microtasks();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
      message.style.cssText = "";
      await microtasks();
      expect(message.style.getPropertyValue("max-height")).toBe("0px");
    });
  });

  describe("M3: content outside text nodes", () => {
    it("checks and masks alt text, tooltips and links (Mask)", async () => {
      install(false);
      const { message } = turnWith("");
      message.innerHTML = `<p>see</p><img alt="${CARD}"><a href="https://x.example/?c=${CARD_DIGITS}" title="${AWS_KEY}">link</a>`;
      await microtasks();
      await settle();
      expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
      expect(message.querySelector("img")!.getAttribute("alt")).toBe("[CARD-1]");
      expect(message.querySelector("a")!.getAttribute("href")).toContain("[CARD-1]");
      expect(message.querySelector("a")!.getAttribute("title")).not.toContain(AWS_KEY);
      expect(findings[0]?.categories.sort()).toEqual(["CARD", "SECRET"].sort());
    });

    it("Block keeps such a reply hidden and strips the attributes", async () => {
      install(true);
      const { message } = turnWith("");
      message.innerHTML = `<p>see</p><img alt="${CARD}">`;
      await microtasks();
      await settle();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
      expect(message.querySelector("img")!.hasAttribute("alt")).toBe(false);
    });

    it("reads the text of an open shadow root and of an embedded document's source", async () => {
      install(false);
      const { message } = turnWith("<p>x</p>");
      const host = document.createElement("div");
      message.appendChild(host);
      const shadow = host.attachShadow({ mode: "open" });
      shadow.innerHTML = `<span>card ${CARD}</span>`;
      const frame = document.createElement("iframe");
      frame.setAttribute("srcdoc", `<p>key ${AWS_KEY}</p>`);
      message.appendChild(frame);
      await microtasks();
      await settle();
      expect(shadow.textContent).toContain("[CARD-1]");
      expect(frame.getAttribute("srcdoc")).not.toContain(AWS_KEY);
    });

    it("an image's own data URL is not read as text", () => {
      expect(normalizeForDetection("data:image/png;base64,AAAA").text).toBe("data:image/png;base64,AAAA");
    });
  });

  describe("M4: separators and digits that used to slip past", () => {
    const separators = ["\u00a0", "\u202f", "\u2009", "\u2007", "\u2011", "\u2012", "\u2013", "\u2014", "\u00b7", ".", "\t"];
    for (const separator of separators) {
      it(`finds a card separated by U+${separator.charCodeAt(0).toString(16).padStart(4, "0")}`, () => {
        const value = ["4111", "1111", "1111", "1111"].join(separator);
        const spans = findResponseSpans(`card: ${value} ok`);
        expect(spans).toMatchObject([{ category: "CARD", start: 6, end: 6 + value.length }]);
      });
    }

    it("finds an SSN written with non-breaking hyphens", () => {
      expect(findResponseSpans("ssn 123\u201145\u20116789")).toMatchObject([{ category: "SSN" }]);
    });

    it("reads mathematical, Arabic-Indic and full-width digits as digits, and drops tag characters", () => {
      const bold = Array.from(CARD_DIGITS).map((digit) => String.fromCodePoint(0x1d7ce + Number(digit))).join("");
      const arabic = Array.from(CARD_DIGITS).map((digit) => String.fromCharCode(0x0660 + Number(digit))).join("");
      const tagged = Array.from(CARD_DIGITS).join("\u{E0020}");
      for (const value of [bold, arabic, tagged]) {
        const spans = findResponseSpans(`x ${value} y`);
        expect(spans).toMatchObject([{ category: "CARD", start: 2, end: 2 + value.length }]);
      }
    });

    it("keeps one mapped position per character, so masking lands on the right characters", async () => {
      install(false);
      const bold = Array.from(CARD_DIGITS).map((digit) => String.fromCodePoint(0x1d7ce + Number(digit))).join("");
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = `before ${bold} after`;
      await microtasks();
      await settle();
      expect(message.querySelector("p")!.textContent).toBe("before [CARD-1] after");
    });

    it("does not turn ordinary decimals into findings", () => {
      expect(findResponseSpans("pi is 3.14159 and v1.2.3")).toEqual([]);
    });
  });

  describe("M5: copies of a masked or blocked reply", () => {
    it("Block: the site's copy and share buttons next to the reply are hidden", async () => {
      install(true);
      const { turn, message } = turnWith("<p></p>");
      const bar = document.createElement("div");
      bar.innerHTML = `<button aria-label="Copy">c</button><button data-testid="share-button">s</button><button aria-label="Good response">g</button>`;
      turn.appendChild(bar);
      message.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      const [copy, share, good] = Array.from(bar.querySelectorAll("button"));
      expect(copy.hasAttribute(ACTION_HIDDEN_ATTRIBUTE)).toBe(true);
      expect(share.hasAttribute(ACTION_HIDDEN_ATTRIBUTE)).toBe(true);
      expect(good.hasAttribute(ACTION_HIDDEN_ATTRIBUTE)).toBe(false);
    });

    it("does not hide another reply's buttons", async () => {
      install(true);
      const wrapper = document.createElement("main");
      wrapper.innerHTML = `<div data-message-author-role="assistant" data-message-id="a"><p></p></div><button aria-label="Copy">c</button>`
        + `<div data-message-author-role="assistant" data-message-id="b"><p>clean</p></div>`;
      document.body.appendChild(wrapper);
      wrapper.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      expect(wrapper.querySelector("button")!.hasAttribute(ACTION_HIDDEN_ATTRIBUTE)).toBe(false);
    });

    it("a copy of a masked reply's value is masked, of a blocked one replaced, and other text left alone", async () => {
      const inspection = install(false);
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      expect(inspection.sanitizeCopiedText(`Card ${CARD}`)).toBe("Card [CARD-1]");
      expect(inspection.sanitizeCopiedText(`Card ${CARD_DIGITS}`)).toBe("Card [CARD-1]");
      expect(inspection.sanitizeCopiedText("unrelated text")).toBeNull();
      inspection();
      stop = null;
      const blocking = install(true);
      const second = turnWith("<p></p>", "m-2");
      second.message.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      expect(blocking.sanitizeCopiedText(`Card ${CARD} and more`)).toContain("Hawk AI blocked this reply");
    });

    it("the page-world clipboard hook hands the site's write to the content script and writes its answer", async () => {
      const written: string[] = [];
      const scope = {
        document,
        navigator: { clipboard: { writeText: async (text: string) => { written.push(text); } } },
      } as unknown as typeof globalThis;
      installClipboardHook(scope);
      const listener = () => {
        const text = document.documentElement.getAttribute(CLIPBOARD_REQUEST_ATTRIBUTE);
        if (text?.includes(CARD)) document.documentElement.setAttribute(CLIPBOARD_REPLY_ATTRIBUTE, "masked");
      };
      document.addEventListener(CLIPBOARD_CHECK_EVENT, listener);
      try {
        await (scope.navigator as Navigator).clipboard.writeText(`Card ${CARD}`);
        await (scope.navigator as Navigator).clipboard.writeText("fine");
      } finally {
        document.removeEventListener(CLIPBOARD_CHECK_EVENT, listener);
      }
      expect(written).toEqual(["masked", "fine"]);
      expect(document.documentElement.hasAttribute(CLIPBOARD_REQUEST_ATTRIBUTE)).toBe(false);
      expect(askContentScript("no listener")).toBeNull();
    });
  });

  describe("L1-L5", () => {
    it("L1: a blocked reply the site replaces leaves no status behind", async () => {
      install(true);
      const { turn, message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = `Card ${CARD}`;
      await microtasks();
      await settle();
      const fresh = document.createElement("div");
      fresh.setAttribute("data-message-author-role", "assistant");
      fresh.innerHTML = "<p>new</p>";
      turn.replaceChild(fresh, message);
      await microtasks();
      await settle();
      expect(document.querySelectorAll(`[${HOLD_COVER_ATTRIBUTE}]`)).toHaveLength(0);
    });

    it("L2: a reply whose status cannot be inserted is not left hidden for good", async () => {
      install(false);
      const { message } = turnWith("<p></p>");
      const insert = vi.spyOn(Node.prototype, "insertBefore").mockImplementation(() => {
        throw new Error("boom");
      });
      message.querySelector("p")!.textContent = "hello";
      await microtasks();
      insert.mockRestore();
      expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
      expect(message.style.getPropertyValue("visibility")).toBe("");
    });

    it("L3: a long reply full of look-alike values is checked in linear time", () => {
      const many = Array.from({ length: 4000 }, (_, index) => `user${index}@example.com`).join(" ");
      const started = performance.now();
      findResponseSpans(`${many} ${CARD}`);
      expect(performance.now() - started).toBeLessThan(3000);
      expect(findResponseSpans(`${many} ${CARD}`)).toMatchObject([{ category: "CARD" }]);
    });

    it("L4: a reply that stops in the middle of a card number waits one more settle period", async () => {
      install(false);
      expect(looksLikePartialValue("my card is 4111 1111")).toBe(true);
      expect(looksLikePartialValue(`my card is ${CARD}`)).toBe(false);
      expect(looksLikePartialValue("done.")).toBe(false);
      const { message } = turnWith("<p></p>");
      const paragraph = message.querySelector("p")!;
      paragraph.textContent = "my card is 4111 1111";
      await microtasks();
      await settle();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
      paragraph.textContent = `my card is ${CARD}.`;
      await microtasks();
      await settle();
      expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
      expect(message.textContent).toContain("[CARD-1]");
      expect(message.textContent).not.toContain("4111");
    });

    it("L4: a finished reply that ends in digits is still shown, one settle period later", async () => {
      install(false);
      const { message } = turnWith("<p></p>");
      message.querySelector("p")!.textContent = "call extension 4821";
      await microtasks();
      await settle();
      await settle();
      expect(message.hasAttribute(HOLD_ATTRIBUTE)).toBe(false);
    });

    it("L5: an element that becomes a reply by its class is held", async () => {
      install(false, { selectors: CLAUDE, streamingSelectors: ["[data-is-streaming='true']"] });
      const element = document.createElement("div");
      element.innerHTML = "<p>already here</p>";
      document.body.appendChild(element);
      await microtasks();
      element.className = "font-claude-response";
      await microtasks();
      expect(element.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
    });

    it("L5: replies already on the page when the inspection starts are held and checked", async () => {
      const { message } = turnWith(`<p>Card ${CARD}</p>`);
      install(true);
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("checking");
      await settle();
      expect(message.getAttribute(HOLD_ATTRIBUTE)).toBe("blocked");
    });
  });
});
