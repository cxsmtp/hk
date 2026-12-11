// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { INSTANCE_ATTRIBUTE, installInstanceGuard } from "./instance-guard";

const NATIVE_ADD = EventTarget.prototype.addEventListener;
const NATIVE_REMOVE = EventTarget.prototype.removeEventListener;

describe("instance guard: a content script left behind by an update stands down", () => {
  beforeEach(() => {
    document.body.innerHTML = '<button id="send">Send</button>';
  });
  afterEach(() => {
    EventTarget.prototype.addEventListener = NATIVE_ADD;
    EventTarget.prototype.removeEventListener = NATIVE_REMOVE;
    delete (globalThis as Record<string, unknown>).__hawkAiNativeEventListeners;
    document.documentElement.removeAttribute(INSTANCE_ATTRIBUTE);
  });

  const click = () => document.getElementById("send")!.dispatchEvent(new MouseEvent("click", { bubbles: true }));

  it("keeps an old script's listeners while its extension is alive, whatever is written on the page", () => {
    let alive = true;
    installInstanceGuard("old", () => alive);
    const seen: string[] = [];
    document.addEventListener("click", () => seen.push("old"), true);
    document.documentElement.setAttribute(INSTANCE_ATTRIBUTE, "written-by-the-page");
    click();
    expect(seen).toEqual(["old"]);
    alive = false;
    click();
    expect(seen).toEqual(["old"]); // gone and superseded: stands down
  });

  it("hands the page to the script injected after the update", () => {
    let oldAlive = true;
    installInstanceGuard("old", () => oldAlive);
    const seen: string[] = [];
    document.addEventListener("click", (event) => { seen.push("old"); event.preventDefault(); event.stopImmediatePropagation(); }, true);
    oldAlive = false; // the update cut the old script off
    installInstanceGuard("new", () => true);
    document.addEventListener("click", () => seen.push("new"), true);
    click();
    expect(seen).toEqual(["new"]);
  });

  it("fails closed when its extension is gone and nothing took over", () => {
    installInstanceGuard("only", () => false);
    const seen: string[] = [];
    document.addEventListener("click", () => seen.push("only"), true);
    click();
    expect(seen).toEqual(["only"]);
  });

  it("removes a listener it wrapped, and wraps the browser's methods, never an earlier wrapper", () => {
    installInstanceGuard("first", () => true);
    const seen: string[] = [];
    const listener = () => seen.push("x");
    document.addEventListener("click", listener, true);
    document.removeEventListener("click", listener, true);
    click();
    expect(seen).toEqual([]);
    const second = installInstanceGuard("second", () => true);
    expect(second.standingDown()).toBe(false);
    expect((globalThis as unknown as Record<string, { add: unknown }>).__hawkAiNativeEventListeners.add).toBe(NATIVE_ADD);
  });

  it("keeps listener objects with handleEvent working", () => {
    installInstanceGuard("one", () => true);
    const seen: string[] = [];
    document.addEventListener("click", { handleEvent: () => seen.push("object") }, true);
    click();
    expect(seen).toEqual(["object"]);
  });
});
