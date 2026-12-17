/**
 * One content script in charge of a page, also across an extension update.
 *
 * When Chrome updates (or reloads) the extension, the content scripts already running in open tabs lose their
 * extension: chrome.runtime calls fail ("Extension context invalidated"), but their event listeners stay in the page.
 * Their checks then hold a prompt and never let it go: in a real Chromium, Send did nothing in a ChatGPT tab left open
 * across an update until the person reloaded the page. The service worker now injects a fresh content script into
 * the open AI tabs after an update (service-worker.ts), and this module makes the old one stand down:
 *
 * - each content script, as it starts, writes its own instance id on the page's root element (the newest wins);
 * - every listener the content script adds (through EventTarget.prototype.addEventListener, patched in the content
 *   script's own isolated world only: the page's listeners are untouched) first asks standingDown(), and returns
 *   without doing anything when its extension is gone AND a newer content script has taken over the page.
 *
 * A content script whose extension is alive never stands down, whatever the page writes on its root element. One whose
 * extension is gone with no successor (the extension was removed) keeps its listeners: it fails closed, as before.
 */

export const INSTANCE_ATTRIBUTE = "data-hawk-ai-content-script";
const NATIVE_KEY = "__hawkAiNativeEventListeners";

type NativeListeners = {
  add: typeof EventTarget.prototype.addEventListener;
  remove: typeof EventTarget.prototype.removeEventListener;
};

export function extensionRuntimeAlive(): boolean {
  try {
    return Boolean(globalThis.chrome?.runtime?.id);
  } catch {
    return false;
  }
}

function newInstanceId(): string {
  try {
    return globalThis.crypto.randomUUID();
  } catch {
    return `${Date.now().toString(36)}-${Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }
}

function captureOf(options: boolean | AddEventListenerOptions | EventListenerOptions | undefined): boolean {
  return typeof options === "boolean" ? options : Boolean(options?.capture);
}

export type InstanceGuard = { instanceId: string; standingDown: () => boolean };

export function installInstanceGuard(
  instanceId: string = newInstanceId(),
  runtimeAlive: () => boolean = extensionRuntimeAlive,
): InstanceGuard {
  try {
    document.documentElement?.setAttribute(INSTANCE_ATTRIBUTE, instanceId);
  } catch {
    // No page root (a test without a document): nothing to take over.
  }
  const standingDown = (): boolean => {
    if (runtimeAlive()) return false;
    let current: string | null = null;
    try {
      current = document.documentElement?.getAttribute(INSTANCE_ATTRIBUTE) ?? null;
    } catch {
      current = null;
    }
    return Boolean(current) && current !== instanceId;
  };

  // The browser's own methods, kept once per world: a second content script in the same world wraps those, never the
  // first one's wrappers (which would make its listeners ask the old instance's question).
  const store = globalThis as unknown as Record<string, NativeListeners | undefined>;
  const native = store[NATIVE_KEY] || {
    add: EventTarget.prototype.addEventListener,
    remove: EventTarget.prototype.removeEventListener,
  };
  store[NATIVE_KEY] = native;

  const wrappers = new WeakMap<object, Map<string, EventListener>>();
  const wrapperFor = (type: string, listener: EventListenerOrEventListenerObject, capture: boolean): EventListener => {
    let byKey = wrappers.get(listener);
    if (!byKey) {
      byKey = new Map();
      wrappers.set(listener, byKey);
    }
    const key = `${type}\u0000${capture ? 1 : 0}`;
    let wrapper = byKey.get(key);
    if (!wrapper) {
      wrapper = function (this: unknown, event: Event): unknown {
        if (standingDown()) return undefined;
        return typeof listener === "function" ? listener.call(this, event) : listener.handleEvent(event);
      };
      byKey.set(key, wrapper);
    }
    return wrapper;
  };

  EventTarget.prototype.addEventListener = function (
    this: EventTarget,
    type: string,
    listener: EventListenerOrEventListenerObject | null,
    options?: boolean | AddEventListenerOptions,
  ): void {
    if (!listener) return native.add.call(this, type, listener, options);
    return native.add.call(this, type, wrapperFor(type, listener, captureOf(options)), options);
  };
  EventTarget.prototype.removeEventListener = function (
    this: EventTarget,
    type: string,
    listener: EventListenerOrEventListenerObject | null,
    options?: boolean | EventListenerOptions,
  ): void {
    const wrapper = listener ? wrappers.get(listener)?.get(`${type}\u0000${captureOf(options) ? 1 : 0}`) : undefined;
    return native.remove.call(this, type, wrapper || listener, options);
  };

  return { instanceId, standingDown };
}
