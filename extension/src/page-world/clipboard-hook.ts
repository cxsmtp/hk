/**
 * Runs in the page's own JavaScript world with the file picker hook (manifest "world": "MAIN"). A site's own copy
 * button writes an AI reply to the clipboard from the site's memory (navigator.clipboard.writeText / write), which the
 * content script's isolated world cannot see. Before such a write, the text is handed to the content script through
 * two attributes on <html> and a synchronous event: if it holds a value or term of a reply Hawk AI masked or blocked,
 * the content script answers with the text to copy instead (masked, or a notice for a blocked reply). Without an
 * answer (no content script on the page, or nothing to change) the write goes ahead unchanged.
 * No policy, decision or reply is kept here.
 */

export const CLIPBOARD_CHECK_EVENT = "hawk-clipboard-check";
export const CLIPBOARD_REQUEST_ATTRIBUTE = "data-hawk-clipboard-request";
export const CLIPBOARD_REPLY_ATTRIBUTE = "data-hawk-clipboard-reply";
const INSTALLED_FLAG = "__hawkClipboardHookInstalled";

/** Ask the content script whether this text may be copied as it is: the text to copy instead, or null. */
export function askContentScript(text: string, doc: Document = document): string | null {
  const root = doc.documentElement;
  if (!root || !text) return null;
  try {
    root.removeAttribute(CLIPBOARD_REPLY_ATTRIBUTE);
    root.setAttribute(CLIPBOARD_REQUEST_ATTRIBUTE, text);
    doc.dispatchEvent(new Event(CLIPBOARD_CHECK_EVENT));
    return root.getAttribute(CLIPBOARD_REPLY_ATTRIBUTE);
  } catch {
    return null;
  } finally {
    root.removeAttribute(CLIPBOARD_REQUEST_ATTRIBUTE);
    root.removeAttribute(CLIPBOARD_REPLY_ATTRIBUTE);
  }
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

function htmlToText(html: string): string {
  try {
    return new DOMParser().parseFromString(html, "text/html").body.textContent || "";
  } catch {
    return html;
  }
}

type ClipboardLike = {
  writeText?: (text: string) => Promise<void>;
  write?: (items: ClipboardItem[]) => Promise<void>;
};

export function installClipboardHook(scope: typeof globalThis = globalThis): void {
  const record = scope as unknown as Record<string, unknown>;
  if (record[INSTALLED_FLAG]) return;
  record[INSTALLED_FLAG] = true;
  const clipboard = (scope.navigator as Navigator | undefined)?.clipboard as ClipboardLike | undefined;
  if (!clipboard) return;
  const doc = scope.document;

  const originalWriteText = clipboard.writeText;
  if (typeof originalWriteText === "function") {
    clipboard.writeText = function writeText(text: string): Promise<void> {
      const replacement = askContentScript(String(text ?? ""), doc);
      return originalWriteText.call(clipboard, replacement ?? text);
    };
  }

  const originalWrite = clipboard.write;
  const ItemCtor = (scope as unknown as { ClipboardItem?: typeof ClipboardItem }).ClipboardItem;
  if (typeof originalWrite === "function" && ItemCtor) {
    clipboard.write = async function write(items: ClipboardItem[]): Promise<void> {
      const out: ClipboardItem[] = [];
      for (const item of items || []) {
        const types = Array.from(item.types || []);
        const plainType = types.find((type) => type === "text/plain");
        const htmlType = types.find((type) => type === "text/html");
        if (!plainType && !htmlType) {
          out.push(item);
          continue;
        }
        const plain = plainType ? await (await item.getType(plainType)).text() : "";
        const html = htmlType ? await (await item.getType(htmlType)).text() : "";
        const replacement = askContentScript(plain || htmlToText(html), doc)
          ?? (plain && html ? askContentScript(htmlToText(html), doc) : null);
        if (replacement === null) {
          out.push(item);
          continue;
        }
        const parts: Record<string, Blob> = {};
        for (const type of types) {
          if (type === "text/plain") parts[type] = new Blob([replacement], { type });
          else if (type === "text/html") parts[type] = new Blob([`<p>${escapeHtml(replacement)}</p>`], { type });
          // Other representations (an image of the reply, rich formats) are left out: they could carry the original.
        }
        out.push(new ItemCtor(parts));
      }
      return originalWrite.call(clipboard, out);
    };
  }
}
