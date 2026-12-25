/**
 * Runs in the page's own JavaScript world (manifest "world": "MAIN", at document_start) on the AI sites. The upload
 * checks live in the content script's isolated world, which cannot see two ways a page can get files:
 * - a file input the page creates and clicks without adding it to the page (or inside a closed shadow root): its
 *   events reach no document listener. Before its picker opens, the input is announced on the document
 *   (FILE_INPUT_ARMED_EVENT, relatedTarget = the input), so the content script listens on the input itself;
 * - window.showOpenFilePicker (File System Access API): the chosen files are put in a detached file input that is
 *   announced and given a "change", so the content script checks them like any upload. The page gets the files only
 *   when the check lets them through (a re-sent "change"); a blocked selection ("cancel") reads as a cancelled picker.
 * No policy, decision or file content is handled here.
 */

import { installClipboardHook } from "./clipboard-hook";

export const FILE_INPUT_ARMED_EVENT = "hawk-file-input-armed";
const INSTALLED_FLAG = "__hawkFilePickerHookInstalled";
/** Without an answer from the content script (not running on this page), the picker result is handed over unchanged. */
const UNCHECKED_RELEASE_MS = 30_000;

function announce(input: HTMLInputElement): void {
  try {
    const event = new MouseEvent(FILE_INPUT_ARMED_EVENT, { bubbles: false, cancelable: false, relatedTarget: input });
    document.dispatchEvent(event);
  } catch {
    // Announcing is best effort; a connected input is still covered by the document listeners.
  }
}

type FileHandleLike = { getFile: () => Promise<File> };
type OpenFilePicker = (options?: unknown) => Promise<FileHandleLike[]>;

function checkFilesThroughProxyInput(files: File[]): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    if (typeof DataTransfer === "undefined") {
      resolve(true);
      return;
    }
    const proxy = document.createElement("input");
    proxy.type = "file";
    proxy.multiple = true;
    const transfer = new DataTransfer();
    for (const file of files) transfer.items.add(file);
    let settled = false;
    const finish = (allowed: boolean): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      proxy.removeEventListener("change", onChange);
      proxy.removeEventListener("cancel", onCancel);
      resolve(allowed);
    };
    // The content script stops the first "change" at the input (capture) and re-sends one only when it allows it.
    const onChange = (): void => finish(true);
    const onCancel = (): void => finish(false);
    const timer = setTimeout(() => finish(true), UNCHECKED_RELEASE_MS);
    proxy.addEventListener("change", onChange);
    proxy.addEventListener("cancel", onCancel);
    announce(proxy);
    proxy.files = transfer.files;
    proxy.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    proxy.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

export function installFilePickerHook(scope: typeof globalThis = globalThis): void {
  const record = scope as unknown as Record<string, unknown>;
  if (record[INSTALLED_FLAG]) return;
  record[INSTALLED_FLAG] = true;

  const inputProto = scope.HTMLInputElement?.prototype;
  if (inputProto) {
    const originalClick = inputProto.click;
    inputProto.click = function click(this: HTMLInputElement): void {
      if (this.type === "file") announce(this);
      return originalClick.call(this);
    };
    const originalShowPicker = (inputProto as { showPicker?: () => void }).showPicker;
    if (typeof originalShowPicker === "function") {
      (inputProto as { showPicker?: () => void }).showPicker = function showPicker(this: HTMLInputElement): void {
        if (this.type === "file") announce(this);
        return originalShowPicker.call(this);
      };
    }
  }

  const pickerHost = scope as unknown as { showOpenFilePicker?: OpenFilePicker };
  const originalPicker = pickerHost.showOpenFilePicker;
  if (typeof originalPicker === "function") {
    pickerHost.showOpenFilePicker = async function showOpenFilePicker(options?: unknown): Promise<FileHandleLike[]> {
      const handles = await originalPicker.call(scope, options);
      const files = await Promise.all(handles.map((handle) => handle.getFile()));
      if (!(await checkFilesThroughProxyInput(files))) {
        throw new DOMException("The user aborted a request.", "AbortError");
      }
      return handles;
    };
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  installFilePickerHook(window);
  // The same page-world script also routes a site's own clipboard writes past the reply check (clipboard-hook.ts).
  installClipboardHook(window);
}
