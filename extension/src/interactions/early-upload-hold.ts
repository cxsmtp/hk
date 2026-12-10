/**
 * Files a person attaches while the extension is still starting on the page (policy sync, before the upload checks
 * are installed) are held, not let through unchecked: the file picker's change, a drop or a paste with files is
 * stopped at the window in the capture phase and the files are taken out of the input. Once the checks are installed
 * (or the extension knows there is no policy), release() hands each held upload back: a file input gets its files back
 * and a fresh "change"; a drop or paste is sent again. Hawk's upload checks then see them like a person's own.
 */
import { dispatchFileTransferForCheck } from "./data-transfer-hooks";

type HeldUpload =
  | { kind: "input"; input: HTMLInputElement; files: File[] }
  | { kind: "drop" | "paste"; target: EventTarget | null; files: File[]; clientX?: number; clientY?: number };

type TransferLike = { files?: ArrayLike<File> | null; items?: ArrayLike<{ kind?: string; getAsFile?: () => File | null }> | null };

function transferFiles(transfer: TransferLike | null | undefined): File[] {
  const out: File[] = [];
  for (const file of Array.from(transfer?.files || [])) if (file && !out.includes(file)) out.push(file);
  for (const item of Array.from(transfer?.items || [])) {
    if (String(item?.kind || "").toLowerCase() !== "file" || typeof item.getAsFile !== "function") continue;
    const file = item.getAsFile();
    if (file && !out.includes(file)) out.push(file);
  }
  return out;
}

function fileInputOf(event: Event): HTMLInputElement | null {
  const path = typeof event.composedPath === "function" ? event.composedPath() : [];
  const origin = (path.length ? path[0] : event.target) as unknown;
  return origin instanceof HTMLInputElement && origin.type === "file" ? origin : null;
}

export type EarlyUploadHold = {
  /** Hand the held uploads back to the page, to be checked by the listeners installed since. Idempotent. */
  release: () => void;
  /** How many uploads are held (tests). */
  heldCount: () => number;
};

export function installEarlyUploadHold(options: { onHold?: () => void } = {}): EarlyUploadHold {
  const held: HeldUpload[] = [];
  let released = false;

  const stop = (event: Event): void => {
    event.preventDefault();
    event.stopImmediatePropagation();
    event.stopPropagation();
    options.onHold?.();
  };

  const inputListener = (event: Event): void => {
    const input = fileInputOf(event);
    if (!input || !input.files || !input.files.length) return;
    if (event.type === "input") {
      stop(event);
      return;
    }
    const files = Array.from(input.files);
    stop(event);
    held.push({ kind: "input", input, files });
    try {
      input.value = "";
    } catch {
      // The held event still keeps the page's handlers from seeing the selection.
    }
  };

  const transferListener = (event: Event): void => {
    const transfer = (event as DragEvent).dataTransfer || (event as ClipboardEvent).clipboardData;
    const files = transferFiles(transfer as TransferLike | null);
    if (!files.length) return;
    stop(event);
    if (event.type === "drop" || event.type === "paste") {
      const pointer = event as Partial<MouseEvent>;
      held.push({ kind: event.type, target: event.target, files, clientX: pointer.clientX, clientY: pointer.clientY });
    }
  };

  window.addEventListener("input", inputListener, true);
  window.addEventListener("change", inputListener, true);
  window.addEventListener("drop", transferListener, true);
  window.addEventListener("dragover", transferListener, true);
  window.addEventListener("paste", transferListener, true);

  const release = (): void => {
    if (released) return;
    released = true;
    window.removeEventListener("input", inputListener, true);
    window.removeEventListener("change", inputListener, true);
    window.removeEventListener("drop", transferListener, true);
    window.removeEventListener("dragover", transferListener, true);
    window.removeEventListener("paste", transferListener, true);
    for (const upload of held.splice(0)) {
      if (upload.kind === "input") {
        try {
          if (typeof DataTransfer !== "undefined" && !(upload.input.files && upload.input.files.length)) {
            const transfer = new DataTransfer();
            for (const file of upload.files) transfer.items.add(file);
            upload.input.files = transfer.files;
          }
          upload.input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
          upload.input.dispatchEvent(new Event("change", { bubbles: true }));
        } catch {
          // The person attaches the file again.
        }
      } else {
        dispatchFileTransferForCheck(upload);
      }
    }
  };

  return { release, heldCount: () => held.length };
}
