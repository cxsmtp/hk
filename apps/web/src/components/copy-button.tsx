"use client";

import { useState } from "react";

/** Copy text: the clipboard where the page may use it (HTTPS), else the selection (plain http, older Safari). */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Refused: fall back to the selection.
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  }
  document.body.removeChild(area);
  return copied;
}

/** How long the button says "Copied" (or how to copy by hand) before it reads "Copy" again. */
export const COPIED_MS = 2000;

/**
 * A Copy button for one command or value: once copied it reads "Copied" for two seconds (said to a screen reader too),
 * or says beside it how to copy by hand. The installation ID (licence-tools.tsx), the commands of Settings → Updates
 * and the guide's command blocks use it.
 */
export function CopyButton({ text, label = "Copy", className = "sm", what = "" }: { text: string; label?: string; className?: string; what?: string }) {
  const [said, setSaid] = useState("");
  const copied = said === "Copied";
  return (
    <span className="copy-button">
      <button
        type="button"
        className={className}
        aria-label={copied ? "Copied" : what ? `${label} ${what}` : label}
        data-copied={copied ? "true" : undefined}
        onClick={async () => {
          setSaid((await copyText(text)) ? "Copied" : "Select it and copy");
          setTimeout(() => setSaid(""), COPIED_MS);
        }}
      >
        {copied ? "Copied" : label}
      </button>
      {/* "Copied" is on the button itself; the status line says it to a screen reader, and shows only a failure. */}
      <span role="status" aria-live="polite" className={copied ? "copy-said sr-only" : "copy-said"}>
        {said}
      </span>
    </span>
  );
}
