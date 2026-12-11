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

/**
 * A Copy button for one command or value, with what happened beside it ("Copied", or how to copy by hand). The
 * installation ID (licence-tools.tsx), the commands of Settings → Updates and the guide's command blocks use it.
 */
export function CopyButton({ text, label = "Copy", className = "sm", what = "" }: { text: string; label?: string; className?: string; what?: string }) {
  const [said, setSaid] = useState("");
  return (
    <span className="copy-button">
      <button
        type="button"
        className={className}
        aria-label={what ? `${label} ${what}` : label}
        onClick={async () => {
          setSaid((await copyText(text)) ? "Copied" : "Select it and copy");
          setTimeout(() => setSaid(""), 2500);
        }}
      >
        {label}
      </button>
      <span role="status" aria-live="polite" className="copy-said">
        {said}
      </span>
    </span>
  );
}
