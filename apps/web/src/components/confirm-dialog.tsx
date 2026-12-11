"use client";

import "@/app/settings/ftr-settings.css";

import { useCallback, useEffect, useRef, useState } from "react";

/**
 * The console's own "Are you sure?" box, in place of the browser's window.confirm: the same look as every other dialog
 * (FTR's ftr-dialog), a Cancel and a confirming button, Esc or a click outside cancels, the confirming button has the
 * focus, and the focus goes back where it was when it closes. Any page asks with
 *
 *   if (!(await askConfirm("Remove Pat from this tenant?", { confirmLabel: "Remove", danger: true }))) return;
 *
 * and the one ConfirmHost (app/layout.tsx) shows the question.
 */

export type ConfirmOptions = {
  /** The dialog's title; the question itself is the text under it. */
  title?: string;
  /** The confirming button's words ("OK" unless given). */
  confirmLabel?: string;
  /** The cancelling button's words. */
  cancelLabel?: string;
  /** A change that cannot be taken back, or that cuts someone off: the confirming button in red. */
  danger?: boolean;
};

type Ask = { id: number; message: string; options: ConfirmOptions; answer: (yes: boolean) => void };

let show: ((ask: Ask) => void) | null = null;
let asked = 0;
const waiting: Ask[] = [];

/** Ask the question in the console's dialog: true when the person confirms, false when they cancel. */
export function askConfirm(message: string, options: ConfirmOptions = {}): Promise<boolean> {
  return new Promise((resolve) => {
    asked += 1;
    const ask = { id: asked, message, options, answer: resolve };
    if (show) show(ask);
    else waiting.push(ask);
  });
}

/** Mounted once (app/layout.tsx): shows each question askConfirm asks, one at a time. */
export function ConfirmHost() {
  const [queue, setQueue] = useState<Ask[]>([]);
  useEffect(() => {
    show = (ask) => setQueue((q) => [...q, ask]);
    if (waiting.length) setQueue((q) => [...q, ...waiting.splice(0)]);
    return () => {
      show = null;
    };
  }, []);
  const current = queue[0] ?? null;
  const done = useCallback(
    (yes: boolean) => {
      if (!current) return;
      setQueue((q) => q.slice(1));
      current.answer(yes);
    },
    [current],
  );
  return current ? <ConfirmBox key={current.id} ask={current} onAnswer={done} /> : null;
}

function ConfirmBox({ ask, onAnswer }: { ask: Ask; onAnswer: (yes: boolean) => void }) {
  const ok = useRef<HTMLButtonElement>(null);
  const before = useRef<Element | null>(null);
  useEffect(() => {
    before.current = document.activeElement;
    ok.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        // Only this box closes: a dialog it was asked from (People's Manage) stays open.
        e.preventDefault();
        e.stopPropagation();
        onAnswer(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      const back = before.current;
      if (back instanceof HTMLElement && back.isConnected) back.focus();
    };
  }, [onAnswer]);
  const { title = "Are you sure?", confirmLabel = "OK", cancelLabel = "Cancel", danger = false } = ask.options;
  return (
    <div className="ftr-settings" data-ui="confirm-dialog">
      <div className="ftr-dialog-wrap" onClick={(e) => e.target === e.currentTarget && onAnswer(false)}>
        <div className="ftr-dialog" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-text">
          <div className="dh">
            <h2 id="confirm-title">{title}</h2>
          </div>
          <div className="db">
            <p id="confirm-text">{ask.message}</p>
          </div>
          <div className="df">
            <button type="button" className="ghost" onClick={() => onAnswer(false)}>
              {cancelLabel}
            </button>
            <button type="button" ref={ok} className={danger ? "danger" : "primary"} data-confirm onClick={() => onAnswer(true)}>
              {confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
