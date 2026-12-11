"use client";

import { useId, useState } from "react";

import { CopyButton } from "@/components/copy-button";

/** One way to run a command: an engine or a system (Podman first, Docker second), its lines, and a note under them. */
export type CommandVariant = { id?: string; label: string; lines: string[]; note?: string };

/**
 * Commands to type on the machine that runs Hawk AI, in one tab per engine or system (Podman first, Docker second),
 * each line with its own Copy button. Every tab is in the page (the ones not chosen hidden), so the printed guide and
 * a page without JavaScript still hold all of them. Settings → Updates and the guide (lib/guide, kind "commands").
 */
export function CommandTabs({ variants, caption, ui }: { variants: CommandVariant[]; caption?: React.ReactNode; ui?: string }) {
  const [chosen, setChosen] = useState(0);
  const base = useId();
  if (!variants.length) return null;
  const at = Math.min(chosen, variants.length - 1);
  return (
    <div className="cmd-tabs" data-ui={ui}>
      {caption ? <div className="muted small cmd-caption">{caption}</div> : null}
      <div className="seg cmd-seg" role="tablist" aria-label="Engine">
        {variants.map((v, i) => (
          <button
            key={v.id ?? v.label}
            type="button"
            role="tab"
            id={`${base}-tab-${i}`}
            aria-selected={i === at}
            aria-controls={`${base}-panel-${i}`}
            className={i === at ? "on" : undefined}
            data-variant={v.id ?? v.label}
            onClick={() => setChosen(i)}
          >
            {v.label}
          </button>
        ))}
      </div>
      {variants.map((v, i) => (
        <div key={v.id ?? v.label} role="tabpanel" id={`${base}-panel-${i}`} aria-labelledby={`${base}-tab-${i}`} hidden={i !== at} data-variant-panel={v.id ?? v.label}>
          {v.lines.map((line, j) => (
            <div className="cmd-line" key={j}>
              <pre className="code">
                <code data-command>{line}</code>
              </pre>
              <CopyButton text={line} what={`${v.label} command ${j + 1}`} />
            </div>
          ))}
          {v.note ? <p className="muted small cmd-note">{v.note}</p> : null}
        </div>
      ))}
    </div>
  );
}
