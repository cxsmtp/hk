"use client";

import { useCallback, useEffect, useRef, useState, type CSSProperties, type SyntheticEvent } from "react";
import { createPortal } from "react-dom";

/**
 * Hawk AI's logo (public/hawk-ai/logo.png; the browser-tab icon is the same picture: app/icon.png, apple-icon.png,
 * favicon.ico, and the extension's icons/). It is fixed: Settings → Branding changes the names shown beside it, never
 * the logo.
 *
 * Hovering it (or focusing it with the keyboard) shows it enlarged with a line about the hawk's eyes. It is drawn as a
 * CSS background, not an <img>, and cannot be dragged, selected or right-clicked, so the browser offers no "Save
 * image" or "Copy image". (Nothing on a web page stops a screenshot; this stops the casual copy.)
 */
export const BRAND_LOGO_SRC = "/hawk-ai/logo.png";

export const BRAND_LOGO_TITLE = "Eyes of the hawk";
export const BRAND_LOGO_TOOLTIP =
  "A hawk sees four to eight times sharper than we do and spots a mouse from a mile up. Hawk AI gives you that " +
  "sight over AI: every prompt, every upload, every app, seen as it happens. Nothing slips past its eyes, and when " +
  "it matters, you take control.";

const picture: CSSProperties = {
  backgroundImage: `url(${BRAND_LOGO_SRC})`,
  backgroundSize: "contain",
  backgroundPosition: "center",
  backgroundRepeat: "no-repeat",
  WebkitTouchCallout: "none",
};

const block = (event: SyntheticEvent) => event.preventDefault();

const CARD_WIDTH = 288;

export function BrandLogo({ className = "h-9 w-9 rounded-xl" }: { className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [at, setAt] = useState<{ left: number; top: number } | null>(null);
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);

  const open = useCallback(() => {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const left = Math.max(8, Math.min(box.left, window.innerWidth - CARD_WIDTH - 8));
    const below = box.bottom + 8;
    // Under the logo, or above it when there is no room below.
    const top = below + 340 > window.innerHeight ? Math.max(8, box.top - 348) : below;
    setAt({ left, top });
  }, []);
  const close = useCallback(() => setAt(null), []);

  useEffect(() => {
    if (!at) return;
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [at, close]);

  return (
    <>
      <span
        ref={ref}
        data-ui="brand-logo"
        role="img"
        aria-label={`Hawk AI. ${BRAND_LOGO_TITLE}: ${BRAND_LOGO_TOOLTIP}`}
        tabIndex={0}
        draggable={false}
        onMouseEnter={open}
        onMouseLeave={close}
        onFocus={open}
        onBlur={close}
        onContextMenu={block}
        onDragStart={block}
        onCopy={block}
        className={`block shrink-0 cursor-zoom-in select-none overflow-hidden bg-white outline-hidden transition-transform duration-200 hover:scale-110 focus-visible:ring-2 focus-visible:ring-orange-400 ${className}`}
        style={picture}
      />
      {mounted && at
        ? createPortal(
            <div
              data-ui="brand-logo-card"
              role="tooltip"
              onContextMenu={block}
              onDragStart={block}
              onCopy={block}
              className="pointer-events-none fixed z-[1000] select-none rounded-2xl border border-amber-200 bg-white p-4 text-slate-800 shadow-2xl"
              style={{ left: at.left, top: at.top, width: CARD_WIDTH }}
            >
              <span aria-hidden className="mx-auto block h-44 w-44" style={picture} />
              <p className="mt-2 text-center text-sm font-semibold tracking-wide text-amber-700">{BRAND_LOGO_TITLE}</p>
              <p className="mt-1 text-center text-xs leading-relaxed text-slate-600">{BRAND_LOGO_TOOLTIP}</p>
            </div>,
            document.body,
          )
        : null}
    </>
  );
}
