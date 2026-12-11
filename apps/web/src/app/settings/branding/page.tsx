"use client";

import "../ftr-settings.css";

import { useEffect, useRef, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { BrandLogo } from "@/components/brand-logo";
import { ServerSettingNote } from "@/components/server-setting-note";
import { api } from "@/lib/api";
import { errorMessageFrom } from "@/lib/licence";
import { setBranding, useInstallationAdmin } from "@/lib/settings-console";
import type { BrandingPatch, BrandingView } from "@/lib/settings-console";
import { errorBody } from "@/lib/api-error";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const MODES = ["light", "dark", "system"] as const;
type Text = "appName" | "tagline" | "organisationName";

/**
 * Settings → Branding, laid out and worded as FTR Command Center's (public/js/settings.js `branding()`): saved as it
 * changes (names after a pause, a choice at once), a refused change putting back the last saved one. The names and the
 * look can change; the logo (the menu's and the browser tab's) is Hawk AI's own and fixed (components/brand-logo.tsx).
 */
export default function BrandingSettingsPage() {
  const [good, setGood] = useState<BrandingView | null>(null);
  const [text, setText] = useState<Record<Text, string>>({ appName: "", tagline: "", organisationName: "" });
  const [saved, setSaved] = useState<{ text: string; bad: boolean }>({ text: "All changes are saved.", bad: false });
  const [loadError, setLoadError] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Branding is the whole server's: a workspace admin who is not one of its administrators sees it read-only.
  const readOnly = useInstallationAdmin() === false;

  useEffect(() => {
    api
      .getBranding()
      .then((b) => {
        setGood(b);
        setText({ appName: b.appName, tagline: b.tagline, organisationName: b.organisationName });
      })
      .catch((error) => setLoadError(message(error)));
  }, []);

  async function save(patch: BrandingPatch): Promise<boolean> {
    setSaved({ text: "Saving…", bad: false });
    try {
      const b = await api.saveBranding(patch);
      setGood(b);
      setBranding(b);
      setSaved({ text: `All changes are saved ✓ ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`, bad: false });
      return true;
    } catch (error) {
      // Refused: the last good setting stays, and the page shows it again.
      setSaved({ text: `${message(error)} The last saved setting is kept.`, bad: true });
      if (good) setText({ appName: good.appName, tagline: good.tagline, organisationName: good.organisationName });
      return false;
    }
  }

  function typed(name: Text, value: string) {
    setText((current) => ({ ...current, [name]: value }));
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => void save({ [name]: value }), 600);
  }

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-branding">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Branding</h1>
            <span className="crumbs">for the whole of Hawk AI · Owners and admins only</span>
          </div>
        </div>
        <div id="tab">
          {loadError ? (
            <div className="panel">
              <div className="empty">
                <b>{loadError}</b>
              </div>
            </div>
          ) : null}
          {!good && !loadError ? <p className="muted">Loading…</p> : null}
          {good ? (
            <>
              {readOnly ? <ServerSettingNote readOnly /> : <div className="saved-banner">✓ Changes save as you type.</div>}
              <div className="panel brand-page">
                <h2>Branding</h2>
                <form className="form" id="bf" autoComplete="off" onSubmit={(event) => event.preventDefault()}>
                  <fieldset className="ro-fieldset" disabled={readOnly}>
                  <div className="brand-grid">
                    <label className="f">
                      App name
                      <input name="appName" maxLength={40} value={text.appName} onChange={(event) => typed("appName", event.target.value)} />
                    </label>
                    <label className="f">
                      Under the name
                      <input name="tagline" maxLength={40} value={text.tagline} placeholder="AI control plane" onChange={(event) => typed("tagline", event.target.value)} />
                    </label>
                    <label className="f">
                      <span>
                        Company name <small>on every report</small>
                      </span>
                      <input name="organisationName" maxLength={120} value={text.organisationName} onChange={(event) => typed("organisationName", event.target.value)} />
                    </label>
                    {/* FTR keeps the accent colour in the form, hidden: each look has its own. */}
                    <label className="f" hidden>
                      Accent colour
                      <span className="colour">
                        <input type="color" name="accent" defaultValue={good.accent || "#5cb8d0"} onChange={(event) => void save({ accent: event.target.value })} />
                        <span>{good.accent || "From the look"}</span>
                      </span>
                    </label>
                  </div>
                  <div className="f">
                    <span>
                      Logo <small>Hawk AI&apos;s logo, in the menu and on the browser tab. It is fixed; the names above can change.</small>
                    </span>
                    <div className="img-pick">
                      <BrandLogo className="h-14 w-14 rounded-xl" />
                    </div>
                  </div>
                  <div className="f">
                    <span>
                      Look of the app <small>Everyone&apos;s look until they choose their own in the account menu: light (the default), dark, or as each person&apos;s device is set.</small>
                    </span>
                  </div>
                  <div className="seg" id="b-modes">
                    {MODES.map((m) => (
                      <button key={m} type="button" data-m={m} className={good.mode === m ? "primary" : ""} onClick={() => void save({ mode: m })}>
                        {m[0].toUpperCase()}
                        {m.slice(1)}
                      </button>
                    ))}
                  </div>
                  </fieldset>
                </form>
              </div>
              {readOnly ? null : (
                <div className={`saved-foot${saved.bad ? " bad" : ""}`} id="bsaved" role="status">
                  {saved.text}
                </div>
              )}
            </>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
