"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { keptSummary, parseRetentionDays, type PromptTextView } from "@/lib/prompt-text";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const num = (n: number | null | undefined) => (n ?? 0).toLocaleString("en");
const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");

/**
 * Settings → Prompt text: whether Hawk AI keeps the text of the prompts it sees. Off by default: a prompt keeps its
 * redacted form, fingerprint and length, a very sensitive one its fingerprint and length only. An Owner or admin can keep the full
 * text for a number of days (encrypted, removed when the days are up) for audited investigations, and purge what is
 * kept, including text kept by versions before 0.3.73.
 */
export default function PromptTextSettingsPage() {
  const [view, setView] = useState<PromptTextView | null>(null);
  const [days, setDays] = useState("30");
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const show = useCallback((next: PromptTextView) => {
    setView(next);
    setDays(String(next.keepPromptText ? next.retentionDays : next.defaultRetentionDays));
  }, []);

  useEffect(() => {
    request<PromptTextView>("/settings/prompt-text").then(show).catch((failure) => setLoadError(message(failure)));
  }, [show]);

  async function save(keep: boolean) {
    const retention = parseRetentionDays(days);
    if (keep && retention === null) {
      setError("Keep prompt text for 1 to 3650 days.");
      return;
    }
    if (keep && !(await askConfirm(`Keep the full text of prompts for ${retention} days? It is encrypted and shown only through an audited, one-time reveal.`))) return;
    setBusy(true);
    try {
      show(await request<PromptTextView>("/settings/prompt-text", { method: "PUT", body: JSON.stringify({ keepPromptText: keep, retentionDays: retention ?? undefined }) }));
      setError("");
      setNote(keep ? "Prompt text is kept from now on." : "Prompt text is no longer kept for new prompts.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function purge() {
    if (!view) return;
    if (!(await askConfirm(`Remove the stored text of ${num(view.counts.withText)} prompts? Their fingerprint and redacted form stay. This cannot be undone.`))) return;
    setBusy(true);
    try {
      const next = await request<PromptTextView>("/settings/prompt-text/purge", { method: "POST", body: JSON.stringify({ confirm: true }) });
      show(next);
      setError("");
      setNote(`Removed the text of ${num(next.purged)} prompts.`);
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-prompt-text">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Prompt text</h1>
            <span className="crumbs">what Hawk AI keeps of the prompts it sees · Owners and admins only</span>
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
          {!view && !loadError ? <p className="muted">Loading…</p> : null}
          {view ? (
            <>
              <div className="panel">
                <h2>
                  Keep prompt text <small>{view.keepPromptText ? "On" : "Off (the default)"}</small>
                </h2>
                <p className="muted" data-ui="prompt-text-summary">{keptSummary(view)}</p>
                <form className="form" onSubmit={(event) => event.preventDefault()}>
                  <label>
                    Keep for (days)
                    <input type="number" min={1} max={3650} value={days} onChange={(event) => setDays(event.target.value)} aria-label="Keep prompt text for (days)" />
                  </label>
                  <div className="row">
                    {view.keepPromptText ? (
                      <>
                        <button type="button" className="btn" disabled={busy} onClick={() => void save(true)}>Save period</button>
                        <button type="button" className="btn ghost" disabled={busy} onClick={() => void save(false)}>Stop keeping prompt text</button>
                      </>
                    ) : (
                      <button type="button" className="btn" disabled={busy} onClick={() => void save(true)}>Keep prompt text</button>
                    )}
                  </div>
                </form>
              </div>
              <div className="panel">
                <h2>
                  Stored prompts <small>this organisation</small>
                </h2>
                <table data-ui="prompt-text-counts">
                  <tbody>
                    <tr><td>Prompts recorded</td><td>{num(view.counts.total)}</td></tr>
                    <tr><td>Fingerprint and length only</td><td>{num(view.counts.hashOnly)}</td></tr>
                    <tr><td>Redacted form</td><td>{num(view.counts.redacted)}</td></tr>
                    <tr><td>With stored text</td><td>{num(view.counts.withText)}{view.oldestTextAt ? ` (oldest ${day(view.oldestTextAt)})` : ""}</td></tr>
                  </tbody>
                </table>
                {view.counts.withText > 0 ? (
                  <div className="row">
                    <p className="muted">
                      {view.keepPromptText ? "Text older than the period above is removed every hour." : "Text kept before this version stays until you remove it."}
                    </p>
                    <button type="button" className="btn danger" disabled={busy} onClick={() => void purge()} data-ui="prompt-text-purge">Purge stored prompt text</button>
                  </div>
                ) : null}
              </div>
              {error ? <p className="err">{error}</p> : null}
              {note && !error ? <p className="muted">{note}</p> : null}
            </>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
