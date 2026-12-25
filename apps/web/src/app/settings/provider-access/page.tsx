"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { ACCESS_LABELS, type ProviderAccessView, type ProviderSession } from "@/lib/provider";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");

/**
 * Settings → Provider access (HK-00.03.78): whether the service provider's operators may work in this tenant (always,
 * after an owner or admin approves each session, or never), the requests waiting, the sessions in force (with End),
 * and the recent ones. Every request a provider operator makes here is also in Settings → Audit log. Only this
 * tenant's own owners and admins change it; a provider operator in a session sees it read-only.
 */
export default function ProviderAccessSettingsPage() {
  const [view, setView] = useState<ProviderAccessView | null>(null);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    request<ProviderAccessView>("/settings/provider-access").then(setView).catch((failure) => setLoadError(message(failure)));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function change(access: string) {
    if (!view || access === view.access) return;
    if (access === "never" && !(await askConfirm("Never allow provider access? Any provider session in this tenant ends now and new requests are refused.", { confirmLabel: "Never allow", danger: true }))) return;
    setBusy(true);
    try {
      setView(await request<ProviderAccessView>("/settings/provider-access", { method: "PUT", body: JSON.stringify({ access }) }));
      setError("");
      setNote("Saved.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function act(row: ProviderSession, what: "approve" | "deny" | "end") {
    const question =
      what === "approve"
        ? `Let ${row.operator} work in this tenant for ${row.minutes} minutes? Reason given: "${row.reason}"`
        : what === "deny"
          ? `Deny ${row.operator}'s request?`
          : `End ${row.operator}'s session now?`;
    if (!(await askConfirm(question, { confirmLabel: what === "approve" ? "Approve" : what === "deny" ? "Deny" : "End session", danger: what !== "approve" }))) return;
    setBusy(true);
    try {
      const path = what === "end" ? `/settings/provider-access/sessions/${encodeURIComponent(row.id)}/end` : `/settings/provider-access/requests/${encodeURIComponent(row.id)}/${what}`;
      await request(path, { method: "POST", body: "{}" });
      setError("");
      setNote(what === "approve" ? "Approved." : what === "deny" ? "Denied." : "Session ended.");
      load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  const list = (rows: ProviderSession[], actions: (row: ProviderSession) => React.ReactNode, empty: string) => (
    <table>
      <thead>
        <tr>
          <th>Operator</th>
          <th>Reason</th>
          <th>Asked</th>
          <th>Until</th>
          <th>Status</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.id}>
            <td>{row.operatorName ? `${row.operatorName} (${row.operator})` : row.operator}</td>
            <td>{row.reason}</td>
            <td>{when(row.requestedAt)}</td>
            <td>{row.status === "active" ? when(row.expiresAt) : `${row.minutes} min`}</td>
            <td>{row.status}{row.endedReason ? ` · ${row.endedReason}` : ""}</td>
            <td>{actions(row)}</td>
          </tr>
        ))}
        {rows.length === 0 ? (
          <tr>
            <td colSpan={6} className="muted">{empty}</td>
          </tr>
        ) : null}
      </tbody>
    </table>
  );

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-provider-access">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Provider access</h1>
            <span className="crumbs">whether your service provider may work in this tenant · Owners and admins only</span>
          </div>
        </div>
        <div id="tab">
          {loadError ? <p className="err">{loadError}</p> : null}
          {!view && !loadError ? <p className="muted">Loading…</p> : null}
          {view ? (
            <>
              <div className="panel">
                <h2>
                  Allow provider access <small>{view.access}</small>
                </h2>
                <p className="muted">
                  A provider operator works here only through a session that has a reason, ends on its own (at most 4 hours), and is recorded request by request in this tenant&apos;s audit log. They hold an admin&apos;s permissions, never an owner&apos;s, and cannot change sign-in, single sign-on, passwords, keys or this setting.
                </p>
                <form className="form" onSubmit={(event) => event.preventDefault()}>
                  {view.modes.map((mode) => (
                    <label key={mode} className="row">
                      <input type="radio" name="provider-access" value={mode} checked={view.access === mode} disabled={busy || !view.canChange} onChange={() => void change(mode)} />
                      {ACCESS_LABELS[mode] ?? mode}
                    </label>
                  ))}
                </form>
                {!view.canChange ? <p className="muted">Only this tenant&apos;s own owners and admins change this.</p> : null}
              </div>
              <div className="panel">
                <h2>Waiting for approval</h2>
                {list(
                  view.pending,
                  (row) =>
                    view.canChange ? (
                      <>
                        <button type="button" className="btn" disabled={busy} onClick={() => void act(row, "approve")}>Approve</button>
                        <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void act(row, "deny")}>Deny</button>
                      </>
                    ) : null,
                  "No request waiting.",
                )}
              </div>
              <div className="panel">
                <h2>In force</h2>
                {list(
                  view.active,
                  (row) => (view.canChange ? <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void act(row, "end")}>End session</button> : null),
                  "No provider session in force.",
                )}
              </div>
              <div className="panel">
                <h2>Recent</h2>
                {list(view.recent, () => null, "None yet.")}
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
