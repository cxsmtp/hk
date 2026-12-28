"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { ENROLMENT_CHOICES, enrolmentOpen, gateTime, type PrivateAccessDevice, type PrivateAccessRequest, type PrivateAccessView } from "@/lib/private-access";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");

/**
 * Settings → Private access (HK-00.03.83): when the server runs with HAWK_PRIVATE_GATE=on, only approved devices reach
 * Hawk AI at all. Here the installation's administrators approve or deny new devices (by the request code each new
 * browser shows), rename and revoke approved ones, rotate the cookie key, and open an enrolment window for the browser
 * extension and endpoint agents to enrol. Every change is in Settings → Audit log.
 */
export default function PrivateAccessSettingsPage() {
  const [view, setView] = useState<PrivateAccessView | null>(null);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    request<PrivateAccessView>("/settings/private-access").then(setView).catch((failure) => setLoadError(message(failure)));
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  async function run(path: string, init: RequestInit, done: string) {
    setBusy(true);
    try {
      await request(path, init);
      setError("");
      setNote(done);
      load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function decide(row: PrivateAccessRequest, approve: boolean) {
    const question = approve
      ? `Approve the device showing the code ${row.code}? Only approve a code you can see on your own device right now.`
      : `Deny the request with the code ${row.code}?`;
    if (!(await askConfirm(question, { confirmLabel: approve ? "Approve" : "Deny", danger: !approve }))) return;
    await run(`/settings/private-access/requests/${encodeURIComponent(row.id)}/${approve ? "approve" : "deny"}`, { method: "POST", body: "{}" }, approve ? "Approved: that device continues within 10 seconds." : "Denied.");
  }

  async function revoke(row: PrivateAccessDevice) {
    const warning = row.current ? " This is the device you are using: you will need a setup code or another approved device to get back in." : "";
    if (!(await askConfirm(`Revoke ${row.name}?${warning}`, { confirmLabel: "Revoke", danger: true }))) return;
    await run(`/settings/private-access/devices/${encodeURIComponent(row.id)}/revoke`, { method: "POST", body: "{}" }, "Revoked.");
  }

  async function revokeOthers() {
    if (!(await askConfirm("Revoke every approved device except this one?", { confirmLabel: "Revoke all others", danger: true }))) return;
    await run("/settings/private-access/devices/revoke-all", { method: "POST", body: JSON.stringify({ include_this_device: false }) }, "Every other device was revoked.");
  }

  async function rename(row: PrivateAccessDevice) {
    const name = window.prompt("A name for this device", row.name);
    if (!name || name === row.name) return;
    await run(`/settings/private-access/devices/${encodeURIComponent(row.id)}`, { method: "PATCH", body: JSON.stringify({ name }) }, "Renamed.");
  }

  async function rotate() {
    if (!(await askConfirm("Rotate the key? Every other device must be approved again; this one stays approved.", { confirmLabel: "Rotate key", danger: true }))) return;
    await run("/settings/private-access/rotate-key", { method: "POST", body: "{}" }, "Key rotated.");
  }

  async function enrolment(minutes: number) {
    await run("/settings/private-access/enrolment", { method: "POST", body: JSON.stringify({ minutes }) }, minutes ? "Enrolment window open." : "Enrolment window closed.");
  }

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-private-access">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Private access</h1>
            <span className="crumbs">only approved devices reach Hawk AI · Installation administrators only</span>
          </div>
        </div>
        <div id="tab">
          {loadError ? <p className="err">{loadError}</p> : null}
          {!view && !loadError ? <p className="muted">Loading…</p> : null}
          {view ? (
            <>
              <div className="panel">
                <h2>
                  Private access <small>{view.enabled ? "on" : "off"}</small>
                </h2>
                <p className="muted">
                  {view.enabled
                    ? "Every request to this server is checked first: a browser that is not approved sees only a page asking for approval, before Hawk AI's own sign-in. Approved devices stay approved for 180 days."
                    : "Private access is off on this server. It is turned on where Hawk AI is installed (HAWK_PRIVATE_GATE=on), for an installation only its administrators should reach."}
                </p>
              </div>
              <div className="panel">
                <h2>Waiting for approval</h2>
                <table>
                  <thead>
                    <tr>
                      <th>Request code</th>
                      <th>Browser</th>
                      <th>Network address</th>
                      <th>Asked</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {view.pending.map((row) => (
                      <tr key={row.id}>
                        <td><strong>{row.code}</strong></td>
                        <td>{row.user_agent || "—"}</td>
                        <td>{row.ip || "—"}</td>
                        <td>{gateTime(row.created_at)}</td>
                        <td>
                          <button type="button" className="btn" disabled={busy} onClick={() => void decide(row, true)}>Approve</button>
                          <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void decide(row, false)}>Deny</button>
                        </td>
                      </tr>
                    ))}
                    {view.pending.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="muted">No request waiting.</td>
                      </tr>
                    ) : null}
                  </tbody>
                </table>
              </div>
              <div className="panel">
                <h2>Approved devices</h2>
                <table>
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Approved</th>
                      <th>Last seen</th>
                      <th>Until</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {view.devices.map((row) => (
                      <tr key={row.id}>
                        <td>
                          {row.name}
                          {row.current ? <small> · this device</small> : null}
                        </td>
                        <td>{gateTime(row.approved_at)}{row.approved_by ? ` · ${row.approved_by}` : ""}</td>
                        <td>{gateTime(row.last_seen_at)}</td>
                        <td>{gateTime(row.expires_at)}</td>
                        <td>
                          <button type="button" className="btn ghost" disabled={busy} onClick={() => void rename(row)}>Rename</button>
                          <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void revoke(row)}>Revoke</button>
                        </td>
                      </tr>
                    ))}
                    {view.devices.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="muted">No approved device.</td>
                      </tr>
                    ) : null}
                  </tbody>
                </table>
                <p>
                  <button type="button" className="btn ghost danger" disabled={busy || view.devices.length < 2} onClick={() => void revokeOthers()}>Revoke all other devices</button>
                  <button type="button" className="btn ghost" disabled={busy} onClick={() => void rotate()}>Rotate key</button>
                </p>
              </div>
              <div className="panel">
                <h2>
                  Enrolment window <small>{enrolmentOpen(view) ? `open until ${gateTime(view.enrolment_open_until)}` : "closed"}</small>
                </h2>
                <p className="muted">
                  Browser extensions, endpoint agents and the MCP proxy enrol with a one-time token the gate cannot see. While a window is open, their enrolment requests alone pass the gate (each still needs a valid token). Once enrolled, they pass with their own credential.
                </p>
                <p>
                  {ENROLMENT_CHOICES.map((choice) => (
                    <button key={choice.minutes} type="button" className="btn ghost" disabled={busy} onClick={() => void enrolment(choice.minutes)}>Open for {choice.label}</button>
                  ))}
                  {enrolmentOpen(view) ? <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void enrolment(0)}>Close now</button> : null}
                </p>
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
