"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { SIEM_FIELDS, siemConfig, streamState, type SiemKind, type SiemStream, type SiemView } from "@/lib/notifications";
import { useMyPermissions } from "@/lib/settings-console";
import { askConfirm } from "@/components/confirm-dialog";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "");
const num = (n: number) => n.toLocaleString("en");

/**
 * Settings → SIEM streaming (apps/api/app/api/routers/notifications.py, /settings/siem): the audit log, sent in order
 * from a cursor to syslog over TLS (RFC 5425, CEF or JSON), Splunk HEC or Microsoft Sentinel (Logs Ingestion API).
 * At least once: each event carries its id and sequence, so a resend is recognised. Owners and admins.
 */
export default function SiemStreamingPage() {
  const permissions = useMyPermissions();
  const manage = Boolean(permissions?.includes("settings.manage"));
  const [view, setView] = useState<SiemView | null>(null);
  const [loadError, setLoadError] = useState("");

  const load = useCallback(async () => {
    try {
      setView(await request<SiemView>("/settings/siem"));
      setLoadError("");
    } catch (error) {
      setLoadError(message(error));
    }
  }, []);

  useEffect(() => {
    if (permissions && manage) load().catch(() => undefined);
  }, [load, permissions, manage]);

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-siem">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">SIEM streaming</h1>
            <span className="crumbs">the audit log, in order, to syslog over TLS, Splunk or Sentinel · Owners and admins change it</span>
          </div>
        </div>
        <div id="tab">
          {permissions && !manage ? <p className="muted">Owners and admins set up SIEM streaming.</p> : null}
          {loadError ? (
            <div className="panel">
              <div className="empty">
                <b>{loadError}</b>
              </div>
            </div>
          ) : null}
          {manage && !view && !loadError ? <p className="muted">Loading…</p> : null}
          {view ? <Streams view={view} reload={load} /> : null}
          {view && view.streams.length < view.limits.streams ? <StreamForm view={view} done={load} /> : null}
        </div>
      </div>
    </AppShell>
  );
}

function Streams({ view, reload }: { view: SiemView; reload: () => Promise<void> }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [editing, setEditing] = useState<string | null>(null);

  const act = async (stream: SiemStream, what: "test" | "toggle" | "delete") => {
    if (what === "delete" && !(await askConfirm(`Delete "${stream.name}"? Its place in the audit log is forgotten.`))) return;
    setBusy(stream.id + what);
    setNote("");
    setError("");
    try {
      const path = `/settings/siem/streams/${encodeURIComponent(stream.id)}`;
      if (what === "test") setNote((await request<{ message: string }>(`${path}/test`, { method: "POST" })).message);
      else if (what === "toggle") await request(path, { method: "PATCH", body: JSON.stringify({ enabled: !stream.enabled }) });
      else await request(path, { method: "DELETE" });
      await reload();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="panel" data-ui="siem-streams">
      <h2>
        Streams{" "}
        <small>
          {view.streams.length} of {view.limits.streams} · up to {num(view.limits.batch)} events a request, every minute
        </small>
      </h2>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>State</th>
              <th>Sent</th>
              <th>Backlog</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {view.streams.map((stream) => {
              const state = streamState(stream);
              return (
                <tr key={stream.id}>
                  <td>
                    <b>{stream.name}</b>
                    <div className="small muted">
                      {stream.kindLabel}
                      {stream.kind === "syslog" ? ` · ${stream.config.host}:${stream.config.port} · ${String(stream.config.format).toUpperCase()}` : null}
                      {stream.kind === "splunk_hec" ? ` · ${stream.config.url}` : null}
                      {stream.kind === "sentinel" ? ` · ${stream.config.stream_name}` : null}
                    </div>
                  </td>
                  <td className="small">
                    <span className={`chip ${state.tone}`}>{state.text}</span>
                    {stream.lastError ? <div className="bad-t">{stream.lastError}</div> : null}
                    {stream.status === "failing" && stream.nextAttemptAt ? <div className="muted">Next try {when(stream.nextAttemptAt)}</div> : null}
                  </td>
                  <td className="small nowrap">
                    {num(stream.sent)}
                    <div className="muted">{stream.lastSentAt ? `last ${when(stream.lastSentAt)}` : "nothing yet"}</div>
                  </td>
                  <td className="small nowrap">
                    {num(stream.backlog)}
                    <div className="muted">
                      at {num(stream.cursor)} of {num(stream.head)}
                    </div>
                  </td>
                  <td className="nowrap">
                    <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(stream, "test")}>
                      {busy === stream.id + "test" ? "Sending…" : "Send test event"}
                    </button>{" "}
                    <button type="button" className="sm" onClick={() => setEditing(editing === stream.id ? null : stream.id)}>
                      Edit
                    </button>{" "}
                    <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(stream, "toggle")}>
                      {stream.enabled ? "Pause" : "Resume"}
                    </button>{" "}
                    <button type="button" className="sm danger" disabled={Boolean(busy)} onClick={() => act(stream, "delete")}>
                      Delete
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!view.streams.length ? (
          <div className="empty">
            <b>No streams yet</b>
          </div>
        ) : null}
      </div>
      {editing ? (
        <StreamForm
          key={editing}
          view={view}
          stream={view.streams.find((s) => s.id === editing)}
          done={async () => {
            setEditing(null);
            await reload();
          }}
        />
      ) : null}
      <div className="flex">
        <span className="small ok-t">{note}</span>
        <span className="err">{error}</span>
      </div>
      <p className="muted small">
        The backlog is how many audit events this workspace has recorded that the stream has not yet had accepted. A stream that fails keeps its place and tries again with growing waits, so nothing is skipped; an event can arrive twice after a failure, never not at all. Use its id to drop repeats. People are sent as pseudonyms, not addresses. Setup for each target: the{" "}
        <a href="https://docs.cyquake.com/t/alerts-and-siem#siem" target="_blank" rel="noopener noreferrer">Knowledge Center</a>.
      </p>
    </div>
  );
}

function StreamForm({ view, stream, done }: { view: SiemView; stream?: SiemStream; done: () => Promise<void> }) {
  const [kind, setKind] = useState<SiemKind>(stream?.kind ?? "splunk_hec");
  const [name, setName] = useState(stream?.name ?? "");
  const [startFrom, setStartFrom] = useState("now");
  const [values, setValues] = useState<Record<string, string>>(() => {
    const initial: Record<string, string> = {};
    for (const [key, value] of Object.entries(stream?.config ?? {})) if (typeof value !== "boolean") initial[key] = String(value);
    return initial;
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const set = (key: string, value: string) => setValues((current) => ({ ...current, [key]: value }));
  const defaults: Record<string, string> = { port: String(view.defaults.port), sourcetype: view.defaults.sourcetype, stream_name: view.defaults.streamName, format: "cef" };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const config = siemConfig(kind, { ...defaults, ...values });
      if (stream) {
        await request(`/settings/siem/streams/${encodeURIComponent(stream.id)}`, { method: "PATCH", body: JSON.stringify({ name, config }) });
      } else {
        await request("/settings/siem/streams", { method: "POST", body: JSON.stringify({ kind, name, config, startFrom }) });
        setValues({});
        setName("");
      }
      await done();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={stream ? undefined : "panel"} data-ui={stream ? "siem-edit" : "siem-add"}>
      {stream ? <h3>Change {stream.name}</h3> : <h2>Add a stream</h2>}
      <form className="form" onSubmit={submit}>
        <div className="row">
          {stream ? null : (
            <label className="f">
              Target
              <select value={kind} onChange={(e) => setKind(e.target.value as SiemKind)}>
                {view.kinds.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="f">
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Splunk (production)" maxLength={120} />
          </label>
          {stream ? null : (
            <label className="f">
              Start from
              <select value={startFrom} onChange={(e) => setStartFrom(e.target.value)}>
                <option value="now">Now (new events only)</option>
                <option value="all">The whole audit log</option>
              </select>
            </label>
          )}
        </div>
        {SIEM_FIELDS[kind].map((field) => {
          const saved = field.secret ? Boolean(stream?.config[field.secret]) : false;
          const label = field.secret && saved ? `${field.label} (saved; empty keeps it)` : field.label;
          const value = values[field.key] ?? "";
          if (field.options) {
            return (
              <label className="f" key={field.key}>
                {label}
                <select value={value || defaults[field.key] || field.options[0]} onChange={(e) => set(field.key, e.target.value)}>
                  {field.options.map((option) => (
                    <option key={option} value={option}>
                      {option.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>
            );
          }
          if (field.multiline) {
            return (
              <label className="f" key={field.key}>
                {label}
                <textarea rows={3} className="mono" value={value} onChange={(e) => set(field.key, e.target.value)} placeholder="-----BEGIN …-----" spellCheck={false} />
              </label>
            );
          }
          return (
            <label className="f" key={field.key}>
              {label}
              <input
                value={value}
                onChange={(e) => set(field.key, e.target.value)}
                placeholder={field.placeholder ?? defaults[field.key] ?? ""}
                type={field.secret ? "password" : field.type === "number" ? "number" : "text"}
                autoComplete="off"
              />
            </label>
          );
        })}
        <div className="flex">
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Saving…" : stream ? "Save" : "Add"}
          </button>
          <span className="err">{error}</span>
        </div>
      </form>
    </div>
  );
}
