"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { deliveryState, destinationBody, type AlertDelivery, type AlertDestination, type AlertsView } from "@/lib/notifications";
import { useMyPermissions } from "@/lib/settings-console";
import { askConfirm } from "@/components/confirm-dialog";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "");

const ADDRESS_HELP: Record<string, string> = {
  slack: "The incoming webhook address from your Slack app (https://hooks.slack.com/services/…).",
  teams: "The address of a Teams workflow that posts an Adaptive Card to a channel (Workflows → “Post to a channel when a webhook request is received”).",
  webhook: "Any HTTPS address you run. Each request is signed with HMAC-SHA256; the signing secret is shown once.",
  email: "One or more email addresses, separated by commas. Sent through Settings → Email (SMTP): set it up and send its test email first.",
};

/**
 * Settings → Alert destinations (apps/api/app/api/routers/notifications.py, /settings/alerts): Slack, Microsoft Teams
 * and signed HTTPS webhooks, each with the events it is sent and a minimum severity. Alerts carry redacted previews
 * only, never a prompt or the sensitive values found. Owners and admins (settings.manage).
 */
export default function AlertDestinationsPage() {
  const permissions = useMyPermissions();
  const manage = Boolean(permissions?.includes("settings.manage"));
  const [view, setView] = useState<AlertsView | null>(null);
  const [loadError, setLoadError] = useState("");
  const [secret, setSecret] = useState<{ name: string; value: string } | null>(null);

  const load = useCallback(async () => {
    try {
      setView(await request<AlertsView>("/settings/alerts"));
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
      <div className="ftr-settings" data-ui="settings-alerts">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Alert destinations</h1>
            <span className="crumbs">Slack, Microsoft Teams and signed webhooks · redacted previews only · Owners and admins change it</span>
          </div>
        </div>
        <div id="tab">
          {permissions && !manage ? <p className="muted">Owners and admins set up alert destinations.</p> : null}
          {loadError ? (
            <div className="panel">
              <div className="empty">
                <b>{loadError}</b>
              </div>
            </div>
          ) : null}
          {manage && !view && !loadError ? <p className="muted">Loading…</p> : null}
          {secret ? (
            <div className="panel" data-ui="alert-signing-secret">
              <h2>Signing secret for {secret.name}</h2>
              <p className="small">Copy it now: it is not shown again. Your receiver checks each request with it (see the <a href="https://docs.cyquake.com/t/alerts-and-siem#webhook" target="_blank" rel="noopener noreferrer">Knowledge Center</a>).</p>
              <div className="secret">{secret.value}</div>
              <div className="flex">
                <button type="button" className="sm" onClick={() => setSecret(null)}>
                  I have copied it
                </button>
              </div>
            </div>
          ) : null}
          {view?.sender && !view.sender.running && view.destinations.length ? (
            <div className="panel" data-ui="alert-sender-stopped">
              <div className="empty">
                <b>Alerts are not being sent.</b> {view.sender.message}
                {view.sender.lastRunAt ? <span className="muted"> Last run: {when(view.sender.lastRunAt)}.</span> : null}
              </div>
            </div>
          ) : null}
          {view ? <Destinations view={view} reload={load} onSecret={setSecret} /> : null}
          {view ? <AddDestination view={view} reload={load} onSecret={setSecret} /> : null}
          {view ? <Deliveries view={view} reload={load} /> : null}
        </div>
      </div>
    </AppShell>
  );
}

function EventPicker({ view, chosen, setChosen }: { view: AlertsView; chosen: string[]; setChosen: (next: string[]) => void }) {
  return (
    <fieldset data-ui="alert-events">
      <legend>Events sent here</legend>
      {view.eventTypes.map((event) => (
        <label className="check" key={event.id} title={event.help}>
          <input type="checkbox" checked={chosen.includes(event.id)} onChange={() => setChosen(chosen.includes(event.id) ? chosen.filter((c) => c !== event.id) : [...chosen, event.id])} />
          <span>
            {event.label} <span className="muted small">({event.severity})</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function SeverityPicker({ view, value, setValue }: { view: AlertsView; value: string; setValue: (next: string) => void }) {
  return (
    <label className="f">
      Minimum severity
      <select value={value} onChange={(e) => setValue(e.target.value)}>
        {view.severities.map((s) => (
          <option key={s} value={s}>
            {s[0].toUpperCase() + s.slice(1)} and above
          </option>
        ))}
      </select>
    </label>
  );
}

function Destinations({ view, reload, onSecret }: { view: AlertsView; reload: () => Promise<void>; onSecret: (s: { name: string; value: string }) => void }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState("");
  const labelOf = (id: string) => view.eventTypes.find((e) => e.id === id)?.label ?? id;

  const act = async (destination: AlertDestination, what: "test" | "rotate" | "toggle" | "delete") => {
    if (what === "delete" && !(await askConfirm(`Delete "${destination.name}"? Alerts waiting for it are dropped.`))) return;
    if (what === "rotate" && !(await askConfirm(`A new signing secret for "${destination.name}"? The old one stops working at once.`))) return;
    setBusy(destination.id + what);
    setError("");
    setNote("");
    try {
      const path = `/settings/alerts/destinations/${encodeURIComponent(destination.id)}`;
      if (what === "test") {
        const answer = await request<{ message: string }>(`${path}/test`, { method: "POST" });
        setNote(answer.message);
      } else if (what === "rotate") {
        const answer = await request<{ signingSecret: string }>(`${path}/rotate-secret`, { method: "POST" });
        onSecret({ name: destination.name, value: answer.signingSecret });
      } else if (what === "toggle") {
        await request(path, { method: "PATCH", body: JSON.stringify({ enabled: !destination.enabled }) });
      } else {
        await request(path, { method: "DELETE" });
      }
      await reload();
    } catch (failure) {
      setError(message(failure));
      await reload().catch(() => undefined);
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="panel" data-ui="alert-destinations">
      <h2>
        Destinations{" "}
        <small>
          {view.destinations.length} of {view.limits.destinations}
        </small>
      </h2>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Events</th>
              <th>Last delivery</th>
              <th>Queue</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {view.destinations.map((destination) => (
              <tr key={destination.id}>
                <td>
                  <b>{destination.name}</b> {destination.enabled ? null : <span className="chip">Paused</span>}
                  <div className="small muted">
                    {destination.kindLabel} · <span className="mono">{destination.address}</span>
                  </div>
                </td>
                <td className="small">
                  {destination.eventTypes.map(labelOf).join(", ")}
                  <div className="muted">{destination.minSeverity} and above</div>
                </td>
                <td className="small nowrap">
                  {destination.lastStatus ? <span className={`chip ${destination.lastStatus === "delivered" ? "ok" : "bad"}`}>{destination.lastStatus}</span> : <span className="muted">Not yet</span>}
                  <div className="muted">{when(destination.lastDeliveryAt)}</div>
                  {destination.lastError ? <div className="bad-t">{destination.lastError}</div> : null}
                </td>
                <td className="small nowrap">
                  {destination.queue ? (
                    <>
                      {destination.queue.pending} waiting
                      {destination.queue.failed ? <div className="bad-t">{destination.queue.failed} failed</div> : null}
                    </>
                  ) : null}
                </td>
                <td className="nowrap">
                  <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(destination, "test")}>
                    {busy === destination.id + "test" ? "Sending…" : "Send test"}
                  </button>{" "}
                  <button type="button" className="sm" onClick={() => setEditing(editing === destination.id ? null : destination.id)}>
                    Edit
                  </button>{" "}
                  <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(destination, "toggle")}>
                    {destination.enabled ? "Pause" : "Resume"}
                  </button>{" "}
                  {destination.hasSigningSecret ? (
                    <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(destination, "rotate")}>
                      New secret
                    </button>
                  ) : null}{" "}
                  <button type="button" className="sm danger" disabled={Boolean(busy)} onClick={() => act(destination, "delete")}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!view.destinations.length ? (
          <div className="empty">
            <b>No destinations yet</b>
          </div>
        ) : null}
      </div>
      {editing ? (
        <EditDestination
          key={editing}
          view={view}
          destination={view.destinations.find((d) => d.id === editing)!}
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
        Repeats of the same alert within {view.limits.groupWindowMinutes} minutes are grouped into one message with a count; each destination gets at most {view.limits.rateLimit} messages a minute. A delivery that fails is retried with growing waits, {view.limits.attempts} times in all, then shown below as failed.
        {view.installationEvents ? " As the server's administrators you also get the server's own events (updates, backups, the licence, the self-check)." : ""}
      </p>
    </div>
  );
}

function EditDestination({ view, destination, done }: { view: AlertsView; destination: AlertDestination; done: () => Promise<void> }) {
  const [name, setName] = useState(destination.name);
  const [url, setUrl] = useState("");
  const [chosen, setChosen] = useState<string[]>(destination.eventTypes);
  const [severity, setSeverity] = useState(destination.minSeverity);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await request(`/settings/alerts/destinations/${encodeURIComponent(destination.id)}`, {
        method: "PATCH",
        body: JSON.stringify(destinationBody({ name, url, eventTypes: chosen, minSeverity: severity, enabled: destination.enabled })),
      });
      await done();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="form" onSubmit={submit} data-ui="alert-edit">
      <h3>Change {destination.name}</h3>
      <div className="row">
        <label className="f">
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
        </label>
        <label className="f">
          New address (empty keeps {destination.address})
          <input value={url} onChange={(e) => setUrl(e.target.value)} type="url" autoComplete="off" />
        </label>
        <SeverityPicker view={view} value={severity} setValue={setSeverity} />
      </div>
      <EventPicker view={view} chosen={chosen} setChosen={setChosen} />
      <div className="flex">
        <button className="primary" type="submit" disabled={busy || !chosen.length}>
          {busy ? "Saving…" : "Save"}
        </button>
        <span className="err">{error}</span>
      </div>
    </form>
  );
}

function AddDestination({ view, reload, onSecret }: { view: AlertsView; reload: () => Promise<void>; onSecret: (s: { name: string; value: string }) => void }) {
  const [kind, setKind] = useState(view.kinds[0]?.id ?? "slack");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [chosen, setChosen] = useState<string[]>(view.eventTypes.filter((e) => e.severity === "high" || e.severity === "critical").map((e) => e.id));
  const [severity, setSeverity] = useState("medium");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const answer = await request<{ destination: AlertDestination; signingSecret?: string }>("/settings/alerts/destinations", {
        method: "POST",
        body: JSON.stringify(destinationBody({ kind, name, url, eventTypes: chosen, minSeverity: severity })),
      });
      if (answer.signingSecret) onSecret({ name: answer.destination.name, value: answer.signingSecret });
      setName("");
      setUrl("");
      await reload();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  if (view.destinations.length >= view.limits.destinations) return null;
  return (
    <div className="panel" data-ui="alert-add">
      <h2>Add a destination</h2>
      <form className="form" onSubmit={submit}>
        <div className="row">
          <label className="f">
            Where
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              {view.kinds.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
          </label>
          <label className="f">
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="#security-alerts" maxLength={120} />
          </label>
          <SeverityPicker view={view} value={severity} setValue={setSeverity} />
        </div>
        <label className="f">
          {kind === "email" ? "Recipients" : "Address"}
          <input value={url} onChange={(e) => setUrl(e.target.value)} type={kind === "email" ? "text" : "url"} required autoComplete="off" placeholder={kind === "email" ? "security@example.com, soc@example.com" : "https://"} />
        </label>
        <p className="muted small">
          {ADDRESS_HELP[kind]} The address is kept encrypted and shown shortened. Step by step: the <a href="https://docs.cyquake.com/t/alerts-and-siem" target="_blank" rel="noopener noreferrer">Knowledge Center</a>.
        </p>
        <EventPicker view={view} chosen={chosen} setChosen={setChosen} />
        <div className="flex">
          <button className="primary" type="submit" disabled={busy || !chosen.length || !url}>
            {busy ? "Adding…" : "Add"}
          </button>
          <span className="err">{error}</span>
        </div>
      </form>
    </div>
  );
}

function Deliveries({ view, reload }: { view: AlertsView; reload: () => Promise<void> }) {
  const [showAll, setShowAll] = useState(false);
  const [error, setError] = useState("");
  const rows: AlertDelivery[] = showAll ? view.deliveries : view.failed;
  const nameOf = (id: string) => view.destinations.find((d) => d.id === id)?.name ?? "";
  const retry = async (delivery: AlertDelivery) => {
    setError("");
    try {
      await request(`/settings/alerts/deliveries/${encodeURIComponent(delivery.id)}/retry`, { method: "POST" });
      await reload();
    } catch (failure) {
      setError(message(failure));
    }
  };
  return (
    <div className="panel" data-ui="alert-deliveries">
      <h2>
        {showAll ? "Recent deliveries" : "Failed deliveries"} <small>{showAll ? `last ${view.deliveries.length}` : `${view.failed.length} given up after ${view.limits.attempts} attempts`}</small>
        <button type="button" className="sm" onClick={() => setShowAll(!showAll)}>
          {showAll ? "Failed only" : "Show all"}
        </button>
      </h2>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Alert</th>
              <th>Destination</th>
              <th>State</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((delivery) => {
              const state = deliveryState(delivery);
              return (
                <tr key={delivery.id}>
                  <td className="small">
                    <b>{delivery.title}</b>
                    {delivery.occurrences > 1 ? <span className="muted"> ×{delivery.occurrences}</span> : null}
                    {delivery.isTest ? <span className="chip">Test</span> : null}
                    <div className="muted">
                      {delivery.eventType} · {delivery.severity}
                    </div>
                  </td>
                  <td className="small">{nameOf(delivery.destinationId)}</td>
                  <td className="small">
                    <span className={`chip ${state.tone}`}>{state.text}</span>
                    {delivery.lastError ? <div className="bad-t">{delivery.lastError}</div> : null}
                  </td>
                  <td className="small nowrap">{when(delivery.createdAt)}</td>
                  <td>
                    {delivery.status === "failed" ? (
                      <button type="button" className="sm" onClick={() => retry(delivery)}>
                        Retry
                      </button>
                    ) : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!rows.length ? (
          <div className="empty">
            <b>{showAll ? "Nothing sent yet" : "No failed deliveries"}</b>
          </div>
        ) : null}
      </div>
      <div className="err">{error}</div>
    </div>
  );
}
