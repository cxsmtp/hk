"use client";

import "../settings/ftr-settings.css";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { ApiError, request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import {
  filterTenants,
  switchToDelegated,
  validReason,
  type ProviderAuditEntry,
  type ProviderOverview,
  type ProviderSession,
  type TenantHealth,
} from "@/lib/provider";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const num = (n: number | null | undefined) => (n ?? 0).toLocaleString("en");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");

type Created = { tenant: { id: string; name: string; slug: string }; admin: { email: string; existingAccount: boolean }; temporaryPassword: string | null };

/**
 * The provider console (HK-00.03.78): every customer tenant with counts only (people against the licence's cap,
 * browsers and endpoints enrolled, open critical alerts, connector errors, last activity), new tenants, suspending and
 * reactivating, and working in one tenant through a delegated session with a reason. Only provider operators reach
 * it: the API answers anyone else 404, and the page says so.
 */
export default function ProviderConsolePage() {
  const router = useRouter();
  const [overview, setOverview] = useState<ProviderOverview | null>(null);
  const [audit, setAudit] = useState<ProviderAuditEntry[]>([]);
  const [current, setCurrent] = useState<ProviderSession | null>(null);
  const [hidden, setHidden] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [state, setState] = useState<"all" | "active" | "suspended" | "attention">("all");
  const [tab, setTab] = useState<"tenants" | "audit">("tenants");
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: "", slug: "", adminEmail: "", adminName: "", protectionMode: "monitor" });
  const [created, setCreated] = useState<Created | null>(null);
  const [entering, setEntering] = useState<TenantHealth | null>(null);
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(60);

  const load = useCallback(async () => {
    try {
      const [next, log, session] = await Promise.all([
        request<ProviderOverview>("/provider/overview"),
        request<{ entries: ProviderAuditEntry[] }>("/provider/audit?limit=200"),
        request<{ session: ProviderSession | null }>("/provider/session"),
      ]);
      setOverview(next);
      setAudit(log.entries);
      setCurrent(session.session);
      setLoadError("");
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 404) setHidden(true);
      else setLoadError(message(failure));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const rows = useMemo(() => filterTenants(overview?.tenants ?? [], query, state), [overview, query, state]);

  async function create() {
    setBusy(true);
    try {
      const answer = await request<Created>("/provider/tenants", { method: "POST", body: JSON.stringify(form) });
      setCreated(answer);
      setCreating(false);
      setForm({ name: "", slug: "", adminEmail: "", adminName: "", protectionMode: "monitor" });
      setError("");
      await load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function setActive(row: TenantHealth, active: boolean) {
    const question = active
      ? `Reactivate ${row.name}? Its people can sign in again.`
      : `Suspend ${row.name}? Its people can no longer sign in or use the console, and any provider session in it ends.`;
    if (!(await askConfirm(question, { confirmLabel: active ? "Reactivate" : "Suspend", danger: !active }))) return;
    setBusy(true);
    try {
      await request(`/provider/tenants/${encodeURIComponent(row.id)}/${active ? "reactivate" : "suspend"}`, { method: "POST", body: JSON.stringify({ confirm: true }) });
      setNote(`${row.name} is ${active ? "active again" : "suspended"}.`);
      setError("");
      await load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function enter() {
    if (!entering) return;
    if (!validReason(reason)) {
      setError("Say why, in 8 to 500 characters (a ticket number helps).");
      return;
    }
    setBusy(true);
    try {
      const answer = await request<{ session: ProviderSession }>(`/provider/tenants/${encodeURIComponent(entering.id)}/sessions`, {
        method: "POST",
        body: JSON.stringify({ reason: reason.trim(), minutes }),
      });
      setEntering(null);
      setReason("");
      setError("");
      if (answer.session.status === "active") {
        switchToDelegated(answer.session);
        router.push("/dashboard/command-center");
        return;
      }
      setNote(`Asked ${entering.name} for access. An owner or admin approves it in Settings → Provider access; it lapses after 24 hours.`);
      await load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function open(session: ProviderSession) {
    switchToDelegated(session);
    router.push("/dashboard/command-center");
  }

  async function withdraw() {
    setBusy(true);
    try {
      await request("/provider/session/leave", { method: "POST", body: "{}" });
      await load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  if (hidden) {
    return (
      <AppShell>
        <div className="ftr-settings" data-ui="provider-hidden">
          <div className="panel">
            <div className="empty">
              <b>Page not found.</b>
            </div>
          </div>
        </div>
      </AppShell>
    );
  }

  const licence = overview?.licence;
  return (
    <AppShell>
      <div className="ftr-settings" data-ui="provider-console">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Provider console</h1>
            <span className="crumbs">customer tenants · counts only, never their prompts or evidence · provider operators only</span>
          </div>
          <div className="row">
            <button type="button" className="btn" disabled={busy} onClick={() => setCreating(true)} data-ui="provider-create-open">New tenant</button>
          </div>
        </div>
        <div id="tab">
          {loadError ? <p className="err">{loadError}</p> : null}
          {!overview && !loadError ? <p className="muted">Loading…</p> : null}
          {licence ? (
            <div className="panel" data-ui="provider-licence">
              <h2>
                Licence <small>{licence.active ? "Active" : "Not active"}</small>
              </h2>
              <p className="muted">
                {licence.licenceType ? `${licence.licenceType} · ` : ""}
                {licence.until ? `until ${new Date(licence.until).toLocaleDateString()}` : "no end date"}
                {licence.daysLeft != null ? ` (${licence.daysLeft} days left)` : ""} · tenants {num(licence.activeTenants)}
                {licence.maxTenants ? ` of ${num(licence.maxTenants)}` : ""}
                {licence.maxUsersPerTenant ? ` · up to ${num(licence.maxUsersPerTenant)} people a tenant` : ""}
              </p>
              <p className="muted">One licence covers this server and all its tenants. A tenant&apos;s owner or admin imports it (or you, in a session in the server&apos;s own tenant); this console never makes one.</p>
            </div>
          ) : null}
          {current ? (
            <div className="panel" data-ui="provider-current">
              <h2>
                Your session <small>{current.status}</small>
              </h2>
              <p className="muted">
                {current.tenantName} · {current.reason}
              </p>
              <div className="row">
                {current.status === "active" ? <button type="button" className="btn" onClick={() => void open(current)}>Open {current.tenantName}</button> : null}
                <button type="button" className="btn ghost" disabled={busy} onClick={() => void withdraw()}>{current.status === "active" ? "End session" : "Withdraw request"}</button>
              </div>
            </div>
          ) : null}
          <div className="row" role="tablist">
            <button type="button" role="tab" aria-selected={tab === "tenants"} className={tab === "tenants" ? "btn" : "btn ghost"} onClick={() => setTab("tenants")}>Tenants</button>
            <button type="button" role="tab" aria-selected={tab === "audit"} className={tab === "audit" ? "btn" : "btn ghost"} onClick={() => setTab("audit")} data-ui="provider-audit-tab">Provider audit log</button>
          </div>
          {tab === "tenants" && overview ? (
            <div className="panel">
              <div className="row">
                <input placeholder="Filter by name" value={query} onChange={(event) => setQuery(event.target.value)} aria-label="Filter tenants by name" />
                <select value={state} onChange={(event) => setState(event.target.value as typeof state)} aria-label="Show tenants">
                  <option value="all">All tenants</option>
                  <option value="active">Active</option>
                  <option value="suspended">Suspended</option>
                  <option value="attention">Needing attention</option>
                </select>
              </div>
              <table data-ui="provider-tenants">
                <thead>
                  <tr>
                    <th>Tenant</th>
                    <th>Status</th>
                    <th>People</th>
                    <th>Browsers</th>
                    <th>Endpoints</th>
                    <th>Open critical</th>
                    <th>Connector errors</th>
                    <th>Last activity</th>
                    <th>Provider access</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.id}>
                      <td>
                        <b>{row.name}</b>
                        <br />
                        <small className="muted">{row.slug}{row.installation ? " · this server's own" : ""} · {row.protectionMode}</small>
                      </td>
                      <td>{row.active ? "Active" : "Suspended"}</td>
                      <td>{num(row.people)}{row.seatCap ? ` / ${num(row.seatCap)}` : ""}</td>
                      <td>{num(row.browsers)}</td>
                      <td>{num(row.endpoints)}</td>
                      <td>{num(row.openCritical)}</td>
                      <td>{num(row.connectorErrors)}</td>
                      <td>{when(row.lastActivity)}</td>
                      <td>{row.providerAccess}{row.providerSession ? ` · ${row.providerSession}` : ""}</td>
                      <td>
                        {!row.installation && row.active && row.providerAccess !== "never" ? (
                          <button type="button" className="btn ghost" disabled={busy} onClick={() => { setEntering(row); setMinutes(60); setReason(""); }}>Enter</button>
                        ) : null}
                        {!row.installation ? (
                          <button type="button" className={row.active ? "btn ghost danger" : "btn ghost"} disabled={busy} onClick={() => void setActive(row, !row.active)}>
                            {row.active ? "Suspend" : "Reactivate"}
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                  {rows.length === 0 ? (
                    <tr>
                      <td colSpan={10} className="muted">No tenant matches.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          ) : null}
          {tab === "audit" ? (
            <div className="panel">
              <table data-ui="provider-audit">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Who</th>
                    <th>What</th>
                    <th>Tenant</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((entry) => (
                    <tr key={entry.id}>
                      <td>{when(entry.at)}</td>
                      <td>{entry.actor || entry.actorType}</td>
                      <td>{entry.action}</td>
                      <td>{overview?.tenants.find((t) => t.id === entry.tenantId)?.name ?? entry.tenantId ?? "—"}</td>
                      <td>{entry.route ? `${entry.method} ${entry.route} → ${entry.status}` : [entry.outcome, entry.reason].filter(Boolean).join(" · ")}</td>
                    </tr>
                  ))}
                  {audit.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="muted">Nothing yet.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          ) : null}
          {error ? <p className="err">{error}</p> : null}
          {note && !error ? <p className="muted">{note}</p> : null}
        </div>

        {creating ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label="New tenant" data-ui="provider-create">
            <div className="ftr-dialog"><div className="db">
              <h2>New tenant</h2>
              <form className="form" onSubmit={(event) => { event.preventDefault(); void create(); }}>
                <label>
                  Name
                  <input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} required maxLength={255} />
                </label>
                <label>
                  Short name (lower-case letters, digits, hyphens)
                  <input value={form.slug} onChange={(event) => setForm({ ...form, slug: event.target.value })} pattern="[a-z0-9][a-z0-9-]{1,62}[a-z0-9]" />
                </label>
                <label>
                  First administrator&apos;s email
                  <input type="email" value={form.adminEmail} onChange={(event) => setForm({ ...form, adminEmail: event.target.value })} required />
                </label>
                <label>
                  Their name
                  <input value={form.adminName} onChange={(event) => setForm({ ...form, adminName: event.target.value })} maxLength={120} />
                </label>
                <label>
                  Protection mode
                  <select value={form.protectionMode} onChange={(event) => setForm({ ...form, protectionMode: event.target.value })}>
                    <option value="monitor">Monitor</option>
                    <option value="mask">Mask</option>
                    <option value="block">Block</option>
                  </select>
                </label>
                <p className="muted">Provider access starts at Always for a tenant you make: its owners can change it in Settings → Provider access.</p>
                <div className="row">
                  <button type="submit" className="btn" disabled={busy}>Create tenant</button>
                  <button type="button" className="btn ghost" onClick={() => setCreating(false)}>Cancel</button>
                </div>
              </form>
            </div></div>
          </div>
        ) : null}

        {created ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label="Tenant created" data-ui="provider-created">
            <div className="ftr-dialog"><div className="db">
              <h2>{created.tenant.name} is ready</h2>
              {created.temporaryPassword ? (
                <p>
                  Give {created.admin.email} this temporary password, by a channel other than email: <code>{created.temporaryPassword}</code>. It is shown once; they choose their own at the first sign-in.
                </p>
              ) : (
                <p>{created.admin.email} already has an account and is now this tenant&apos;s owner.</p>
              )}
              <div className="row">
                <button type="button" className="btn" onClick={() => setCreated(null)}>Done</button>
              </div>
            </div></div>
          </div>
        ) : null}

        {entering ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label={`Enter ${entering.name}`} data-ui="provider-enter">
            <div className="ftr-dialog"><div className="db">
              <h2>Work in {entering.name}</h2>
              <p className="muted">
                {entering.providerAccess === "always"
                  ? "The session starts at once."
                  : "An owner or admin of the tenant approves the session first."}{" "}
                Everything you do is in the tenant&apos;s audit log and the provider&apos;s, and its admins see the session.
              </p>
              <form className="form" onSubmit={(event) => { event.preventDefault(); void enter(); }}>
                <label>
                  Reason (8 to 500 characters)
                  <textarea value={reason} onChange={(event) => setReason(event.target.value)} maxLength={500} required aria-label="Reason for the session" />
                </label>
                <label>
                  For
                  <select value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
                    {(overview?.sessionMinutes ?? [15, 30, 60, 120, 240]).map((m) => (
                      <option key={m} value={m}>{m < 60 ? `${m} minutes` : `${m / 60} hour${m === 60 ? "" : "s"}`}</option>
                    ))}
                  </select>
                </label>
                <div className="row">
                  <button type="submit" className="btn" disabled={busy || !validReason(reason)}>{entering.providerAccess === "always" ? "Enter tenant" : "Ask for access"}</button>
                  <button type="button" className="btn ghost" onClick={() => setEntering(null)}>Cancel</button>
                </div>
              </form>
            </div></div>
          </div>
        ) : null}
      </div>
    </AppShell>
  );
}
