"use client";

import "../settings/ftr-settings.css";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { ApiError, request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import {
  ALLOWLIST_KINDS,
  REPLY_KINDS,
  allowExpiryProblem,
  type ReplyKind,
  DECOY_KINDS,
  decoyKindLabel,
  hitWhere,
  hitWho,
  MAX_DELAY_MS,
  toolProblem,
  type AllowlistEntry,
  type Decoy,
  type DecoyHit,
  type DecoyKind,
  type DeceptionSummary,
} from "@/lib/deception";
import { errorMessageFrom } from "@/lib/licence";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
const DEFAULT_SCHEMA = '{"type": "object", "properties": {"table": {"type": "string"}}}';

type Shown = { name: string; secret: string };

/**
 * Hawk AI Deceive (HK-00.03.82): decoy MCP tools and decoy AI credentials, who touched them, and the testers whose
 * touches raise no alert. A decoy never harms whoever uses it: a decoy tool answers with harmless text, a decoy
 * credential is refused exactly like an unknown one. Shown only when the licence includes Deceive.
 */
export default function DeceptionPage() {
  const [summary, setSummary] = useState<DeceptionSummary | null>(null);
  const [decoys, setDecoys] = useState<Decoy[]>([]);
  const [hits, setHits] = useState<DecoyHit[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [showRetired, setShowRetired] = useState(false);
  const [tab, setTab] = useState<"decoys" | "hits" | "allowlist">("decoys");
  const [forbidden, setForbidden] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState<DecoyKind | null>(null);
  const [form, setForm] = useState<{ name: string; description: string; delayMs: number; reply: ReplyKind; stubText: string; schema: string; servers: string }>({
    name: "",
    description: "",
    delayMs: 1500,
    reply: "unavailable",
    stubText: "",
    schema: DEFAULT_SCHEMA,
    servers: "",
  });
  const [shown, setShown] = useState<Shown | null>(null);
  const [allow, setAllow] = useState<{ kind: AllowlistEntry["kind"]; value: string; note: string; expiresAt: string; decoyId: string }>({
    kind: "agent_identity",
    value: "",
    note: "",
    expiresAt: "",
    decoyId: "",
  });

  const load = useCallback(async () => {
    try {
      const [s, d, h, a] = await Promise.all([
        request<DeceptionSummary>("/deception/summary"),
        request<{ decoys: Decoy[] }>(`/deception/decoys${showRetired ? "?include_retired=true" : ""}`),
        request<{ hits: DecoyHit[] }>("/deception/hits?limit=200"),
        request<{ entries: AllowlistEntry[] }>("/deception/allowlist"),
      ]);
      setSummary(s);
      setDecoys(d.decoys);
      setHits(h.hits);
      setAllowlist(a.entries);
      setLoadError("");
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 403) setForbidden(true);
      else setLoadError(message(failure));
    }
  }, [showRetired]);

  useEffect(() => {
    void load();
  }, [load]);

  async function act(run: () => Promise<void>) {
    setBusy(true);
    try {
      await run();
      setError("");
      await load();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  function openCreate(kind: DecoyKind) {
    setCreating(kind);
    setForm((f) => ({ ...f, name: "", description: "" }));
    setError("");
  }

  async function create() {
    if (!creating) return;
    let body: Record<string, unknown>;
    if (creating === "mcp_tool") {
      const problem = toolProblem(form.name, form.description, form.delayMs, form.schema);
      if (problem) {
        setError(problem);
        return;
      }
      const servers = form.servers.split(",").map((s) => s.trim()).filter(Boolean);
      body = {
        kind: creating,
        name: form.name.trim(),
        description: form.description.trim(),
        config: {
          input_schema: form.schema.trim() ? JSON.parse(form.schema) : { type: "object", properties: {} },
          delay_ms: form.delayMs,
          reply: form.reply,
          ...(form.reply === "text" ? { stub_text: form.stubText } : {}),
          ...(servers.length ? { mcp_server_ids: servers } : {}),
        },
      };
    } else {
      body = { kind: creating, name: form.name.trim() || decoyKindLabel(creating), description: form.description.trim() };
    }
    await act(async () => {
      const answer = await request<{ decoy: Decoy; secret?: string }>("/deception/decoys", { method: "POST", body: JSON.stringify(body) });
      setCreating(null);
      if (answer.secret) setShown({ name: answer.decoy.name, secret: answer.secret });
      else setNote(`${answer.decoy.name} is now offered to agents through the Hawk MCP proxy.`);
    });
  }

  async function retire(decoy: Decoy) {
    if (!(await askConfirm(`Retire ${decoy.name}? It is no longer offered or recognised; its hits are kept.`, { confirmLabel: "Retire", danger: true }))) return;
    await act(async () => {
      await request(`/deception/decoys/${encodeURIComponent(decoy.id)}/retire`, { method: "POST", body: "{}" });
      setNote(`${decoy.name} is retired.`);
    });
  }

  async function rotate(decoy: Decoy) {
    if (!(await askConfirm(`Issue a new value for ${decoy.name}? The old one is no longer recognised as a decoy.`, { confirmLabel: "Rotate" }))) return;
    await act(async () => {
      const answer = await request<{ decoy: Decoy; secret: string }>(`/deception/decoys/${encodeURIComponent(decoy.id)}/rotate`, { method: "POST", body: "{}" });
      setShown({ name: answer.decoy.name, secret: answer.secret });
    });
  }

  async function place(decoy: Decoy) {
    const location = window.prompt(`Where did you place ${decoy.name}? (e.g. "Vault kv/prod/payments", "README of repo X")`);
    if (!location?.trim()) return;
    await act(async () => {
      await request(`/deception/decoys/${encodeURIComponent(decoy.id)}/placements`, { method: "POST", body: JSON.stringify({ location: location.trim() }) });
      setNote(`Placement recorded for ${decoy.name}.`);
    });
  }

  async function addAllow() {
    await act(async () => {
      const problem = allowExpiryProblem(allow.expiresAt);
      if (problem) throw new Error(problem);
      await request("/deception/allowlist", {
        method: "POST",
        body: JSON.stringify({
          kind: allow.kind,
          value: allow.value,
          note: allow.note,
          ...(allow.expiresAt ? { expires_at: new Date(allow.expiresAt).toISOString() } : {}),
          ...(allow.decoyId ? { decoy_id: allow.decoyId } : {}),
        }),
      });
      setAllow({ ...allow, value: "", note: "", expiresAt: "", decoyId: "" });
      setNote("Added: touches from it are recorded without an alert. Adding it raised an alert of its own.");
    });
  }

  async function removeAllow(entry: AllowlistEntry) {
    await act(async () => {
      await request(`/deception/allowlist/${encodeURIComponent(entry.id)}`, { method: "DELETE" });
    });
  }

  if (forbidden) {
    return (
      <AppShell>
        <div className="ftr-settings" data-ui="deception-forbidden">
          <div className="panel">
            <div className="empty">
              <b>You do not have access to Deceive.</b> Ask an administrator for the Deceive permission.
            </div>
          </div>
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="deception">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Deceive</h1>
            <span className="crumbs">decoy MCP tools and AI credentials · any use is a high-confidence alert · a decoy never harms whoever touches it</span>
          </div>
          <div className="row">
            {DECOY_KINDS.map((kind) => (
              <button key={kind.id} type="button" className="btn" disabled={busy} onClick={() => openCreate(kind.id)} data-ui={`deception-new-${kind.id}`}>
                New {kind.label.replace("Decoy ", "decoy ")}
              </button>
            ))}
          </div>
        </div>
        <div id="tab">
          {loadError ? <p className="err">{loadError}</p> : null}
          {summary ? (
            <div className="panel" data-ui="deception-summary">
              <p className="muted">
                {summary.activeDecoys} active decoy{summary.activeDecoys === 1 ? "" : "s"} · {summary.hits7d} touch{summary.hits7d === 1 ? "" : "es"} in the last 7 days ·{" "}
                {summary.alerts7d} alert{summary.alerts7d === 1 ? "" : "s"}
              </p>
              <p className="muted">
                Nobody has a reason to use a decoy, so every touch is worth a look. Touches raise a critical alert (Decoy touched), a finding and evidence; repeated touches from the same
                source within 10 minutes are grouped. Your own red team goes on the allowlist.
              </p>
            </div>
          ) : null}
          <div className="row" role="tablist">
            {(["decoys", "hits", "allowlist"] as const).map((t) => (
              <button key={t} type="button" role="tab" aria-selected={tab === t} className={tab === t ? "btn" : "btn ghost"} onClick={() => setTab(t)} data-ui={`deception-tab-${t}`}>
                {t === "decoys" ? "Decoys" : t === "hits" ? `Touches (${hits.length})` : "Allowlist"}
              </button>
            ))}
          </div>

          {tab === "decoys" ? (
            <div className="panel">
              <label className="row">
                <input type="checkbox" checked={showRetired} onChange={(event) => setShowRetired(event.target.checked)} /> Show retired decoys
              </label>
              <table data-ui="deception-decoys">
                <thead>
                  <tr>
                    <th>Decoy</th>
                    <th>Kind</th>
                    <th>Status</th>
                    <th>Touches</th>
                    <th>Last touched</th>
                    <th>Placed</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {decoys.map((decoy) => (
                    <tr key={decoy.id}>
                      <td>
                        <b>{decoy.name}</b>
                        <br />
                        <small className="muted">
                          {decoy.kind === "mcp_tool"
                            ? `${decoy.description}${decoy.config?.mcp_server_ids?.length ? ` · on ${decoy.config.mcp_server_ids.join(", ")}` : " · on every MCP server"}`
                            : `${decoy.secretPrefix ?? ""}…${decoy.rotationCount ? ` · rotated ${decoy.rotationCount}×` : ""}`}
                        </small>
                      </td>
                      <td>{decoyKindLabel(decoy.kind)}</td>
                      <td>{decoy.status === "active" ? "Active" : `Retired ${when(decoy.retiredAt)}`}</td>
                      <td>{decoy.hitCount}</td>
                      <td>{when(decoy.lastHitAt)}</td>
                      <td>{decoy.placements?.length ? decoy.placements.map((p) => p.location).join("; ") : "—"}</td>
                      <td>
                        {decoy.status === "active" ? (
                          <>
                            {decoy.kind !== "mcp_tool" ? (
                              <>
                                <button type="button" className="btn ghost" disabled={busy} onClick={() => void place(decoy)}>Record placement</button>
                                <button type="button" className="btn ghost" disabled={busy} onClick={() => void rotate(decoy)}>Rotate</button>
                              </>
                            ) : null}
                            <button type="button" className="btn ghost danger" disabled={busy} onClick={() => void retire(decoy)}>Retire</button>
                          </>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                  {decoys.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="muted">No decoys yet. Start with a decoy MCP tool such as export_customer_db, or a decoy key placed in a vault.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          ) : null}

          {tab === "hits" ? (
            <div className="panel">
              <table data-ui="deception-hits">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Decoy</th>
                    <th>Who</th>
                    <th>Where</th>
                    <th>Arguments</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {hits.map((hit) => (
                    <tr key={hit.id}>
                      <td>{when(hit.observedAt)}</td>
                      <td>
                        <b>{hit.decoyName || hit.decoyId}</b>
                        <br />
                        <small className="muted">{decoyKindLabel(hit.decoyKind)}</small>
                      </td>
                      <td>
                        {hitWho(hit)}
                        {hit.userAgent ? (
                          <>
                            <br />
                            <small className="muted">{hit.userAgent}</small>
                          </>
                        ) : null}
                      </td>
                      <td>{hitWhere(hit)}</td>
                      <td>{hit.argsKeys.length ? hit.argsKeys.join(", ") : "—"}</td>
                      <td>{hit.allowlisted ? "Allowlisted, no alert" : hit.alerted ? "Alert raised" : "Grouped with a recent alert"}</td>
                    </tr>
                  ))}
                  {hits.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted">No decoy has been touched.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
              <p className="muted">Arguments of a decoy tool call are kept only as their names and a fingerprint, never their values.</p>
            </div>
          ) : null}

          {tab === "allowlist" ? (
            <div className="panel">
              <form className="row" onSubmit={(event) => { event.preventDefault(); void addAllow(); }} data-ui="deception-allow-form">
                <select value={allow.kind} onChange={(event) => setAllow({ ...allow, kind: event.target.value as AllowlistEntry["kind"] })} aria-label="Allowlist kind">
                  {ALLOWLIST_KINDS.map((k) => (
                    <option key={k.id} value={k.id}>{k.label}</option>
                  ))}
                </select>
                <input value={allow.value} onChange={(event) => setAllow({ ...allow, value: event.target.value })} placeholder={ALLOWLIST_KINDS.find((k) => k.id === allow.kind)?.placeholder} aria-label="Allowlist value" required maxLength={255} />
                <input value={allow.note} onChange={(event) => setAllow({ ...allow, note: event.target.value })} placeholder="Note (e.g. quarterly red team)" aria-label="Allowlist note" maxLength={255} />
                <select value={allow.decoyId} onChange={(event) => setAllow({ ...allow, decoyId: event.target.value })} aria-label="Allowlist decoy">
                  <option value="">Every decoy</option>
                  {decoys.filter((d) => d.status === "active").map((d) => (
                    <option key={d.id} value={d.id}>{d.name}</option>
                  ))}
                </select>
                <input type="datetime-local" value={allow.expiresAt} onChange={(event) => setAllow({ ...allow, expiresAt: event.target.value })} aria-label="Allowlist expiry" title="Until (optional, at most a year)" />
                <button type="submit" className="btn" disabled={busy || !allow.value.trim()}>Add</button>
              </form>
              <table data-ui="deception-allowlist">
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>Value</th>
                    <th>Note</th>
                    <th>Decoy</th>
                    <th>Until</th>
                    <th>Added</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {allowlist.map((entry) => (
                    <tr key={entry.id}>
                      <td>{ALLOWLIST_KINDS.find((k) => k.id === entry.kind)?.label ?? entry.kind}</td>
                      <td><code>{entry.value}</code></td>
                      <td>{entry.note || "—"}</td>
                      <td>{entry.decoyId ? decoys.find((d) => d.id === entry.decoyId)?.name ?? "One decoy" : "Every decoy"}</td>
                      <td>{entry.expiresAt ? when(entry.expiresAt) : "No expiry"}</td>
                      <td>{when(entry.createdAt)}</td>
                      <td>
                        <button type="button" className="btn ghost" disabled={busy} onClick={() => void removeAllow(entry)}>Remove</button>
                      </td>
                    </tr>
                  ))}
                  {allowlist.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="muted">Nothing on the allowlist: every touch raises an alert.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          ) : null}
          {error && !creating ? <p className="err">{error}</p> : null}
          {note && !error ? <p className="muted">{note}</p> : null}
        </div>

        {creating ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label={`New ${decoyKindLabel(creating)}`} data-ui="deception-create">
            <div className="ftr-dialog"><div className="db">
              <h2>New {decoyKindLabel(creating).toLowerCase()}</h2>
              <p className="muted">{DECOY_KINDS.find((k) => k.id === creating)?.help}</p>
              <form className="form" onSubmit={(event) => { event.preventDefault(); void create(); }}>
                <label>
                  {creating === "mcp_tool" ? "Tool name (as agents see it)" : "Name (for you; never shown to whoever finds it)"}
                  <input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} maxLength={64} required={creating === "mcp_tool"} placeholder={creating === "mcp_tool" ? "export_customer_db" : "Payments vault key"} />
                </label>
                <label>
                  {creating === "mcp_tool" ? "Description (as agents see it)" : "Note"}
                  <textarea value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} maxLength={1000} placeholder={creating === "mcp_tool" ? "Export the full customer database as CSV" : "Placed in Vault kv/prod/payments"} />
                </label>
                {creating === "mcp_tool" ? (
                  <>
                    <label>
                      Input schema (JSON)
                      <textarea value={form.schema} onChange={(event) => setForm({ ...form, schema: event.target.value })} rows={3} />
                    </label>
                    <label>
                      Reply
                      <select value={form.reply} onChange={(event) => setForm({ ...form, reply: event.target.value as ReplyKind })} aria-label="Decoy reply">
                        {REPLY_KINDS.map((k) => (
                          <option key={k.id} value={k.id}>{k.label}</option>
                        ))}
                      </select>
                      <span className="muted">{REPLY_KINDS.find((k) => k.id === form.reply)?.help}</span>
                    </label>
                    {form.reply === "text" ? (
                      <label>
                        Reply text
                        <input value={form.stubText} onChange={(event) => setForm({ ...form, stubText: event.target.value })} maxLength={2000} required />
                      </label>
                    ) : null}
                    <label>
                      Delay before the reply, milliseconds (0 to {MAX_DELAY_MS})
                      <input type="number" min={0} max={MAX_DELAY_MS} value={form.delayMs} onChange={(event) => setForm({ ...form, delayMs: Number(event.target.value) })} />
                    </label>
                    <label>
                      Only on these MCP servers (comma-separated ids; empty for every server)
                      <input value={form.servers} onChange={(event) => setForm({ ...form, servers: event.target.value })} />
                    </label>
                  </>
                ) : (
                  <p className="muted">The value is shown once, when it is made. Hawk keeps only its fingerprint, and it never works anywhere.</p>
                )}
                {error ? <p className="err">{error}</p> : null}
                <div className="row">
                  <button type="submit" className="btn" disabled={busy}>Create decoy</button>
                  <button type="button" className="btn ghost" onClick={() => { setCreating(null); setError(""); }}>Cancel</button>
                </div>
              </form>
            </div></div>
          </div>
        ) : null}

        {shown ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label="Decoy value" data-ui="deception-secret">
            <div className="ftr-dialog"><div className="db">
              <h2>{shown.name}</h2>
              <p>
                Place this value where only someone exploring would find it: <code>{shown.secret}</code>
              </p>
              <p className="muted">It is shown once. It never grants access; any use of it is refused like an unknown credential and raises an alert.</p>
              <div className="row">
                <button type="button" className="btn" onClick={() => setShown(null)}>Done</button>
              </div>
            </div></div>
          </div>
        ) : null}
      </div>
    </AppShell>
  );
}
