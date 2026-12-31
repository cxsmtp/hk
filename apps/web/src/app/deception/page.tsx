"use client";

import "../settings/ftr-settings.css";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { askConfirm } from "@/components/confirm-dialog";
import { ApiError, request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import {
  ALLOWLIST_KINDS,
  CANARY_FORMATS,
  CONTAINMENT_HELP,
  containmentStatusLabel,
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
  type CanaryFormat,
  type ContainmentAction,
  type ContainmentOption,
  type Decoy,
  type DecoyHit,
  type DecoyKind,
  type DeceptionSummary,
} from "@/lib/deception";
import { errorMessageFrom } from "@/lib/licence";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
const DEFAULT_SCHEMA = '{"type": "object", "properties": {"table": {"type": "string"}}}';

type Shown = { name: string; secret: string; kind: DecoyKind };

/**
 * Hawk AI Deceive (HK-00.03.82): decoy MCP tools and decoy AI credentials, who touched them, and the testers whose
 * touches raise no alert. A decoy never harms whoever uses it: a decoy tool answers with harmless text, a decoy
 * credential is refused exactly like an unknown one. Shown only when the licence includes Deceive.
 *
 * HK-00.03.84: context canaries, and containment after a touch (end the MCP session, revoke the application key,
 * isolate the agent), which runs only when an administrator approves it.
 */
export default function DeceptionPage() {
  const [summary, setSummary] = useState<DeceptionSummary | null>(null);
  const [decoys, setDecoys] = useState<Decoy[]>([]);
  const [hits, setHits] = useState<DecoyHit[]>([]);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [containment, setContainment] = useState<ContainmentAction[]>([]);
  const [allowSelfApproval, setAllowSelfApproval] = useState(false);
  const [containFor, setContainFor] = useState<{ hit: DecoyHit; options: ContainmentOption[] } | null>(null);
  const [showRetired, setShowRetired] = useState(false);
  const [tab, setTab] = useState<"decoys" | "hits" | "containment" | "allowlist">("decoys");
  const [forbidden, setForbidden] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState<DecoyKind | null>(null);
  const [form, setForm] = useState<{ name: string; description: string; delayMs: number; reply: ReplyKind; stubText: string; schema: string; servers: string; mode: "monitor" | "contain"; format: CanaryFormat }>({
    mode: "monitor",
    format: "document_id",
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
      const [s, d, h, a, c, st] = await Promise.all([
        request<DeceptionSummary>("/deception/summary"),
        request<{ decoys: Decoy[] }>(`/deception/decoys${showRetired ? "?include_retired=true" : ""}`),
        request<{ hits: DecoyHit[] }>("/deception/hits?limit=200"),
        request<{ entries: AllowlistEntry[] }>("/deception/allowlist"),
        request<{ actions: ContainmentAction[] }>("/deception/containment"),
        request<{ allowSelfApproval: boolean }>("/deception/settings"),
      ]);
      setSummary(s);
      setDecoys(d.decoys);
      setHits(h.hits);
      setAllowlist(a.entries);
      setContainment(c.actions);
      setAllowSelfApproval(Boolean(st.allowSelfApproval));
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
    setForm((f) => ({ ...f, name: "", description: "", mode: "monitor", format: "document_id" }));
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
        mode: form.mode,
        config: {
          input_schema: form.schema.trim() ? JSON.parse(form.schema) : { type: "object", properties: {} },
          delay_ms: form.delayMs,
          reply: form.reply,
          ...(form.reply === "text" ? { stub_text: form.stubText } : {}),
          ...(servers.length ? { mcp_server_ids: servers } : {}),
        },
      };
    } else {
      body = { kind: creating, name: form.name.trim() || decoyKindLabel(creating), description: form.description.trim(), mode: form.mode };
      if (creating === "context_canary") body.config = { format: form.format };
    }
    await act(async () => {
      const answer = await request<{ decoy: Decoy; secret?: string }>("/deception/decoys", { method: "POST", body: JSON.stringify(body) });
      setCreating(null);
      if (answer.secret) setShown({ name: answer.decoy.name, secret: answer.secret, kind: answer.decoy.kind });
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
      setShown({ name: answer.decoy.name, secret: answer.secret, kind: answer.decoy.kind });
    });
  }

  async function setMode(decoy: Decoy, mode: "monitor" | "contain") {
    await act(async () => {
      await request(`/deception/decoys/${encodeURIComponent(decoy.id)}`, { method: "PATCH", body: JSON.stringify({ mode }) });
      setNote(mode === "contain" ? `${decoy.name}: Hawk AI now proposes containment for each alerted touch, for an administrator to approve.` : `${decoy.name}: monitor only.`);
    });
  }

  async function openContain(hit: DecoyHit) {
    await act(async () => {
      const answer = await request<{ options: ContainmentOption[] }>(`/deception/hits/${encodeURIComponent(hit.id)}/containment-options`);
      setContainFor({ hit, options: answer.options });
    });
  }

  async function askContain(option: ContainmentOption) {
    if (!containFor) return;
    await act(async () => {
      await request(`/deception/hits/${encodeURIComponent(containFor.hit.id)}/containment`, { method: "POST", body: JSON.stringify({ action: option.action }) });
      setContainFor(null);
      setTab("containment");
      setNote(`${option.label}: waiting for approval${allowSelfApproval ? "" : " by another administrator"}.`);
    });
  }

  async function decide(row: ContainmentAction, approve: boolean) {
    if (approve && !(await askConfirm(`${row.label} (${row.target})? ${CONTAINMENT_HELP[row.action]}`, { confirmLabel: "Approve and run", danger: row.action !== "release_agent" }))) return;
    await act(async () => {
      const answer = await request<{ action: ContainmentAction }>(`/deception/containment/${encodeURIComponent(row.id)}/${approve ? "approve" : "reject"}`, { method: "POST", body: "{}" });
      setNote(`${answer.action.label}: ${containmentStatusLabel(answer.action.status)}${answer.action.result?.note ? `. ${answer.action.result.note}` : ""}`);
    });
  }

  async function toggleSelfApproval(value: boolean) {
    await act(async () => {
      const answer = await request<{ allowSelfApproval: boolean }>("/deception/settings", { method: "PUT", body: JSON.stringify({ allowSelfApproval: value }) });
      setAllowSelfApproval(answer.allowSelfApproval);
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
            <span className="crumbs">decoy MCP tools, AI credentials and context canaries · any use is a high-confidence alert · a decoy never harms whoever touches it</span>
          </div>
          <div className="row">
            {DECOY_KINDS.map((kind) => (
              <button key={kind.id} type="button" className="btn" disabled={busy} onClick={() => openCreate(kind.id)} data-ui={`deception-new-${kind.id}`}>
                New {kind.label.replace("Decoy ", "decoy ").replace("Context ", "context ")}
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
                {summary.pendingContainment ? ` · ${summary.pendingContainment} containment action${summary.pendingContainment === 1 ? "" : "s"} waiting for approval` : ""}
              </p>
              <p className="muted">
                Nobody has a reason to use a decoy, so every touch is worth a look. Touches raise a critical alert (Decoy touched), a finding and evidence; repeated touches from the same
                source within 10 minutes are grouped. Your own red team goes on the allowlist.
              </p>
            </div>
          ) : null}
          <div className="row" role="tablist">
            {(["decoys", "hits", "containment", "allowlist"] as const).map((t) => (
              <button key={t} type="button" role="tab" aria-selected={tab === t} className={tab === t ? "btn" : "btn ghost"} onClick={() => setTab(t)} data-ui={`deception-tab-${t}`}>
                {t === "decoys"
                  ? "Decoys"
                  : t === "hits"
                    ? `Touches (${hits.length})`
                    : t === "containment"
                      ? `Containment${summary?.pendingContainment ? ` (${summary.pendingContainment} waiting)` : ""}`
                      : "Allowlist"}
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
                      <td>
                        {decoyKindLabel(decoy.kind)}
                        <br />
                        <small className="muted">{decoy.mode === "contain" ? "Contain: proposes containment" : "Monitor"}</small>
                      </td>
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
                            <button type="button" className="btn ghost" disabled={busy} onClick={() => void setMode(decoy, decoy.mode === "contain" ? "monitor" : "contain")} data-ui="deception-mode">
                              {decoy.mode === "contain" ? "Monitor only" : "Propose containment"}
                            </button>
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
                    <th />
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
                      <td>
                        {hit.sessionId || hit.appKeyPrefix || hit.agentIdentityId ? (
                          <button type="button" className="btn ghost" disabled={busy} onClick={() => void openContain(hit)} data-ui="deception-contain">Contain…</button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                  {hits.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="muted">No decoy has been touched.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
              <p className="muted">Arguments of a decoy tool call are kept only as their names and a fingerprint, never their values.</p>
            </div>
          ) : null}

          {tab === "containment" ? (
            <div className="panel">
              <p className="muted">
                Containment acts only on Hawk AI&apos;s own systems: it ends the MCP session a touch came through, revokes the application key that made the call, or isolates the agent. Nothing
                runs until an administrator approves it. A decoy set to &quot;Propose containment&quot; asks for these itself after each alerted touch.
              </p>
              <label className="row">
                <input type="checkbox" checked={allowSelfApproval} disabled={busy} onChange={(event) => void toggleSelfApproval(event.target.checked)} data-ui="deception-self-approval" /> The
                administrator who asks may approve too (otherwise another administrator must)
              </label>
              <table data-ui="deception-containment">
                <thead>
                  <tr>
                    <th>Asked</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>By</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {containment.map((row) => (
                    <tr key={row.id}>
                      <td>{when(row.requestedAt)}</td>
                      <td>
                        <b>{row.label}</b>
                        <br />
                        <small className="muted">{CONTAINMENT_HELP[row.action]}</small>
                      </td>
                      <td><code>{row.target}</code></td>
                      <td>{row.proposedByHawk ? "Hawk AI (contain mode)" : row.requestedBy}</td>
                      <td>
                        {containmentStatusLabel(row.status)}
                        {row.result?.note ? (
                          <>
                            <br />
                            <small className="muted">{row.result.note}</small>
                          </>
                        ) : null}
                      </td>
                      <td>
                        {row.status === "pending_approval" ? (
                          <>
                            <button type="button" className="btn" disabled={busy} onClick={() => void decide(row, true)} data-ui="deception-approve">Approve</button>
                            <button type="button" className="btn ghost" disabled={busy} onClick={() => void decide(row, false)}>Reject</button>
                          </>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                  {containment.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted">No containment yet. Use &quot;Contain…&quot; on a touch.</td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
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
                {creating === "context_canary" ? (
                  <label>
                    Looks like
                    <select value={form.format} onChange={(event) => setForm({ ...form, format: event.target.value as CanaryFormat })} aria-label="Canary format">
                      {CANARY_FORMATS.map((f) => (
                        <option key={f.id} value={f.id}>{f.label}</option>
                      ))}
                    </select>
                    <span className="muted">{CANARY_FORMATS.find((f) => f.id === form.format)?.help}</span>
                  </label>
                ) : null}
                <label>
                  When it is touched
                  <select value={form.mode} onChange={(event) => setForm({ ...form, mode: event.target.value as "monitor" | "contain" })} aria-label="Decoy mode">
                    <option value="monitor">Alert (monitor)</option>
                    <option value="contain">Alert and propose containment, for an administrator to approve</option>
                  </select>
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

        {containFor ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label="Contain" data-ui="deception-contain-dialog">
            <div className="ftr-dialog"><div className="db">
              <h2>Contain after this touch</h2>
              <p className="muted">
                {hitWho(containFor.hit)} · {hitWhere(containFor.hit)}. The target comes from what Hawk AI verified about this touch. The action runs only when an administrator approves it.
              </p>
              {containFor.options.length ? (
                containFor.options.map((option) => (
                  <div key={option.action} className="row">
                    <button type="button" className="btn" disabled={busy} onClick={() => void askContain(option)}>{option.label}</button>
                    <span className="muted"><code>{option.target}</code> · {CONTAINMENT_HELP[option.action]}</span>
                  </div>
                ))
              ) : (
                <p>This touch has nothing Hawk AI can act on (no MCP session, application key or agent), or it is already contained.</p>
              )}
              <div className="row">
                <button type="button" className="btn ghost" onClick={() => setContainFor(null)}>Close</button>
              </div>
            </div></div>
          </div>
        ) : null}

        {shown ? (
          <div className="ftr-dialog-wrap" role="dialog" aria-modal="true" aria-label="Decoy value" data-ui="deception-secret">
            <div className="ftr-dialog"><div className="db">
              <h2>{shown.name}</h2>
              {shown.kind === "context_canary" ? (
                <>
                  <p>
                    Plant this value in the AI&apos;s own context, for example a line of its system prompt, a retrieval document or its memory: <code>{shown.secret}</code>
                  </p>
                  <p className="muted">
                    It is shown once. Nobody has a reason to type it or to see it in an answer: if it shows up in a prompt or an AI&apos;s answer through the AI gateway, the browser extension or the
                    desktop agent, Hawk raises an alert. Do not plant it in a system prompt that also passes through Hawk as a user message.
                  </p>
                </>
              ) : (
                <>
                  <p>
                    Place this value where only someone exploring would find it: <code>{shown.secret}</code>
                  </p>
                  <p className="muted">It is shown once. It never grants access; any use of it is refused like an unknown credential and raises an alert.</p>
                </>
              )}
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
