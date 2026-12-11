"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { AlertTriangle, Bot, CheckCircle2, KeyRound, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  ACTION_LABELS,
  ACTION_PERMISSIONS,
  EMPTY_FILTERS,
  REQUIRED_PERMISSIONS,
  RISK_CHIP,
  RISK_LABELS,
  confirmReady,
  connectFormProblem,
  connectPayload,
  consentWords,
  grantKindWords,
  grantQuery,
  lastSignInWords,
  permissionHeld,
  syncWords,
} from "@/lib/m365-agent-access";
import type {
  ActionPreview,
  ActionRecord,
  AgentAccessAction,
  AgentAccessGrant,
  ConnectForm,
  GrantFilters,
  GrantList,
  M365Connection,
  M365TestResult,
  RiskLevel,
  SetupGuide,
} from "@/lib/m365-agent-access";
import { askConfirm } from "@/components/confirm-dialog";

const EMPTY_FORM: ConnectForm = { displayName: "", directoryTenantId: "", clientId: "", credentialType: "client_secret", clientSecret: "", certificatePem: "", privateKeyPem: "" };
const message = (error: unknown) => (error instanceof Error ? error.message : "Something went wrong.");
const when = (value: string | null | undefined) => (value ? value.replace("T", " ").slice(0, 16) + " UTC" : "—");
const label = "text-xs font-medium text-slate-600";
const panel = "rounded-lg border border-slate-200 bg-white p-4";

/** The Entra setup steps and the exact Graph permissions (from the API; a copy here if it cannot be reached). */
function SetupSteps({ guide }: { guide: SetupGuide | null }) {
  const required = guide?.required_permissions ?? REQUIRED_PERMISSIONS.map((permission) => ({ permission, type: "Application", why: "" }));
  const actions = guide?.action_permissions ?? (["revoke_delegated_grant", "remove_app_role_assignment"] as AgentAccessAction[]).map((a) => ({ permission: ACTION_PERMISSIONS[a], type: "Application", why: "" }));
  return (
    <details className={panel} data-ui="m365-setup-steps" open>
      <summary className="cursor-pointer text-sm font-semibold text-slate-900">Set up the Entra app registration (about 5 minutes)</summary>
      <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm leading-6 text-slate-700">
        {(guide?.steps ?? []).map((step) => <li key={step}>{step}</li>)}
      </ol>
      <div className="mt-4 grid gap-3 md:grid-cols-3">
        {[
          { title: "Required (read the inventory)", items: required },
          { title: "To revoke from Hawk", items: actions },
          { title: "Optional", items: guide?.optional_permissions ?? [] },
        ].map((group) => (
          <div key={group.title} className="rounded-md border border-slate-200 bg-slate-50 p-3">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">{group.title}</p>
            <ul className="mt-2 space-y-2">
              {group.items.map((item) => (
                <li key={item.permission} className="text-xs leading-5 text-slate-700">
                  <code className="break-all font-mono font-semibold text-slate-900">{item.permission}</code>
                  {item.why ? <span className="block text-slate-500">{item.why}</span> : null}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <p className="mt-3 text-xs leading-5 text-slate-500">All are Microsoft Graph <strong>application</strong> permissions and need admin consent. Hawk reads grant and app metadata only, never file contents.</p>
    </details>
  );
}

function ConnectionForm({ existing, onSaved, onCancel }: { existing: M365Connection | null; onSaved: (row: M365Connection) => void; onCancel?: () => void }) {
  const [form, setForm] = useState<ConnectForm>(() => existing
    ? { ...EMPTY_FORM, displayName: existing.display_name, directoryTenantId: existing.directory_tenant_id, clientId: existing.client_id, credentialType: existing.credential_type }
    : EMPTY_FORM);
  const [busy, setBusy] = useState(false);
  const set = (key: keyof ConnectForm) => (event: { target: { value: string } }) => setForm((f) => ({ ...f, [key]: event.target.value }));
  const problem = connectFormProblem(form, Boolean(existing?.has_credential && existing.credential_type === form.credentialType));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (problem) return toast.error(problem);
    setBusy(true);
    try {
      const saved = await api.saveM365Connection(connectPayload(form), existing?.id);
      setForm((f) => ({ ...f, clientSecret: "", certificatePem: "", privateKeyPem: "" }));
      toast.success("Saved. The credential is stored encrypted; now test the connection.");
      onSaved(saved);
    } catch (error) {
      toast.error(message(error));
    }
    setBusy(false);
  }

  return (
    <form className={panel} onSubmit={submit} data-ui="m365-connect-form" autoComplete="off">
      <h2 className="text-sm font-semibold text-slate-900">{existing ? "Update the connection" : "Connect a Microsoft 365 tenant"}</h2>
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <div><label htmlFor="m365-directory" className={label}>Directory (tenant) ID</label><Input id="m365-directory" className="mt-1" value={form.directoryTenantId} onChange={set("directoryTenantId")} placeholder="00000000-0000-0000-0000-000000000000" /></div>
        <div><label htmlFor="m365-client" className={label}>Application (client) ID</label><Input id="m365-client" className="mt-1" value={form.clientId} onChange={set("clientId")} placeholder="00000000-0000-0000-0000-000000000000" /></div>
        <div><label htmlFor="m365-name" className={label}>Name in Hawk (optional)</label><Input id="m365-name" className="mt-1" value={form.displayName} onChange={set("displayName")} placeholder="Contoso Microsoft 365" /></div>
        <div>
          <label htmlFor="m365-credential-type" className={label}>Credential</label>
          <select id="m365-credential-type" className="mt-1 h-10 w-full rounded-md border border-slate-200 bg-white px-3 text-sm text-slate-900" value={form.credentialType} onChange={set("credentialType")}>
            <option value="client_secret">Client secret</option>
            <option value="certificate">Certificate (recommended)</option>
          </select>
        </div>
        {form.credentialType === "client_secret" ? (
          <div className="sm:col-span-2">
            <label htmlFor="m365-secret" className={`${label} flex items-center gap-1`}><KeyRound className="h-3.5 w-3.5" /> Client secret value</label>
            <Input id="m365-secret" className="mt-1" type="password" autoComplete="new-password" value={form.clientSecret} onChange={set("clientSecret")} placeholder={existing?.has_credential ? `Stored (${existing.credential_hint}); leave empty to keep it` : "Paste the secret's Value, not its ID"} />
          </div>
        ) : (
          <>
            <div className="sm:col-span-2"><label htmlFor="m365-cert" className={label}>Certificate (PEM)</label><textarea id="m365-cert" className="mt-1 h-24 w-full rounded-md border border-slate-200 bg-white p-2 font-mono text-xs text-slate-900" value={form.certificatePem} onChange={set("certificatePem")} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} /></div>
            <div className="sm:col-span-2"><label htmlFor="m365-key" className={label}>Private key (PEM)</label><textarea id="m365-key" className="mt-1 h-24 w-full rounded-md border border-slate-200 bg-white p-2 font-mono text-xs text-slate-900" value={form.privateKeyPem} onChange={set("privateKeyPem")} placeholder={existing?.has_credential ? `Stored (${existing.credential_hint}); leave empty to keep it` : "-----BEGIN PRIVATE KEY-----"} spellCheck={false} /></div>
          </>
        )}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button type="submit" disabled={busy || Boolean(problem)}>{busy ? "Saving…" : existing ? "Save changes" : "Save connection"}</Button>
        {onCancel ? <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button> : null}
        {problem ? <span className="text-xs text-slate-500">{problem}</span> : null}
      </div>
    </form>
  );
}

function TestResult({ result }: { result: Partial<M365TestResult> }) {
  if (!result.checked_at) return null;
  return (
    <div className={`mt-3 rounded-md border p-3 text-xs leading-5 ${result.ok ? "border-emerald-300 bg-emerald-50 text-emerald-800" : "border-rose-300 bg-rose-50 text-rose-800"}`} data-ui="m365-test-result">
      <p className="font-semibold">{result.ok ? "Connected: Hawk can read the inventory." : "Not ready yet."} <span className="font-normal">Tested {when(result.checked_at)}</span></p>
      {result.error ? <p className="mt-1 break-words">{result.error}</p> : null}
      {result.missing_required?.length ? <p className="mt-1">Missing required permissions: <code className="break-all">{result.missing_required.join(", ")}</code></p> : null}
      {result.missing_optional?.length ? <p className="mt-1">Not granted (optional): <code className="break-all">{result.missing_optional.join(", ")}</code></p> : null}
      <ul className="mt-1">
        {(result.checks ?? []).map((check) => <li key={check.check}>{check.ok ? "✓" : "✗"} {check.detail}</li>)}
      </ul>
    </div>
  );
}

function RiskChip({ level, score }: { level: RiskLevel; score: number }) {
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${RISK_CHIP[level]}`} title={`Risk score ${score}/100`}>{RISK_LABELS[level]} · {score}</span>;
}

function ConfirmDialog({ grant, action, onClose, onDone }: { grant: AgentAccessGrant; action: AgentAccessAction; onClose: () => void; onDone: () => void }) {
  const [preview, setPreview] = useState<ActionPreview | null>(null);
  const [error, setError] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [typedName, setTypedName] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    api.previewM365Action(grant.id, action).then((value) => live && setPreview(value)).catch((err) => live && setError(message(err)));
    return () => {
      live = false;
    };
  }, [grant.id, action]);

  async function execute() {
    if (!preview) return;
    setBusy(true);
    try {
      await api.executeM365Action(grant.id, action, preview.preview_id);
      toast.success(`${ACTION_LABELS[action]}: done. Recorded in the audit log.`);
      onDone();
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  }

  const ready = Boolean(preview) && confirmReady(action, grant, acknowledged, typedName) && !busy;
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-slate-900/40 p-4" role="dialog" aria-modal="true" aria-labelledby="m365-confirm-title" data-ui="m365-confirm">
      <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-lg border border-slate-200 bg-white p-4 shadow-xl">
        <h2 id="m365-confirm-title" className="flex items-center gap-2 text-base font-semibold text-slate-900"><ShieldAlert className="h-4 w-4 text-rose-600" /> {ACTION_LABELS[action]}: {grant.principal_name}</h2>
        {!preview && !error ? <p className="mt-3 text-sm text-slate-600">Preparing a dry run…</p> : null}
        {preview ? (
          <div className="mt-3 space-y-3 text-sm leading-6 text-slate-700">
            <p>{preview.effect}</p>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-2 text-xs">
              <p className="font-semibold text-slate-600">Dry run: nothing has been sent yet. Hawk will send</p>
              <code className="mt-1 block break-all font-mono text-slate-900">{preview.request.method} https://graph.microsoft.com/v1.0{preview.request.path}{preview.request.body ? ` ${JSON.stringify(preview.request.body)}` : ""}</code>
              <p className="mt-1 text-slate-500">Needs {preview.required_permission} on the Hawk app registration.</p>
            </div>
            {preview.warnings.map((warning) => <p key={warning} className="flex gap-2 rounded-md border border-amber-300 bg-amber-50 p-2 text-xs text-amber-800"><AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />{warning}</p>)}
            <label className="flex items-start gap-2 text-sm"><input type="checkbox" className="mt-1" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} /> I understand this changes our Microsoft 365 tenant and will be recorded with my name.</label>
            {action === "disable_service_principal" ? (
              <div><label htmlFor="m365-confirm-name" className={label}>Type the app&apos;s name to confirm</label><Input id="m365-confirm-name" className="mt-1" value={typedName} onChange={(event) => setTypedName(event.target.value)} placeholder={grant.principal_name} /></div>
            ) : null}
          </div>
        ) : null}
        {error ? <p className="mt-3 break-words rounded-md border border-rose-300 bg-rose-50 p-2 text-xs text-rose-800">{error}</p> : null}
        <div className="mt-4 flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button type="button" onClick={execute} disabled={!ready} className="bg-rose-600 text-white hover:bg-rose-700">{busy ? "Working…" : ACTION_LABELS[action]}</Button>
        </div>
      </div>
    </div>
  );
}

function GrantRow({ grant, onAction }: { grant: AgentAccessGrant; onAction: (grant: AgentAccessGrant, action: AgentAccessAction) => void }) {
  return (
    <li className="rounded-lg border border-slate-200 bg-white p-3" data-ui="m365-grant">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="break-words">{grant.principal_name}</span>
            {grant.is_ai ? <span className="inline-flex items-center gap-1 rounded-full border border-violet-300 bg-violet-50 px-2 py-0.5 text-[11px] font-semibold text-violet-700"><Bot className="h-3 w-3" />{grant.is_copilot ? "Copilot agent" : grant.ai_app_name || "AI app"}</span> : null}
            {grant.account_enabled === false ? <span className="rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">Disabled</span> : null}
            {grant.status !== "active" ? <span className="rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">{grant.status === "revoked" ? "Revoked by Hawk" : "No longer in Microsoft 365"}</span> : null}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">{grant.publisher_name || "Unknown publisher"} · {grant.publisher_verified ? "verified publisher" : "unverified publisher"} · {grant.resource_name}</p>
        </div>
        <RiskChip level={grant.risk_level} score={grant.risk_score} />
      </div>
      <div className="mt-2 flex flex-wrap gap-1">
        {grant.scopes.map((scope) => <code key={scope} className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] text-slate-800">{scope}</code>)}
      </div>
      <dl className="mt-2 grid gap-x-4 gap-y-1 text-xs text-slate-600 sm:grid-cols-3">
        <div><dt className="inline font-medium text-slate-500">Kind: </dt><dd className="inline">{grantKindWords(grant)}</dd></div>
        <div className="min-w-0"><dt className="inline font-medium text-slate-500">Consented by: </dt><dd className="inline break-words">{consentWords(grant)}</dd></div>
        <div><dt className="inline font-medium text-slate-500">Last sign-in: </dt><dd className="inline">{lastSignInWords(grant)}</dd></div>
      </dl>
      {grant.risk_reasons.length ? (
        <ul className="mt-2 flex flex-wrap gap-1">
          {grant.risk_reasons.filter((reason) => reason.points > 0).map((reason) => <li key={reason.code} className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-700">{reason.label}</li>)}
        </ul>
      ) : null}
      {grant.available_actions.length ? (
        <div className="mt-3 flex flex-wrap gap-2">
          {grant.available_actions.map((action) => (
            <Button key={action} type="button" size="sm" variant="outline" onClick={() => onAction(grant, action)} className={action === "disable_service_principal" ? "" : "border-rose-300 text-rose-700"}>{ACTION_LABELS[action]}</Button>
          ))}
        </div>
      ) : null}
    </li>
  );
}

function Inventory({ connection, refreshKey }: { connection: M365Connection; refreshKey: number }) {
  const [filters, setFilters] = useState<GrantFilters>(EMPTY_FILTERS);
  const [list, setList] = useState<GrantList | null>(null);
  const [history, setHistory] = useState<ActionRecord[]>([]);
  const [error, setError] = useState("");
  const [pending, setPending] = useState<{ grant: AgentAccessGrant; action: AgentAccessAction } | null>(null);
  const query = useMemo(() => grantQuery(filters, connection.id), [filters, connection.id]);

  const load = useCallback(async () => {
    try {
      const [grants, actions] = await Promise.all([api.listM365Grants(query), api.listM365Actions()]);
      setList(grants);
      setHistory(actions.items.filter((item) => item.mode === "execute").slice(0, 10));
      setError("");
    } catch (err) {
      setError(message(err));
    }
  }, [query]);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const summary = list?.summary;
  return (
    <section className="mt-4" data-ui="m365-inventory">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[
          ["Apps with file access", summary?.principals ?? 0],
          ["AI apps / agents", summary?.ai ?? 0],
          ["Tenant-wide write", summary?.tenant_wide_write ?? 0],
          ["Critical or high", (summary?.by_risk.critical ?? 0) + (summary?.by_risk.high ?? 0)],
        ].map(([title, value]) => (
          <div key={title as string} className="rounded-lg border border-slate-200 bg-white p-3"><p className="text-[11px] font-medium text-slate-500">{title}</p><p className="mt-1 text-xl font-semibold text-slate-900">{value}</p></div>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap items-end gap-2" data-ui="m365-filters">
        <div className="min-w-0 flex-1 basis-40"><label htmlFor="m365-q" className={label}>Search</label><Input id="m365-q" className="mt-1" value={filters.q} onChange={(event) => setFilters((f) => ({ ...f, q: event.target.value }))} placeholder="App, publisher or scope" /></div>
        <div><label htmlFor="m365-risk" className={label}>Risk</label><select id="m365-risk" className="mt-1 h-10 rounded-md border border-slate-200 bg-white px-2 text-sm text-slate-900" value={filters.risk} onChange={(event) => setFilters((f) => ({ ...f, risk: event.target.value as GrantFilters["risk"] }))}><option value="">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></div>
        <div><label htmlFor="m365-kind" className={label}>Kind</label><select id="m365-kind" className="mt-1 h-10 rounded-md border border-slate-200 bg-white px-2 text-sm text-slate-900" value={filters.grantType} onChange={(event) => setFilters((f) => ({ ...f, grantType: event.target.value as GrantFilters["grantType"] }))}><option value="">All</option><option value="delegated">Delegated</option><option value="application">Application</option></select></div>
        <div><label htmlFor="m365-status" className={label}>Status</label><select id="m365-status" className="mt-1 h-10 rounded-md border border-slate-200 bg-white px-2 text-sm text-slate-900" value={filters.status} onChange={(event) => setFilters((f) => ({ ...f, status: event.target.value as GrantFilters["status"] }))}><option value="active">Active</option><option value="revoked">Revoked</option><option value="gone">Gone</option><option value="all">All</option></select></div>
        <label className="flex h-10 items-center gap-2 text-sm text-slate-700"><input type="checkbox" checked={filters.aiOnly} onChange={(event) => setFilters((f) => ({ ...f, aiOnly: event.target.checked }))} /> AI only</label>
      </div>
      {error ? <p className="mt-3 rounded-md border border-rose-300 bg-rose-50 p-2 text-xs text-rose-800">{error}</p> : null}
      {list && !list.items.length ? (
        <p className="mt-3 rounded-lg border border-slate-200 bg-white p-4 text-sm text-slate-600">{connection.last_sync_at ? "No grant matches these filters." : "Nothing synced yet: run Sync now."}</p>
      ) : null}
      <ul className="mt-3 space-y-2">
        {(list?.items ?? []).map((grant) => <GrantRow key={grant.id} grant={grant} onAction={(g, action) => setPending({ grant: g, action })} />)}
      </ul>
      {history.length ? (
        <div className={`${panel} mt-4`} data-ui="m365-history">
          <h3 className="text-sm font-semibold text-slate-900">Recent changes</h3>
          <ul className="mt-2 space-y-1 text-xs text-slate-700">
            {history.map((item) => (
              <li key={item.id} className="break-words">{when(item.created_at)} · {item.actor_email || "someone"} · {item.action_label} · {item.target.grant?.principal_name} · <span className={item.status === "succeeded" ? "text-emerald-700" : "text-rose-700"}>{item.status}{item.response.status_code ? ` (Microsoft ${item.response.status_code})` : ""}</span></li>
            ))}
          </ul>
        </div>
      ) : null}
      {pending ? <ConfirmDialog grant={pending.grant} action={pending.action} onClose={() => setPending(null)} onDone={() => { setPending(null); void load(); }} /> : null}
    </section>
  );
}

export function M365AgentAccess() {
  const [guide, setGuide] = useState<SetupGuide | null>(null);
  const [connections, setConnections] = useState<M365Connection[] | null>(null);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState<"" | "test" | "sync" | "delete">("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [loadError, setLoadError] = useState("");

  const load = useCallback(async () => {
    try {
      setConnections((await api.listM365Connections()).items);
      setLoadError("");
    } catch (err) {
      setConnections([]);
      setLoadError(message(err));
    }
  }, []);

  useEffect(() => {
    void load();
    api.getM365Setup().then(setGuide).catch(() => setGuide(null));
  }, [load]);

  const connection = connections?.[0] ?? null;

  async function run(kind: "test" | "sync") {
    if (!connection) return;
    setBusy(kind);
    try {
      if (kind === "test") {
        const result = await api.testM365Connection(connection.id);
        toast[result.ok ? "success" : "error"](result.ok ? "Connection works." : "The connection is not ready: see the details.");
      } else {
        const result = await api.syncM365Connection(connection.id);
        toast.success(`Synced: ${result.file_grants} file access grants, ${result.ai_grants} from AI apps.`);
        setRefreshKey((k) => k + 1);
      }
    } catch (err) {
      toast.error(message(err));
    }
    await load();
    setBusy("");
  }

  async function remove() {
    if (!connection || !(await askConfirm("Disconnect this Microsoft 365 tenant? Hawk deletes the stored credential and the inventory; nothing changes in Microsoft 365."))) return;
    setBusy("delete");
    try {
      await api.deleteM365Connection(connection.id);
      toast.success("Disconnected.");
    } catch (err) {
      toast.error(message(err));
    }
    await load();
    setBusy("");
  }

  const granted = connection?.granted_permissions ?? [];
  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6" data-ui="m365-agent-access">
      <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Integrations · Microsoft 365</p>
      <h1 className="mt-1 text-xl font-semibold text-slate-900">OneDrive &amp; SharePoint: agent access</h1>
      <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-600">
        Which apps, AI agents and service principals can read or change files in your Microsoft 365 tenant, through delegated grants and application permissions; who consented; how risky each grant is. Revoke what should not be there, with a dry run first and every change in the audit log.
      </p>
      {loadError ? <p className="mt-3 rounded-md border border-rose-300 bg-rose-50 p-2 text-xs text-rose-800">{loadError}</p> : null}

      {connections === null ? <p className="mt-4 text-sm text-slate-500">Loading…</p> : null}
      {connections !== null && (!connection || editing) ? (
        <div className="mt-4 space-y-4">
          <SetupSteps guide={guide} />
          <ConnectionForm existing={editing ? connection : null} onSaved={() => { setEditing(false); void load(); }} onCancel={editing ? () => setEditing(false) : undefined} />
        </div>
      ) : null}

      {connection && !editing ? (
        <section className={`${panel} mt-4`} data-ui="m365-connection">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                {connection.status === "connected" ? <CheckCircle2 className="h-4 w-4 text-emerald-600" /> : <AlertTriangle className="h-4 w-4 text-amber-600" />}
                {connection.display_name}
              </p>
              <p className="mt-1 break-all text-xs text-slate-500">Directory {connection.directory_tenant_id} · App {connection.client_id} · {connection.credential_hint || "no credential"}</p>
              <p className="mt-1 text-xs text-slate-600">{syncWords(connection)} · syncs every {Math.round(connection.sync_interval_minutes / 60)} h</p>
              {connection.last_sync_error ? <p className="mt-1 break-words text-xs text-amber-700">{connection.last_sync_error}</p> : null}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => run("test")} disabled={Boolean(busy)}>{busy === "test" ? "Testing…" : "Test connection"}</Button>
              <Button type="button" size="sm" onClick={() => run("sync")} disabled={Boolean(busy)}><RefreshCw className={`mr-1 h-3.5 w-3.5 ${busy === "sync" ? "animate-spin" : ""}`} />{busy === "sync" ? "Syncing…" : "Sync now"}</Button>
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(true)} disabled={Boolean(busy)}>Edit</Button>
              <Button type="button" variant="outline" size="sm" onClick={remove} disabled={Boolean(busy)} aria-label="Disconnect"><Trash2 className="h-3.5 w-3.5" /></Button>
            </div>
          </div>
          <TestResult result={connection.last_test_result} />
          {granted.length ? (
            <p className="mt-2 text-xs text-slate-500">
              Actions available: {(Object.keys(ACTION_PERMISSIONS) as AgentAccessAction[]).map((action) => `${ACTION_LABELS[action]} ${permissionHeld(ACTION_PERMISSIONS[action], granted) ? "✓" : "✗"}`).join(" · ")}
            </p>
          ) : null}
        </section>
      ) : null}

      {connection && !editing ? <Inventory connection={connection} refreshKey={refreshKey} /> : null}
    </div>
  );
}
