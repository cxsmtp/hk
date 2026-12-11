"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Bot, HardDrive, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  AI_TONE,
  DRIVE_PROVIDERS,
  NEUTRAL_TONE,
  REVOKE_CONFIRM_TEXT,
  ZOHO_DATA_CENTRES,
  breadthLabel,
  canExecuteRevoke,
  formatWhen,
  connectionState,
  googleFormProblem,
  grantPrincipalLabel,
  executePayload,
  previewExpired,
  previewPayload,
  revokeSummary,
  riskLabel,
  riskTone,
  scopeLabel,
  zohoFormProblem,
  type AgentAccessGrantView,
  type BlockSteps,
  type ConnectionTestResult,
  type DriveConnectionView,
  type DriveProviderSlug,
  type GrantList,
  type RevokeResult,
  type SetupGuide,
} from "@/lib/drive-agent-access";
import { driveAgentAccessApi } from "@/lib/drive-agent-access-api";
import { cn } from "@/lib/utils";
import { askConfirm } from "@/components/confirm-dialog";

const CONNECTION_TONE = {
  ok: riskTone("low"),
  warn: riskTone("medium"),
  bad: riskTone("high"),
  none: NEUTRAL_TONE,
} as const;

const SLUGS: DriveProviderSlug[] = ["google-drive", "zoho-workdrive"];
const FIELD = "w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500";
const LABEL = "block text-xs font-semibold text-slate-300";

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong.";
}

function Chip({ className, children }: { className: string; children: ReactNode }) {
  return <Badge className={cn("rounded-sm text-[10px] font-semibold", className)}>{children}</Badge>;
}

export function DriveAgentAccessSection() {
  const [selected, setSelected] = useState<DriveProviderSlug | null>(null);
  const [status, setStatus] = useState<Partial<Record<DriveProviderSlug, DriveConnectionView>>>({});

  useEffect(() => {
    const fromUrl = new URLSearchParams(window.location.search).get("agent_access");
    if (fromUrl === "google-drive" || fromUrl === "zoho-workdrive") setSelected(fromUrl);
    for (const slug of SLUGS) {
      driveAgentAccessApi
        .connection(slug)
        .then((view) => setStatus((prev) => ({ ...prev, [slug]: view })))
        .catch(() => undefined);
    }
  }, []);

  const choose = (slug: DriveProviderSlug) => {
    const next = selected === slug ? null : slug;
    setSelected(next);
    const url = new URL(window.location.href);
    if (next) url.searchParams.set("agent_access", next);
    else url.searchParams.delete("agent_access");
    window.history.replaceState(null, "", url.toString());
  };

  return (
    <section id="agent-access" aria-labelledby="agent-access-title" className="border-t border-[#273045] p-4 md:p-6">
      <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300">Agent access & permission controls</p>
      <h2 id="agent-access-title" className="mt-2 text-lg font-semibold text-slate-100">
        Which apps and AI agents can reach your drives
      </h2>
      <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
        Connect Google Drive or Zoho WorkDrive to see third-party apps and AI agents with access, how risky each one is, and to
        revoke access where the provider allows it.
      </p>
      <div className="mt-4 grid gap-3 md:grid-cols-2">
        {SLUGS.map((slug) => {
          const view = status[slug];
          const meta = DRIVE_PROVIDERS[slug];
          return (
            <button
              key={slug}
              type="button"
              onClick={() => choose(slug)}
              aria-expanded={selected === slug}
              className={cn(
                "w-full min-w-0 rounded-xl border bg-[#13161f] p-4 text-left",
                selected === slug ? "border-cyan-300/50" : "border-[#273045]",
              )}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2">
                  <HardDrive className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
                  <span className="truncate text-sm font-semibold text-slate-100">{meta.title}</span>
                </div>
                <Chip className={CONNECTION_TONE[connectionState(view).tone]}>{connectionState(view).label}</Chip>
              </div>
              <p className="mt-2 text-xs leading-5 text-slate-400">{meta.subtitle}</p>
              {view?.connected ? (
                <p className="mt-2 text-[11px] text-slate-500">Last sync: {formatWhen(view.last_sync_at)} ({view.last_sync_status})</p>
              ) : null}
            </button>
          );
        })}
      </div>
      {selected ? (
        <DriveAgentAccessPanel
          key={selected}
          slug={selected}
          onConnectionChange={(view) => setStatus((prev) => ({ ...prev, [selected]: view }))}
        />
      ) : null}
    </section>
  );
}

export function DriveAgentAccessPanel({ slug, onConnectionChange }: { slug: DriveProviderSlug; onConnectionChange?: (view: DriveConnectionView) => void }) {
  const meta = DRIVE_PROVIDERS[slug];
  const [setup, setSetup] = useState<SetupGuide | null>(null);
  const [connection, setConnection] = useState<DriveConnectionView | null>(null);
  const [grants, setGrants] = useState<GrantList | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState<"" | "save" | "test" | "sync" | "disconnect">("");
  const [editing, setEditing] = useState(false);
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null);
  const [revoking, setRevoking] = useState<AgentAccessGrantView | null>(null);

  const load = useCallback(async () => {
    setLoadError("");
    try {
      const [guide, view] = await Promise.all([driveAgentAccessApi.setup(slug), driveAgentAccessApi.connection(slug)]);
      setSetup(guide);
      setConnection(view);
      onConnectionChange?.(view);
      setGrants(view.connected ? await driveAgentAccessApi.grants(slug) : null);
    } catch (error) {
      setLoadError(errorText(error));
    }
    // onConnectionChange is a fresh closure each render; loading depends on the provider only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [slug]);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (kind: "test" | "sync" | "disconnect") => {
    if (kind === "disconnect" && !(await askConfirm(`Disconnect ${meta.title}? Hawk AI forgets its credentials and inventory for it.`))) return;
    setBusy(kind);
    try {
      if (kind === "test") {
        const result = await driveAgentAccessApi.test(slug);
        setTestResult(result);
        toast[result.ok ? "success" : "error"](result.ok ? "Connection works." : "Connection test failed: see the checks.");
      } else if (kind === "sync") {
        const summary = await driveAgentAccessApi.sync(slug);
        toast[summary.status === "failed" ? "error" : "success"](summary.status === "failed" ? `Sync failed: ${String(summary.error ?? "")}` : "Synced.");
      } else {
        await driveAgentAccessApi.disconnect(slug);
        setTestResult(null);
        toast.success(`${meta.title} disconnected.`);
      }
      await load();
    } catch (error) {
      toast.error(errorText(error));
    } finally {
      setBusy("");
    }
  };

  const connected = Boolean(connection?.connected);

  return (
    <Card className="mt-4 p-4 md:p-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="min-w-0">
          <h3 className="text-base font-semibold text-slate-100">{meta.title}</h3>
          <p className="mt-1 text-xs leading-5 text-slate-400">{meta.subtitle}</p>
          {connected ? (
            <p className="mt-2 text-[11px] text-slate-500">
              Test: {connection?.last_test_status} · Last sync {formatWhen(connection?.last_sync_at)} ({connection?.last_sync_status})
              {connection?.last_sync_error ? ` · ${connection.last_sync_error}` : ""}
            </p>
          ) : null}
        </div>
        {connected ? (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={!!busy} onClick={() => void run("test")}>
              <ShieldCheck className="mr-1 h-4 w-4" aria-hidden="true" /> {busy === "test" ? "Testing…" : "Test connection"}
            </Button>
            <Button size="sm" disabled={!!busy} onClick={() => void run("sync")}>
              <RefreshCw className="mr-1 h-4 w-4" aria-hidden="true" /> {busy === "sync" ? "Syncing…" : "Sync now"}
            </Button>
            <Button size="sm" variant="outline" disabled={!!busy} onClick={() => setEditing((v) => !v)}>
              {editing ? "Close settings" : "Edit connection"}
            </Button>
            <Button size="sm" variant="outline" disabled={!!busy} onClick={() => void run("disconnect")}>
              <Trash2 className="mr-1 h-4 w-4" aria-hidden="true" /> Disconnect
            </Button>
          </div>
        ) : null}
      </div>

      {loadError ? <p className="mt-3 text-xs text-rose-300">{loadError}</p> : null}

      {testResult ? (
        <ul className="mt-3 space-y-1 text-xs" aria-label="Connection checks">
          {testResult.checks.map((check) => (
            <li key={check.check} className={check.ok ? "text-emerald-300" : "text-rose-300"}>
              {check.ok ? "✓" : "✗"} {check.check}
              {check.ok ? "" : `: ${check.detail}`}
            </li>
          ))}
        </ul>
      ) : null}

      {(!connected || editing) && setup ? (
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <SetupSteps setup={setup} />
          {slug === "google-drive" ? (
            <GoogleConnectForm
              connection={connection}
              busy={busy === "save"}
              onSave={async (payload) => {
                setBusy("save");
                try {
                  const view = await driveAgentAccessApi.saveGoogle(payload);
                  toast.success("Saved. Test the connection next.");
                  setEditing(false);
                  setConnection(view);
                  await load();
                } catch (error) {
                  toast.error(errorText(error));
                } finally {
                  setBusy("");
                }
              }}
            />
          ) : (
            <ZohoConnectForm
              connection={connection}
              dataCentres={setup.data_centres}
              busy={busy === "save"}
              onSave={async (payload) => {
                setBusy("save");
                try {
                  const view = await driveAgentAccessApi.saveZoho(payload);
                  toast.success("Saved. Test the connection next.");
                  setEditing(false);
                  setConnection(view);
                  await load();
                } catch (error) {
                  toast.error(errorText(error));
                } finally {
                  setBusy("");
                }
              }}
            />
          )}
        </div>
      ) : null}

      {connected && slug === "zoho-workdrive" ? <ZohoInventory connection={connection} grants={grants} /> : null}

      {connected ? (
        <GrantTable slug={slug} grants={grants} onRevoke={(grant) => setRevoking(grant)} />
      ) : null}

      {revoking ? (
        <RevokePanel
          grant={revoking}
          onClose={() => setRevoking(null)}
          onDone={async () => {
            setRevoking(null);
            await load();
          }}
        />
      ) : null}
    </Card>
  );
}

function SetupSteps({ setup }: { setup: SetupGuide }) {
  return (
    <div className="min-w-0">
      <h4 className="text-sm font-semibold text-slate-100">Setup</h4>
      <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs leading-5 text-slate-300">
        {setup.steps.map((step) => (
          <li key={step} className="break-words">
            {step}
          </li>
        ))}
      </ol>
      <p className="mt-3 text-xs font-semibold text-slate-300">OAuth scopes (exactly these)</p>
      <ul className="mt-1 space-y-1">
        {setup.scopes.map((scope) => (
          <li key={scope} className="break-all font-mono text-[11px] text-slate-200">
            {scope}
            {setup.scope_reasons?.[scope] ? <span className="block font-sans text-[11px] text-slate-500">{setup.scope_reasons[scope]}</span> : null}
          </li>
        ))}
      </ul>
      {setup.least_privilege_note ? <p className="mt-2 text-[11px] leading-5 text-slate-400">{setup.least_privilege_note}</p> : null}
      {setup.limitations ? <p className="mt-2 text-[11px] leading-5 text-amber-200">{setup.limitations}</p> : null}
    </div>
  );
}

function GoogleConnectForm({
  connection,
  busy,
  onSave,
}: {
  connection: DriveConnectionView | null;
  busy: boolean;
  onSave: (payload: { admin_email: string; customer_id?: string; service_account_json?: string }) => Promise<void>;
}) {
  const [adminEmail, setAdminEmail] = useState(connection?.settings?.admin_email ?? "");
  const [customerId, setCustomerId] = useState(connection?.settings?.customer_id ?? "my_customer");
  const [keyJson, setKeyJson] = useState("");
  const problem = googleFormProblem({ adminEmail, serviceAccountJson: keyJson, hasStoredKey: Boolean(connection?.has_credentials) });
  return (
    <form
      className="min-w-0 space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (problem) return;
        void onSave({ admin_email: adminEmail.trim(), customer_id: customerId.trim() || "my_customer", ...(keyJson.trim() ? { service_account_json: keyJson.trim() } : {}) }).then(() => setKeyJson(""));
      }}
    >
      <h4 className="text-sm font-semibold text-slate-100">Connect Google Drive</h4>
      {connection?.settings?.service_account_client_id ? (
        <p className="text-[11px] text-slate-400">
          Domain-wide delegation client ID: <span className="font-mono text-slate-200">{connection.settings.service_account_client_id}</span> (
          {connection.settings.service_account_email})
        </p>
      ) : null}
      <label className={LABEL}>
        Admin email Hawk AI acts as
        <Input className="mt-1" type="email" autoComplete="off" value={adminEmail} onChange={(e) => setAdminEmail(e.target.value)} placeholder="admin@example.com" />
      </label>
      <label className={LABEL}>
        Customer ID
        <Input className="mt-1" value={customerId} onChange={(e) => setCustomerId(e.target.value)} placeholder="my_customer" />
      </label>
      <label className={LABEL}>
        Service account JSON key {connection?.has_credentials ? "(leave empty to keep the saved key)" : ""}
        <textarea
          className={cn(FIELD, "mt-1 h-32 font-mono text-[11px]")}
          value={keyJson}
          onChange={(e) => setKeyJson(e.target.value)}
          spellCheck={false}
          autoComplete="off"
          placeholder='{"type": "service_account", ...}'
        />
      </label>
      <p className="text-[11px] text-slate-500">The key is stored encrypted and is never shown again.</p>
      {problem ? <p className="text-xs text-amber-200">{problem}</p> : null}
      <Button type="submit" size="sm" disabled={busy || Boolean(problem)}>
        {busy ? "Saving…" : "Save"}
      </Button>
    </form>
  );
}

function ZohoConnectForm({
  connection,
  dataCentres,
  busy,
  onSave,
}: {
  connection: DriveConnectionView | null;
  dataCentres?: Array<{ code: string; label: string }>;
  busy: boolean;
  onSave: (payload: { data_centre: string; client_id?: string; client_secret?: string; grant_code?: string; team_id?: string }) => Promise<void>;
}) {
  const [dataCentre, setDataCentre] = useState(connection?.settings?.data_centre ?? "us");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [grantCode, setGrantCode] = useState("");
  const [teamId, setTeamId] = useState(connection?.settings?.team_id ?? "");
  const connected = Boolean(connection?.connected);
  const problem = zohoFormProblem({ dataCentre, clientId, clientSecret, grantCode, connected });
  return (
    <form
      className="min-w-0 space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (problem) return;
        void onSave({
          data_centre: dataCentre,
          team_id: teamId.trim(),
          ...(clientId.trim() ? { client_id: clientId.trim() } : {}),
          ...(clientSecret.trim() ? { client_secret: clientSecret.trim() } : {}),
          ...(grantCode.trim() ? { grant_code: grantCode.trim() } : {}),
        }).then(() => {
          setClientSecret("");
          setGrantCode("");
        });
      }}
    >
      <h4 className="text-sm font-semibold text-slate-100">Connect Zoho WorkDrive</h4>
      <label className={LABEL}>
        Data centre of your Zoho account
        <select className={cn(FIELD, "mt-1")} value={dataCentre} onChange={(e) => setDataCentre(e.target.value)}>
          {(dataCentres ?? ZOHO_DATA_CENTRES).map((dc) => (
            <option key={dc.code} value={dc.code}>
              {dc.label}
            </option>
          ))}
        </select>
      </label>
      <label className={LABEL}>
        Self Client ID {connected && connection?.settings?.client_id_hint ? `(saved ${connection.settings.client_id_hint}; leave empty to keep)` : ""}
        <Input className="mt-1" autoComplete="off" value={clientId} onChange={(e) => setClientId(e.target.value)} placeholder="1000.XXXXXXXX" />
      </label>
      <label className={LABEL}>
        Self Client secret {connected ? "(leave empty to keep)" : ""}
        <Input className="mt-1" type="password" autoComplete="new-password" value={clientSecret} onChange={(e) => setClientSecret(e.target.value)} />
      </label>
      <label className={LABEL}>
        Generated code {connected ? "(only to re-authorise)" : "(valid for up to 10 minutes)"}
        <Input className="mt-1" type="password" autoComplete="off" value={grantCode} onChange={(e) => setGrantCode(e.target.value)} />
      </label>
      <label className={LABEL}>
        WorkDrive team ID (optional)
        <Input className="mt-1" value={teamId} onChange={(e) => setTeamId(e.target.value)} />
      </label>
      <p className="text-[11px] text-slate-500">Hawk AI keeps only the refresh token and secret, encrypted; they are never shown again.</p>
      {problem ? <p className="text-xs text-amber-200">{problem}</p> : null}
      <Button type="submit" size="sm" disabled={busy || Boolean(problem)}>
        {busy ? "Saving…" : "Save"}
      </Button>
    </form>
  );
}

function ZohoInventory({ connection, grants }: { connection: DriveConnectionView | null; grants: GrantList | null }) {
  const inventory = (connection?.inventory ?? {}) as {
    members?: { total?: number };
    team_folder_count?: number;
    external_links?: number;
    team_folders?: Array<{ id: string; name: string; members: number | null; external_links: number }>;
    connected_as?: string;
  };
  const review = grants?.manual_review;
  return (
    <div className="mt-4 grid gap-4 lg:grid-cols-2">
      <div className="min-w-0 rounded-lg border border-[#273045] p-3">
        <h4 className="text-sm font-semibold text-slate-100">What Zoho's API shows</h4>
        <dl className="mt-2 grid grid-cols-3 gap-2 text-center text-xs">
          <div>
            <dt className="text-slate-500">Team members</dt>
            <dd className="font-mono text-lg text-slate-100">{inventory.members?.total ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Team folders</dt>
            <dd className="font-mono text-lg text-slate-100">{inventory.team_folder_count ?? "—"}</dd>
          </div>
          <div>
            <dt className="text-slate-500">External links</dt>
            <dd className="font-mono text-lg text-slate-100">{inventory.external_links ?? "—"}</dd>
          </div>
        </dl>
        {inventory.team_folders?.length ? (
          <ul className="mt-3 text-xs">
            {inventory.team_folders.slice(0, 50).map((folder) => (
              <li key={folder.id} className="flex flex-wrap justify-between gap-2 border-b border-[#273045] py-1 text-slate-300 last:border-b-0">
                <span className="min-w-0 break-words">{folder.name}</span>
                <span className="text-slate-500">
                  {folder.members ?? "?"} members · {folder.external_links} links
                </span>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
      {review ? (
        <div className="min-w-0 rounded-lg border border-amber-300/30 bg-amber-950/30 p-3">
          <h4 className="flex items-center gap-2 text-sm font-semibold text-amber-200">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" /> Zoho does not expose app grants via API — manual review checklist
          </h4>
          <p className="mt-2 text-xs leading-5 text-amber-100/80">{review.why}</p>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs leading-5 text-amber-100/80">
            {review.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </div>
      ) : null}
    </div>
  );
}

function GrantTable({ slug, grants, onRevoke }: { slug: DriveProviderSlug; grants: GrantList | null; onRevoke: (grant: AgentAccessGrantView) => void }) {
  const items = grants?.items ?? [];
  const canRevoke = DRIVE_PROVIDERS[slug].canRevoke;
  const title = slug === "google-drive" ? "Apps with Drive access" : "External share links";
  if (!grants) return null;
  if (!items.length) {
    return <p className="mt-4 text-xs text-slate-400">{title}: nothing found yet. Run Sync now after the connection test passes.</p>;
  }
  return (
    <div className="mt-4 min-w-0">
      <h4 className="text-sm font-semibold text-slate-100">
        {title} ({items.length})
      </h4>
      <ul className="mt-2 rounded-lg border border-[#273045]" aria-label={title}>
        {items.map((grant) => (
          <li key={grant.id} className="flex flex-col gap-2 border-b border-[#273045] p-3 last:border-b-0 md:flex-row md:items-center md:justify-between">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                {grant.is_ai ? <Bot className="h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" /> : null}
                <span className="break-words text-sm font-semibold text-slate-100">{grant.principal_name}</span>
              </div>
              <div className="mt-1 flex flex-wrap gap-1">
                <Chip className={riskTone(grant.risk_level)}>{riskLabel(grant.risk_level, grant.risk_score)}</Chip>
                <Chip className={grant.is_ai ? AI_TONE : NEUTRAL_TONE}>{grantPrincipalLabel(grant)}</Chip>
                <Chip className={NEUTRAL_TONE}>{breadthLabel(grant.scope_breadth)}</Chip>
                {grant.user_count > 0 && grant.principal_type !== "external_share_link" ? (
                  <Chip className={NEUTRAL_TONE}>
                    {grant.user_count} user{grant.user_count === 1 ? "" : "s"}
                  </Chip>
                ) : null}
              </div>
              <p className="mt-1 break-words text-[11px] text-slate-500">
                {grant.risk_reasons.map((reason) => reason.label).join(" · ")}
              </p>
              <p className="mt-1 break-all font-mono text-[10px] text-slate-500">
                {grant.principal_type === "external_share_link"
                  ? String(grant.details.team_folder && (grant.details.team_folder as { name?: string }).name ? `Team folder: ${(grant.details.team_folder as { name?: string }).name}` : "")
                  : `${grant.principal_id} · ${grant.scopes.map(scopeLabel).join(", ")} · last used ${grant.details.activity_known === false ? "unknown (no token reports)" : formatWhen(grant.last_used_at)}`}
              </p>
            </div>
            {canRevoke ? (
              <Button size="sm" variant="outline" className="shrink-0" onClick={() => onRevoke(grant)}>
                Revoke…
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function RevokePanel({ grant, onClose, onDone }: { grant: AgentAccessGrantView; onClose: () => void; onDone: () => Promise<void> }) {
  const [mode, setMode] = useState<"all" | "some">("all");
  const [picked, setPicked] = useState<string[]>([]);
  const [preview, setPreview] = useState<RevokeResult | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [busy, setBusy] = useState(false);
  const [block, setBlock] = useState<BlockSteps | null>(null);
  const userIds = mode === "all" ? null : picked;

  const doPreview = async () => {
    setBusy(true);
    try {
      setPreview(await driveAgentAccessApi.previewRevoke(grant.id, previewPayload(userIds)));
      setConfirmText("");
    } catch (error) {
      toast.error(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  const doRevoke = async () => {
    if (!preview || !canExecuteRevoke(confirmText)) return;
    if (previewExpired(preview.expires_at)) {
      toast.error("This preview has expired (15 minutes): preview again.");
      setPreview(null);
      return;
    }
    setBusy(true);
    try {
      const result = await driveAgentAccessApi.executeRevoke(grant.id, executePayload(preview.preview_id, confirmText));
      const failed = (result.results ?? []).some((r) => r.outcome === "failed");
      toast[failed ? "error" : "success"](revokeSummary(result));
      await onDone();
    } catch (error) {
      toast.error(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div role="dialog" aria-label={`Revoke ${grant.principal_name}`} className="mt-4 rounded-lg border border-rose-300/30 bg-rose-950/20 p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h4 className="text-sm font-semibold text-rose-200">Revoke {grant.principal_name}</h4>
        <Button size="sm" variant="outline" onClick={onClose}>
          Close
        </Button>
      </div>
      <fieldset className="mt-2 space-y-1 text-xs text-slate-300">
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "all"} onChange={() => { setMode("all"); setPreview(null); }} /> All {grant.user_count} users
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "some"} onChange={() => { setMode("some"); setPreview(null); }} /> Selected users
        </label>
      </fieldset>
      {mode === "some" ? (
        <ul className="mt-2 max-h-48 space-y-1 overflow-y-auto text-xs text-slate-300">
          {grant.consented_by.map((user) => (
            <li key={user.user_id}>
              <label className="flex items-center gap-2 break-all">
                <input
                  type="checkbox"
                  checked={picked.includes(String(user.user_id))}
                  onChange={(e) => {
                    setPreview(null);
                    setPicked((prev) => (e.target.checked ? [...prev, String(user.user_id)] : prev.filter((id) => id !== user.user_id)));
                  }}
                />
                {user.email || user.user_id}
              </label>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={busy || (mode === "some" && !picked.length)} onClick={() => void doPreview()}>
          Preview (dry run)
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            driveAgentAccessApi.blockSteps(grant.id).then(setBlock).catch((error) => toast.error(errorText(error)));
          }}
        >
          How to block this app
        </Button>
      </div>
      {preview ? (
        <div className="mt-3 space-y-2 text-xs text-slate-300">
          <p>{revokeSummary(preview)}</p>
          <p className="text-slate-500">Valid until {formatWhen(preview.expires_at)}, for one use.</p>
          <ul className="list-disc pl-5 text-slate-400">
            {(preview.notes ?? []).map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
          <label className={LABEL}>
            Type {REVOKE_CONFIRM_TEXT} to confirm
            <Input className="mt-1 max-w-xs" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoComplete="off" />
          </label>
          <Button size="sm" disabled={busy || !canExecuteRevoke(confirmText) || !preview.targets.length} onClick={() => void doRevoke()}>
            {busy ? "Revoking…" : `Revoke ${preview.targets.length} token${preview.targets.length === 1 ? "" : "s"}`}
          </Button>
        </div>
      ) : null}
      {block ? (
        <div className="mt-3 text-xs text-slate-300">
          <p className="text-amber-200">{block.why}</p>
          <ol className="mt-2 list-decimal space-y-1 pl-5">
            {block.steps.map((step) => (
              <li key={step} className="break-words">
                {step}
              </li>
            ))}
          </ol>
        </div>
      ) : null}
    </div>
  );
}
