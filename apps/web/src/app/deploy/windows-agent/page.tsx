"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { API_BASE_URL } from "@/lib/api-url";
import { downloadHref, formatBytes } from "@/lib/downloads";
import { resolvePresentationState } from "@/lib/presentation-state";
import type { AISystem } from "@/lib/types";
import {
  TOKEN_LIFETIMES,
  commandBlocks,
  minutesLeft,
  signedLabel,
  DEFAULT_TOKEN_MINUTES,
  TOKEN_LIFETIME_ADVICE,
  lifetimeWarning,
  tokenRequestBody,
  tokenRequestProblem,
  type CommandBlock,
  type MsiToken,
  type WindowsAgentInfo,
} from "@/lib/windows-agent";

const SELECT =
  "h-9 w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-2 text-sm text-slate-100 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-sky-400";

const TONES = {
  ok: "border-emerald-500/30 bg-emerald-500/10 text-emerald-200",
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-200",
  muted: "border-white/[0.08] bg-white/[0.03] text-slate-300",
};

/**
 * Deployments → Windows endpoint agent: the user-mode MSI (download, SHA-256, signed or not), a one-time enrolment
 * token for administrators (single-use, expires, audited, shown once), and the silent install / uninstall commands for
 * Intune, Configuration Manager and Group Policy. apps/api/app/services/endpoint_agent_downloads.py;
 * https://docs.cyquake.com/t/windows-endpoint-agent.
 */
export default function WindowsAgentPage() {
  const [info, setInfo] = useState<WindowsAgentInfo | null>(null);
  const [systems, setSystems] = useState<AISystem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [aiSystemId, setAiSystemId] = useState("");
  const [endpointId, setEndpointId] = useState("");
  const [minutes, setMinutes] = useState(DEFAULT_TOKEN_MINUTES);
  const [created, setCreated] = useState<MsiToken | null>(null);
  const [busy, setBusy] = useState(false);
  const [canManage, setCanManage] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setInfo(await api.windowsAgent());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The Windows agent package could not be read.");
    }
    try {
      const list = await api.listAISystems();
      const items = Array.isArray(list?.items) ? list.items : [];
      setSystems(items);
      setAiSystemId((current) => current || items[0]?.id || "");
    } catch {
      setSystems([]);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const problem = tokenRequestProblem({ aiSystemId, endpointId, minutes });

  async function makeToken() {
    if (problem) {
      toast.error(problem);
      return;
    }
    setBusy(true);
    try {
      setCreated(await api.createMsiEnrollmentToken(tokenRequestBody({ aiSystemId, endpointId, minutes })));
      setCanManage(true);
      toast.success("Enrolment token made: copy the command now, it is shown once");
    } catch (err) {
      const message = err instanceof Error ? err.message : "Could not make a token";
      if (/403|permission|not allowed/i.test(message)) setCanManage(false);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  const commands = created?.commands || info?.commands || null;
  const blocks = useMemo(() => (commands ? commandBlocks(commands) : []), [commands]);
  const msi = info?.files[0];
  const signed = info ? signedLabel(info) : null;
  const state = resolvePresentationState({ loading, hasData: Boolean(info), unavailable: Boolean(error) });

  return (
    <AppShell>
      <div className="space-y-6" data-ui="windows-agent">
        <PageHeader
          eyebrow="Deployments"
          title="Windows endpoint agent"
          description="Install the Hawk AI Endpoint Agent (user mode) silently on Windows with Intune, Configuration Manager or Group Policy. Each install enrols the device with its TPM-bound key using a one-time token."
          actions={
            <>
              <Button variant="outline" asChild>
                <Link href="/downloads">Downloads</Link>
              </Button>
              <Button variant="outline" asChild>
                <a href="https://docs.cyquake.com/t/windows-endpoint-agent" target="_blank" rel="noopener noreferrer">Knowledge Center</a>
              </Button>
            </>
          }
        />

        <OperationalState state={state} onRetry={() => void load()} description={error || undefined} />

        {info ? (
          <PageSection title="1. The MSI" description={info.description}>
            <div className="space-y-3">
              {signed ? (
                <p className={`rounded-md border p-3 text-sm ${TONES[signed.tone]}`} data-ui="windows-agent-signed">{signed.text}</p>
              ) : null}
              {info.evaluationOnly ? (
                <p className={`rounded-md border p-3 text-sm ${TONES.warn}`} data-ui="windows-agent-evaluation-only">
                  Evaluation only: an unsigned MSI from a server reached over plain HTTP. Use the signed release and an https:// server for production.
                </p>
              ) : null}
              {!info.available ? (
                <p className="text-sm text-slate-400" data-ui="windows-agent-unavailable">{info.message}</p>
              ) : msi ? (
                <div className="space-y-2">
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                    <dt className="text-slate-400">Version</dt>
                    <dd>{info.version || "—"}</dd>
                    <dt className="text-slate-400">SHA-256</dt>
                    <dd className="break-all font-mono text-xs leading-5" data-ui="windows-agent-sha256">{msi.sha256}</dd>
                    {info.productCode ? (
                      <>
                        <dt className="text-slate-400">Product code</dt>
                        <dd className="font-mono text-xs leading-5">{info.productCode}</dd>
                      </>
                    ) : null}
                  </dl>
                  <Button asChild>
                    <a href={msi.path ? downloadHref(API_BASE_URL, msi.path) : msi.url} download={msi.name} data-ui="windows-agent-download">
                      {msi.label}
                      {msi.size ? <span className="ml-2 text-xs opacity-75">{formatBytes(msi.size)}</span> : null}
                    </a>
                  </Button>
                </div>
              ) : null}
              <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
                {info.notes.map((note) => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            </div>
          </PageSection>
        ) : null}

        <PageSection
          title="2. Enrolment token"
          description="Single-use: one token enrols one device, then stops working. It expires on its own, it is shown once, and making one is recorded in the audit log."
        >
          {canManage ? (
            <div className="space-y-4">
              <div className="grid gap-3 md:grid-cols-[2fr_2fr_1fr_auto] md:items-end">
                <label className="space-y-1 text-xs font-medium text-slate-400">
                  AI system the endpoint reports to
                  <select className={SELECT} value={aiSystemId} onChange={(event) => setAiSystemId(event.target.value)} data-ui="windows-agent-ai-system">
                    {systems.length === 0 ? <option value="">Register an AI system first</option> : null}
                    {systems.map((system) => (
                      <option key={system.id} value={system.id}>{system.name}</option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1 text-xs font-medium text-slate-400">
                  Device name (optional: pins the token to one computer)
                  <Input value={endpointId} onChange={(event) => setEndpointId(event.target.value)} maxLength={128} placeholder="FINANCE-LAPTOP-12" data-ui="windows-agent-endpoint" />
                </label>
                <label className="space-y-1 text-xs font-medium text-slate-400">
                  Valid for
                  <select className={SELECT} value={minutes} onChange={(event) => setMinutes(Number(event.target.value))} data-ui="windows-agent-lifetime">
                    {TOKEN_LIFETIMES.map((option) => (
                      <option key={option.minutes} value={option.minutes}>{option.label}</option>
                    ))}
                  </select>
                </label>
                <Button onClick={() => void makeToken()} disabled={busy || Boolean(problem)} data-ui="windows-agent-make-token">
                  {busy ? "Making…" : "Make token"}
                </Button>
              </div>
              <p className="text-xs text-slate-400" data-ui="windows-agent-lifetime-advice">{TOKEN_LIFETIME_ADVICE}</p>
              {lifetimeWarning(minutes) ? (
                <p className={`rounded-md border p-2 text-xs ${TONES.warn}`} data-ui="windows-agent-lifetime-warning">{lifetimeWarning(minutes)}</p>
              ) : null}
              {created ? (
                <div className="space-y-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm" data-ui="windows-agent-token">
                  <p className="font-medium text-emerald-200">
                    Shown once. Valid for {minutesLeft(created.expires_at)} more minutes, for one device
                    {created.endpoint_id ? ` (${created.endpoint_id})` : ""}, reporting to {created.ai_system_name}. The commands below carry it.
                  </p>
                  <Copyable text={created.token} label="Copy token" />
                </div>
              ) : null}
            </div>
          ) : (
            <p className="text-sm text-slate-400">Only administrators who manage deployments can make enrolment tokens.</p>
          )}
        </PageSection>

        {blocks.length ? (
          <PageSection
            title="3. Install and uninstall"
            description={created ? "With your new token." : "With a placeholder: make a token above to fill it in."}
          >
            <div className="space-y-5">
              {blocks.map((block) => (
                <Commands key={block.id} block={block} />
              ))}
              <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
                {commands?.notes.map((note) => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            </div>
          </PageSection>
        ) : null}
      </div>
    </AppShell>
  );
}

function Commands({ block }: { block: CommandBlock }) {
  return (
    <section className="space-y-2" data-ui={`windows-agent-commands-${block.id}`}>
      <h3 className="text-sm font-semibold text-white">{block.title}</h3>
      {block.steps.length ? (
        <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-300">
          {block.steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      ) : null}
      <p className="text-xs text-slate-400">Install</p>
      <Copyable text={block.install} label="Copy" />
      <p className="text-xs text-slate-400">Uninstall</p>
      <Copyable text={block.uninstall} label="Copy" />
    </section>
  );
}

function Copyable({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    void navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }).catch(() => toast.error("Copy failed: select the text and copy it"));
  }
  return (
    <div className="flex items-start gap-2">
      <pre className="max-h-40 flex-1 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-white/[0.08] bg-[#07090d] p-2 text-xs leading-5 text-slate-200">
        <code>{text}</code>
      </pre>
      <Button type="button" size="sm" variant="outline" onClick={copy}>
        {copied ? "Copied" : label}
      </Button>
    </div>
  );
}
