"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { SimpleTable } from "@/components/simple-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  PROVIDER_KIND_LABELS,
  SCOPE_LABELS,
  connectionTestSummary,
  credentialLabel,
  emptyEndpointInput,
  endpointInputFrom,
  expiryFromDays,
  keyActorLabel,
  keyStateLabel,
  providerNeeds,
  type AppKey,
  type AppKeyScope,
  DEFAULT_APP_KEY_SCOPES,
  type ConnectionTestResult,
  type ModelEndpoint,
  type ModelEndpointInput,
  type ProviderKind,
} from "@/lib/ai-system-connectivity";
import {
  DEFAULT_FOLDER,
  INSTALLER_OS_LABELS,
  InstallerRefused,
  MCP_CLIENT_LABELS,
  MIN_NODE_MAJOR,
  attestationNote,
  buildInstaller,
  connectionRefusal,
  gatewayOf,
  runInstructions,
  type InstallerFile,
  type InstallerOs,
  type McpClient,
  type McpConnection,
  type McpConnectionList,
  type McpToolFingerprint,
} from "@/lib/mcp-connect-installer";
import { askConfirm } from "@/components/confirm-dialog";

const PROVIDER_KINDS = Object.keys(PROVIDER_KIND_LABELS) as ProviderKind[];
const ALL_SCOPES = Object.keys(SCOPE_LABELS) as AppKeyScope[];
const FIELD = "grid gap-1 text-sm text-slate-300";
const SELECT =
  "h-10 w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-3 text-sm text-slate-100 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-brand-400";

function message(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

/**
 * Governance → an AI system's "Model endpoint" (where the gateway sends its model calls: a hosted provider or a model
 * the organisation runs) and "Application keys" (how an app calls the gateway as this system). Owners and admins.
 */
export function AISystemConnectivityPanel({ aiSystemId, aiSystemName }: { aiSystemId: string; aiSystemName: string }) {
  return (
    <div className="space-y-6" data-ui="ai-system-connectivity">
      <ModelEndpointSection aiSystemId={aiSystemId} aiSystemName={aiSystemName} />
      <AppKeysSection aiSystemId={aiSystemId} aiSystemName={aiSystemName} />
      <McpConnectSection aiSystemId={aiSystemId} aiSystemName={aiSystemName} />
    </div>
  );
}

function downloadText(file: InstallerFile) {
  const blob = new Blob([file.text], { type: file.mimeType });
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: file.fileName });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function formatWhen(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

/**
 * "Connect an MCP client": one button makes everything Claude Desktop or Cursor needs to use this AI system through
 * Hawk AI's MCP proxy (POST /ai-systems/{id}/mcp-connections), and one downloaded file sets that computer up
 * (src/lib/mcp-connect-installer.ts). The keys are shown once, here and in that file only.
 */
function McpConnectSection({ aiSystemId, aiSystemName }: { aiSystemId: string; aiSystemName: string }) {
  const [list, setList] = useState<McpConnectionList | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [clients, setClients] = useState<McpClient[]>(["claude-desktop", "cursor"]);
  const [os, setOs] = useState<InstallerOs>("macos");
  const [folder, setFolder] = useState("");
  const [access, setAccess] = useState<"read" | "read_write">("read");
  const [tokenDays, setTokenDays] = useState("90");
  const [attestationMinutes, setAttestationMinutes] = useState("");
  const [selfSigned, setSelfSigned] = useState(false);
  const [waiting, setWaiting] = useState<{ approvalRequestId: string; agentId: string; message: string } | null>(null);
  const [made, setMade] = useState<McpConnection | null>(null);
  const [madeFor, setMadeFor] = useState<{ os: InstallerOs; clients: McpClient[]; folder: string; selfSigned: boolean } | null>(null);
  const [copied, setCopied] = useState("");
  const [tools, setTools] = useState<McpToolFingerprint[]>([]);

  const load = useCallback(async () => {
    try {
      const response = await api.listMcpConnections(aiSystemId);
      setList(response);
      setLoadError("");
    } catch (error) {
      setLoadError(connectionRefusal(error).message || "Could not load the MCP client connections");
    }
    try {
      const response = await api.listMcpToolFingerprints();
      setTools(response.items.filter((item) => item.trust_status !== "approved" && item.trust_status !== "blocked"));
    } catch {
      setTools([]);
    }
  }, [aiSystemId]);

  useEffect(() => {
    setMade(null);
    setWaiting(null);
    void load();
  }, [load]);

  const limits = list?.limits;
  const attestationMax = limits?.attestation_minutes.max ?? 60;

  async function connect(finish?: { approvalRequestId: string; agentId: string }) {
    setBusy(true);
    try {
      const response = await api.createMcpConnection(aiSystemId, {
        name: name.trim(),
        access,
        clients,
        token_days: Number(tokenDays) || 90,
        ...(attestationMinutes.trim() ? { attestation_minutes: Number(attestationMinutes) } : {}),
        agent_id: finish?.agentId || null,
        approval_request_id: finish?.approvalRequestId || null,
      });
      setMade(response);
      setMadeFor({ os, clients: [...clients], folder, selfSigned });
      setWaiting(null);
      setCopied("");
      toast.success("Connection made. Download the installer and copy anything you need now: the keys are shown only once.");
      await load();
    } catch (error) {
      const refusal = connectionRefusal(error);
      if (refusal.code === "jit_approval_required" && refusal.approvalRequestId) {
        setWaiting({ approvalRequestId: refusal.approvalRequestId, agentId: refusal.agentId, message: refusal.message });
      }
      toast.error(refusal.message);
    } finally {
      setBusy(false);
    }
  }

  function download(target: InstallerOs) {
    if (!made || !madeFor) return;
    try {
      downloadText(buildInstaller({
        os: target,
        clients: madeFor.clients,
        directory: target === madeFor.os ? madeFor.folder : "",
        trustServerCertificate: madeFor.selfSigned,
        connection: made,
      }));
    } catch (error) {
      toast.error(error instanceof InstallerRefused ? error.message : "Could not make the installer");
    }
  }

  async function copy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(`${label} copied.`);
    } catch {
      setCopied("Could not copy: select the text and copy it.");
    }
  }

  async function renew(agentId: string) {
    setBusy(true);
    try {
      const response = await api.renewMcpConnection(aiSystemId, agentId, attestationMinutes.trim() ? { attestation_minutes: Number(attestationMinutes) } : {});
      toast.success(`Renewed: ${attestationNote(response.owner_attestation_expires_at)} Nothing changes on the computer.`);
      await load();
    } catch (error) {
      toast.error(connectionRefusal(error).message);
    } finally {
      setBusy(false);
    }
  }

  async function decide(tool: McpToolFingerprint, decision: "approve" | "block") {
    setBusy(true);
    try {
      await api.decideMcpToolFingerprint(tool.id, {
        decision,
        expected_manifest_hash: tool.manifest_hash,
        reason: `${decision === "approve" ? "Approved" : "Blocked"} from Connect an MCP client (${aiSystemName})`,
      });
      toast.success(`${tool.tool_name}: ${decision === "approve" ? "approved" : "blocked"}.`);
      await load();
    } catch (error) {
      toast.error(connectionRefusal(error).message);
    } finally {
      setBusy(false);
    }
  }

  const secrets = made
    ? [
        ["Application key", made.app_key],
        ["Capability token", made.capability_token],
        ["Agent ID", made.agent_id],
        ["AI system ID", made.ai_system_id],
        ["Server address", gatewayOf(made)],
      ]
    : [];

  return (
    <PageSection
      title={`Connect an MCP client · ${aiSystemName}`}
      description="Let Claude Desktop or Cursor on someone's computer use a files server through Hawk AI. Press Connect, download one file and run it on that computer: it installs Hawk AI's MCP proxy and sets the app up, with no files to edit. Hawk AI then decides every tool call, and secrets in results are hidden."
    >
      <div className="grid gap-4" data-ui="mcp-connect">
        {loadError ? <p className="text-sm text-red-300">{loadError}</p> : null}
        {list && !list.ai_system_active ? (
          <p className="text-sm text-amber-200">{aiSystemName} is not active yet: Hawk AI refuses its MCP sessions. Approve it and make it active first.</p>
        ) : null}
        {list?.jit_approval_required ? (
          <p className="text-sm text-slate-400">This is a high-risk AI system: an owner or administrator approves the connection&apos;s capability token under Approvals before it is made.</p>
        ) : null}

        <div className="grid gap-3 md:grid-cols-2">
          <label className={FIELD}>
            Name
            <Input aria-label="Connection name" value={name} placeholder="e.g. Ana's laptop" onChange={(event) => setName(event.target.value)} />
          </label>
          <label className={FIELD}>
            Computer
            <select aria-label="Computer's operating system" className={SELECT} value={os} onChange={(event) => setOs(event.target.value as InstallerOs)}>
              {(Object.keys(INSTALLER_OS_LABELS) as InstallerOs[]).map((value) => (
                <option key={value} value={value}>{INSTALLER_OS_LABELS[value]}</option>
              ))}
            </select>
          </label>
          <label className={FIELD}>
            Folder the files server may use
            <Input aria-label="Folder for the files server" value={folder} placeholder={DEFAULT_FOLDER[os]} onChange={(event) => setFolder(event.target.value)} />
            <span className="text-xs text-slate-500">On that computer. It is made if it is missing. Empty: {DEFAULT_FOLDER[os]}.</span>
          </label>
          <label className={FIELD}>
            What it may do with the files
            <select aria-label="File access" className={SELECT} value={access} onChange={(event) => setAccess(event.target.value as "read" | "read_write")}>
              <option value="read">Read files only</option>
              <option value="read_write">Read and change files (each change is still checked, and risky ones are blocked)</option>
            </select>
          </label>
          <label className={FIELD}>
            Keys last (days)
            <Input aria-label="Days the keys last" type="number" min={1} max={limits?.token_days.max ?? 365} value={tokenDays} onChange={(event) => setTokenDays(event.target.value)} />
            <span className="text-xs text-slate-500">The application key and the capability token expire together. Default 90 days, at most {limits?.token_days.max ?? 365}.</span>
          </label>
          <label className={FIELD}>
            Your owner attestation lasts (minutes)
            <Input
              aria-label="Owner attestation minutes"
              type="number"
              min={1}
              max={attestationMax}
              value={attestationMinutes}
              placeholder={String(limits?.attestation_minutes.default ?? 60)}
              onChange={(event) => setAttestationMinutes(event.target.value)}
            />
            <span className="text-xs text-slate-500">
              You attest that you own this connection. Every tool call checks it. Hawk AI renews it automatically every hour while you are still an
              owner or administrator, the AI system is active and the keys are not revoked or expired; each renewal is in the audit log. If any of
              that stops, tool calls stop too. At most {attestationMax} minutes for the first one on this server.
            </span>
          </label>
        </div>
        <fieldset className="grid gap-1 text-sm text-slate-300">
          <legend className="mb-1">Set up</legend>
          {(Object.keys(MCP_CLIENT_LABELS) as McpClient[]).map((client) => (
            <label key={client} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={clients.includes(client)}
                onChange={(event) => setClients(event.target.checked ? [...clients, client] : clients.filter((item) => item !== client))}
              />
              {MCP_CLIENT_LABELS[client]} (where it is installed)
            </label>
          ))}
        </fieldset>
        <label className="flex items-start gap-2 text-sm text-slate-300">
          <input type="checkbox" className="mt-1" checked={selfSigned} onChange={(event) => setSelfSigned(event.target.checked)} />
          <span>
            This server uses a self-signed HTTPS certificate: trust it on that computer, for Hawk AI&apos;s MCP proxy only.
            {list?.server_certificate_self_signed ? " This server's certificate is self-signed." : " Leave this off when the certificate is from a trusted authority."}
          </span>
        </label>
        <div>
          <Button disabled={busy || !name.trim() || clients.length === 0} onClick={() => void connect()}>
            {busy ? "Working…" : "Connect"}
          </Button>
        </div>

        {waiting ? (
          <div className="grid gap-2 rounded-lg border border-indigo-500/40 bg-indigo-500/[0.08] p-3 text-sm text-slate-200">
            <p>{waiting.message}</p>
            <p className="text-xs text-slate-400">Approval request {waiting.approvalRequestId}</p>
            <div>
              <Button size="sm" disabled={busy} onClick={() => void connect({ approvalRequestId: waiting.approvalRequestId, agentId: waiting.agentId })}>
                It is approved: finish the connection
              </Button>
            </div>
          </div>
        ) : null}

        {made && madeFor ? (
          <div className="grid gap-3 rounded-lg border border-amber-500/40 bg-amber-500/[0.08] p-3" data-ui="mcp-connection-created">
            <p className="text-sm font-semibold text-amber-100">
              These keys are shown only once. Download the installer now; it holds them, so keep it private and delete it once it has run.
            </p>
            {made.proxy ? (
              <div className="grid gap-2">
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" onClick={() => download(madeFor.os)}>Download installer for {INSTALLER_OS_LABELS[madeFor.os]}</Button>
                  {(Object.keys(INSTALLER_OS_LABELS) as InstallerOs[]).filter((value) => value !== madeFor.os).map((value) => (
                    <Button key={value} size="sm" variant="outline" onClick={() => download(value)}>{INSTALLER_OS_LABELS[value]}</Button>
                  ))}
                </div>
                <ol className="list-decimal space-y-1 pl-5 text-xs text-slate-300">
                  {runInstructions(madeFor.os).map((step) => <li key={step}>{step}</li>)}
                  <li>It needs Node.js {MIN_NODE_MAJOR} or later on that computer, and checks the MCP proxy it downloads (SHA-256 {made.proxy.sha256.slice(0, 12)}…).</li>
                </ol>
                {madeFor.selfSigned ? (
                  <p className="text-xs text-amber-200">
                    The installer trusts this server&apos;s self-signed certificate ({made.server_certificate_pem ? "the one this server reported" : "the one it presents when the installer runs"}), for Hawk AI&apos;s MCP proxy only.
                  </p>
                ) : null}
              </div>
            ) : (
              <p className="text-sm text-amber-200">This server has no MCP proxy package, so no installer can be made. Use the values below with the Downloads page&apos;s configuration.</p>
            )}
            <div className="grid gap-2">
              {secrets.map(([label, value]) => (
                <div key={label} className="grid gap-1">
                  <span className="text-xs text-slate-400">{label}</span>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="min-w-0 flex-1 break-all rounded-md bg-black/40 px-2 py-1.5 font-mono text-xs text-slate-100" translate="no">{value}</code>
                    <Button size="sm" variant="outline" onClick={() => void copy(label, value)}>Copy</Button>
                  </div>
                </div>
              ))}
              {copied ? <span className="text-xs text-slate-400">{copied}</span> : null}
            </div>
            <p className="text-xs text-slate-400">
              The keys expire {formatWhen(made.token_expires_at)}. {attestationNote(made.owner_attestation_expires_at)} The first time the app lists the
              files server&apos;s tools, approve them below.
            </p>
            <div>
              <Button size="sm" variant="outline" onClick={() => setMade(null)}>Done</Button>
            </div>
          </div>
        ) : null}

        <SimpleTable
          columns={["Connection", "Files", "Owner attestation", "Keys expire", "Keys", "Actions"]}
          rows={(list?.items ?? []).map((item) => [
            item.name,
            item.access === "read_write" ? "Read and change" : "Read only",
            attestationNote(item.owner_attestation_expires_at),
            formatWhen(item.token_expires_at),
            item.app_key_prefixes.length ? item.app_key_prefixes.map((prefix) => `${prefix}…`).join(", ") : "None live",
            <Button key={`renew-${item.agent_id}`} size="sm" variant="outline" disabled={busy || !item.live_tokens} onClick={() => void renew(item.agent_id)}>
              Renew
            </Button>,
          ])}
          emptyLabel="No MCP clients connected to this AI system."
        />

        {tools.length ? (
          <div className="grid gap-2">
            <p className="text-sm text-slate-300">Tool descriptions waiting for you. Hawk AI refuses a tool until a person approves what it says it does.</p>
            <SimpleTable
              columns={["Server", "Tool", "Status", "Risks", "Actions"]}
              rows={tools.map((tool) => [
                tool.mcp_server_id,
                <code key={`tool-${tool.id}`} className="font-mono text-xs" translate="no">{tool.tool_name}</code>,
                tool.trust_status === "changed" ? "Changed since approved" : "New",
                tool.risk_factors.length ? tool.risk_factors.join(", ") : "None found",
                <div key={`decide-${tool.id}`} className="flex gap-2">
                  <Button size="sm" disabled={busy} onClick={() => void decide(tool, "approve")}>Approve</Button>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void decide(tool, "block")}>Block</Button>
                </div>,
              ])}
              emptyLabel=""
            />
          </div>
        ) : null}
        <p className="text-xs text-slate-500">
          To disconnect a computer, revoke its key under Application keys. Making, renewing and approving are recorded in the audit log; the keys are
          stored only as hashes.
        </p>
      </div>
    </PageSection>
  );
}

function ModelEndpointSection({ aiSystemId, aiSystemName }: { aiSystemId: string; aiSystemName: string }) {
  const [endpoint, setEndpoint] = useState<ModelEndpoint | null>(null);
  const [form, setForm] = useState<ModelEndpointInput>(emptyEndpointInput());
  const [credential, setCredential] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [lastTest, setLastTest] = useState<ConnectionTestResult | null>(null);

  const load = useCallback(async () => {
    try {
      const response = await api.getModelEndpoint(aiSystemId);
      setEndpoint(response.endpoint);
      setForm(response.endpoint ? endpointInputFrom(response.endpoint) : emptyEndpointInput());
      setLoadError("");
    } catch (error) {
      setLoadError(message(error, "Could not load the model endpoint"));
    } finally {
      setLoaded(true);
    }
  }, [aiSystemId]);

  useEffect(() => {
    setLastTest(null);
    setCredential("");
    void load();
  }, [load]);

  const needs = providerNeeds(form.provider_kind);

  async function save() {
    setBusy(true);
    try {
      const saved = await api.saveModelEndpoint(aiSystemId, { ...form, ...(credential.trim() ? { credential } : {}) });
      setEndpoint(saved);
      setForm(endpointInputFrom(saved));
      setCredential("");
      setLastTest(null);
      toast.success(`Model endpoint saved for ${aiSystemName}. Gateway calls for this system now go to ${saved.model_name}.`);
    } catch (error) {
      toast.error(message(error, "Could not save the model endpoint"));
    } finally {
      setBusy(false);
    }
  }

  async function test() {
    setBusy(true);
    try {
      const result = await api.testModelEndpoint(aiSystemId);
      setLastTest(result);
      if (result.ok) toast.success(connectionTestSummary(result));
      else toast.error(connectionTestSummary(result));
      await load();
    } catch (error) {
      toast.error(message(error, "Could not test the model endpoint"));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!(await askConfirm(`Remove ${aiSystemName}'s model endpoint? Its gateway calls go back to the global provider settings.`))) return;
    setBusy(true);
    try {
      await api.deleteModelEndpoint(aiSystemId);
      setEndpoint(null);
      setForm(emptyEndpointInput());
      setLastTest(null);
      toast.success("Model endpoint removed: the global provider settings apply again.");
    } catch (error) {
      toast.error(message(error, "Could not remove the model endpoint"));
    } finally {
      setBusy(false);
    }
  }

  const testSummary = lastTest ?? (endpoint?.last_test_at ? { ok: Boolean(endpoint.last_test_ok), latency_ms: endpoint.last_test_summary.latency_ms ?? 0, model_reported: endpoint.last_test_summary.model_reported ?? "", error: endpoint.last_test_summary.error ?? null } : null);

  return (
    <PageSection
      title={`Model endpoint · ${aiSystemName}`}
      description="Where the gateway sends this AI system's model calls: a hosted provider with its own key, or a model you run behind an OpenAI-compatible server (vLLM, Ollama, TGI, LM Studio, a fine-tuned model). Without one, the gateway's global provider settings apply. The gateway's checks apply to these calls as to all others."
    >
      {!loaded ? <p className="text-sm text-slate-400">Loading…</p> : null}
      {loadError ? <p className="text-sm text-red-300">{loadError}</p> : null}
      {loaded && !loadError ? (
        <div className="grid gap-4">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            {endpoint
              ? endpoint.enabled
                ? <Badge className="border-emerald-500/40 bg-emerald-500/10 text-emerald-200">In use</Badge>
                : <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-200">Turned off: calls are refused</Badge>
              : <Badge className="border-slate-500/40 bg-slate-500/10 text-slate-300">Not set: global provider settings</Badge>}
            {endpoint ? <span className="text-slate-400">{credentialLabel(endpoint)} · {connectionTestSummary(testSummary)}</span> : null}
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <label className={FIELD}>
              Provider
              <select
                aria-label="Model provider"
                className={SELECT}
                value={form.provider_kind}
                onChange={(event) => setForm({ ...form, provider_kind: event.target.value as ProviderKind })}
              >
                {PROVIDER_KINDS.map((kind) => (
                  <option key={kind} value={kind}>{PROVIDER_KIND_LABELS[kind]}</option>
                ))}
              </select>
              <span className="text-xs text-slate-500">Amazon Bedrock is not supported yet.</span>
            </label>
            <label className={FIELD}>
              Base URL {needs.baseUrl === "optional" ? <span className="text-xs text-slate-500">(optional: the provider&apos;s own)</span> : null}
              <Input
                aria-label="Model base URL"
                value={form.base_url}
                placeholder={form.provider_kind === "azure_openai" ? "https://<resource>.openai.azure.com" : form.provider_kind === "openai_compatible" ? "http://10.0.0.5:8000/v1" : ""}
                onChange={(event) => setForm({ ...form, base_url: event.target.value })}
              />
              <span className="text-xs text-slate-500">http or https. Private network addresses are allowed; cloud metadata addresses are refused.</span>
            </label>
            <label className={FIELD}>
              Model
              <Input aria-label="Model name" value={form.model_name} onChange={(event) => setForm({ ...form, model_name: event.target.value })} />
            </label>
            <label className={FIELD}>
              Model version label <span className="text-xs text-slate-500">(recorded with each call)</span>
              <Input aria-label="Model version label" value={form.model_version_label} placeholder="e.g. ft-2026-11" onChange={(event) => setForm({ ...form, model_version_label: event.target.value })} />
            </label>
            {needs.azure ? (
              <>
                <label className={FIELD}>
                  Azure deployment
                  <Input aria-label="Azure deployment" value={form.azure_deployment} onChange={(event) => setForm({ ...form, azure_deployment: event.target.value })} />
                </label>
                <label className={FIELD}>
                  Azure API version
                  <Input aria-label="Azure API version" value={form.azure_api_version} placeholder="2024-10-21" onChange={(event) => setForm({ ...form, azure_api_version: event.target.value })} />
                </label>
              </>
            ) : null}
            <label className={FIELD}>
              Credential {needs.credential === "optional" ? <span className="text-xs text-slate-500">(optional for self-hosted servers)</span> : null}
              <Input
                aria-label="Model credential"
                type="password"
                autoComplete="off"
                value={credential}
                placeholder={endpoint?.has_credential ? `${credentialLabel(endpoint)}: leave empty to keep it` : "API key"}
                onChange={(event) => setCredential(event.target.value)}
              />
              <span className="text-xs text-slate-500">Stored encrypted. It is never shown again, only its last four characters.</span>
            </label>
            <label className={FIELD}>
              Timeout (seconds)
              <Input
                aria-label="Model timeout"
                type="number"
                min={1}
                max={600}
                value={form.timeout_secs}
                onChange={(event) => setForm({ ...form, timeout_secs: Number(event.target.value) || 30 })}
              />
            </label>
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} />
            Use this endpoint (turned off, this system&apos;s gateway calls are refused rather than sent elsewhere)
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={form.allow_plain_http} onChange={(event) => setForm({ ...form, allow_plain_http: event.target.checked })} />
            Allow plain http (a self-hosted model without TLS on a private network; a policy that requires TLS still refuses it)
          </label>
          <div className="flex flex-wrap gap-2">
            <Button disabled={busy || !form.model_name.trim()} onClick={() => void save()}>
              {busy ? "Working…" : endpoint ? "Save model endpoint" : "Set model endpoint"}
            </Button>
            <Button variant="outline" disabled={busy || !endpoint} onClick={() => void test()}>
              Test connection
            </Button>
            <Button variant="outline" disabled={busy || !endpoint} onClick={() => void remove()}>
              Remove
            </Button>
          </div>
          <p className="text-xs text-slate-500">
            Test connection sends one tiny request (&quot;ping&quot;) and reports the time, the model that answered and any error. Changes
            and tests are recorded in the audit log.
          </p>
        </div>
      ) : null}
    </PageSection>
  );
}

function AppKeysSection({ aiSystemId, aiSystemName }: { aiSystemId: string; aiSystemName: string }) {
  const [keys, setKeys] = useState<AppKey[]>([]);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [policyVersionId, setPolicyVersionId] = useState("");
  const [expiresInDays, setExpiresInDays] = useState("");
  const [rateLimit, setRateLimit] = useState("120");
  const [scopes, setScopes] = useState<AppKeyScope[]>([...DEFAULT_APP_KEY_SCOPES]);
  const [created, setCreated] = useState<{ prefix: string; secret: string } | null>(null);
  const [copied, setCopied] = useState("");

  const load = useCallback(async () => {
    try {
      const response = await api.listAppKeys(aiSystemId);
      setKeys(response.items);
      setLoadError("");
    } catch (error) {
      setLoadError(message(error, "Could not load the application keys"));
    }
  }, [aiSystemId]);

  useEffect(() => {
    setCreated(null);
    void load();
  }, [load]);

  async function create() {
    setBusy(true);
    try {
      const response = await api.createAppKey(aiSystemId, {
        name: name.trim(),
        policy_version_id: policyVersionId.trim() || null,
        scopes,
        expires_at: expiryFromDays(expiresInDays),
        rate_limit_per_minute: Number(rateLimit) || null,
      });
      setCreated({ prefix: response.key.key_prefix, secret: response.secret });
      setCopied("");
      setName("");
      toast.success("Application key made. Copy it now: it is not shown again.");
      await load();
    } catch (error) {
      toast.error(message(error, "Could not make the application key"));
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.secret);
      setCopied("Copied.");
    } catch {
      setCopied("Could not copy: select the text and copy it.");
    }
  }

  async function revoke(key: AppKey) {
    if (!(await askConfirm(`Revoke "${key.name}" (${key.key_prefix}…)? Apps using it stop working at once.`))) return;
    setBusy(true);
    try {
      await api.revokeAppKey(aiSystemId, key.id);
      toast.success(`Revoked ${key.key_prefix}…`);
      await load();
    } catch (error) {
      toast.error(message(error, "Could not revoke the application key"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <PageSection
      title={`Application keys · ${aiSystemName}`}
      description="Keys an application uses to call the gateway as this AI system (Authorization: Bearer hk_app_… or the X-Hawk-App-Key header). A key reaches only the gateway's call routes, and its calls use this system and, when set, this policy version. Each key is its own service identity: its calls act as the key, not as the person who made it, and keep working if that person leaves. The identity cannot sign in and is not listed under People."
    >
      <div className="grid gap-4">
        {created ? (
          <div className="grid gap-2 rounded-lg border border-amber-500/40 bg-amber-500/[0.08] p-3" data-ui="app-key-created">
            <p className="text-sm font-semibold text-amber-100">Copy this key now: it is shown only once.</p>
            <code className="break-all rounded-md bg-black/40 px-2 py-1.5 font-mono text-xs text-slate-100" translate="no">{created.secret}</code>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => void copy()}>Copy key</Button>
              <Button size="sm" variant="outline" onClick={() => setCreated(null)}>Done</Button>
              {copied ? <span className="text-xs text-slate-400">{copied}</span> : null}
            </div>
          </div>
        ) : null}

        <div className="grid gap-3 md:grid-cols-2">
          <label className={FIELD}>
            Name
            <Input aria-label="Application key name" value={name} placeholder="e.g. claims-assistant production" onChange={(event) => setName(event.target.value)} />
          </label>
          <label className={FIELD}>
            Policy version <span className="text-xs text-slate-500">(optional: else each call names one)</span>
            <Input aria-label="Application key policy version" value={policyVersionId} onChange={(event) => setPolicyVersionId(event.target.value)} />
          </label>
          <label className={FIELD}>
            Expires after (days) <span className="text-xs text-slate-500">(empty: no expiry)</span>
            <Input aria-label="Application key expiry days" type="number" min={1} value={expiresInDays} onChange={(event) => setExpiresInDays(event.target.value)} />
          </label>
          <label className={FIELD}>
            Rate limit (calls per minute)
            <Input aria-label="Application key rate limit" type="number" min={1} max={6000} value={rateLimit} onChange={(event) => setRateLimit(event.target.value)} />
          </label>
        </div>
        <fieldset className="grid gap-1 text-sm text-slate-300">
          <legend className="mb-1">Scopes</legend>
          {ALL_SCOPES.map((scope) => (
            <label key={scope} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={scopes.includes(scope)}
                onChange={(event) => setScopes(event.target.checked ? [...scopes, scope] : scopes.filter((item) => item !== scope))}
              />
              {SCOPE_LABELS[scope]}
            </label>
          ))}
        </fieldset>
        <div>
          <Button disabled={busy || !name.trim() || scopes.length === 0} onClick={() => void create()}>
            Make application key
          </Button>
        </div>

        {loadError ? <p className="text-sm text-red-300">{loadError}</p> : null}
        <SimpleTable
          columns={["Name", "Key", "Acts as", "Scopes", "State", "Last used", "Actions"]}
          rows={keys.map((key) => [
            key.name,
            <code key={`prefix-${key.id}`} className="font-mono text-xs" translate="no">{key.key_prefix}…</code>,
            <code key={`actor-${key.id}`} className="font-mono text-xs" translate="no">{keyActorLabel(key)}</code>,
            key.scopes.join(", "),
            keyStateLabel(key),
            key.last_used_at ? new Date(key.last_used_at).toLocaleString() : "Never",
            key.state === "revoked" ? (
              "—"
            ) : (
              <Button key={`revoke-${key.id}`} size="sm" variant="outline" disabled={busy} onClick={() => void revoke(key)}>
                Revoke
              </Button>
            ),
          ])}
          emptyLabel="No application keys for this AI system."
        />
        <p className="text-xs text-slate-500">Keys are stored as hashes; making and revoking them is recorded in the audit log.</p>
      </div>
    </PageSection>
  );
}
