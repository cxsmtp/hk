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

const PROVIDER_KINDS = Object.keys(PROVIDER_KIND_LABELS) as ProviderKind[];
const ALL_SCOPES = Object.keys(SCOPE_LABELS) as AppKeyScope[];
const FIELD = "grid gap-1 text-sm text-slate-300";
const SELECT =
  "h-10 w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-3 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400";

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
    </div>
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
    if (!window.confirm(`Remove ${aiSystemName}'s model endpoint? Its gateway calls go back to the global provider settings.`)) return;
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
    if (!window.confirm(`Revoke "${key.name}" (${key.key_prefix}…)? Apps using it stop working at once.`)) return;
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
