"use client";

import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { SimpleTable } from "@/components/simple-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { AppProtectionPanel } from "@/components/shadow-ai/app-protection-panel";
import { api } from "@/lib/api";
import {
  ACCOUNT_APPS,
  classificationReasonLabel,
  detectionMethodLabel,
  parseList,
  type AccountClassification,
  type AccountObservationList,
  type AccountPolicyResponse,
  type PersonalAccountAction,
} from "@/lib/account-identity";

function formatDate(value?: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : date.toLocaleString();
}

function classificationBadge(value: AccountClassification) {
  const tone = value === "corporate"
    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
    : value === "personal"
      ? "border-red-500/40 bg-red-500/10 text-red-200"
      : "border-slate-500/40 bg-slate-500/10 text-slate-300";
  return <Badge className={tone}>{value === "corporate" ? "Corporate" : value === "personal" ? "Personal" : "Unknown"}</Badge>;
}

type FormState = {
  detectionEnabled: boolean;
  corporateDomains: string;
  workspaceIds: Record<string, string>;
  actions: Record<string, PersonalAccountAction>;
  hints: Record<string, string>;
  unknownAction: "allow" | "warn";
  msTenants: string;
  msTenantId: string;
  msTrv2PolicyId: string;
  msBlockConsumer: boolean;
  googleDomains: string;
  googleAllowConsumer: boolean;
};

function formFromPolicy(data: AccountPolicyResponse): FormState {
  const policy = data.policy;
  const network = policy.network_enforcement || {};
  return {
    detectionEnabled: policy.detection_enabled,
    corporateDomains: (policy.corporate_domains || []).join(", "),
    workspaceIds: Object.fromEntries(ACCOUNT_APPS.map((app) => [app.id, (policy.allowed_workspace_ids?.[app.id] || []).join(", ")])),
    actions: Object.fromEntries(ACCOUNT_APPS.map((app) => [app.id, policy.personal_account_actions?.[app.id] || "allow"])),
    hints: Object.fromEntries(ACCOUNT_APPS.map((app) => [app.id, policy.corporate_account_hints?.[app.id] || ""])),
    unknownAction: policy.unknown_account_action || "allow",
    msTenants: (network.microsoft_allowed_tenants || []).join(", "),
    msTenantId: network.microsoft_tenant_id || "",
    msTrv2PolicyId: network.microsoft_trv2_policy_id || "",
    msBlockConsumer: Boolean(network.microsoft_block_consumer_accounts),
    googleDomains: (network.google_allowed_domains || []).join(", "),
    googleAllowConsumer: Boolean(network.google_allow_consumer_accounts),
  };
}

/**
 * Shadow AI: which account (personal or corporate) each person uses in ChatGPT, Claude, Gemini and Copilot, the policy
 * for personal accounts, and the tenant-restriction headers for the customer's gateway (advisory until applied there).
 */
export function AccountIdentityPanel() {
  const [data, setData] = useState<AccountPolicyResponse | null>(null);
  const [observations, setObservations] = useState<AccountObservationList | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [filter, setFilter] = useState<"" | AccountClassification>("");
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState("");

  async function load() {
    try {
      const [policy, observed] = await Promise.all([
        api.getAccountIdentityPolicy(),
        api.listAccountObservations(filter ? `classification=${filter}` : ""),
      ]);
      setData(policy);
      setForm(formFromPolicy(policy));
      setObservations(observed);
      setLoadError("");
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Could not load account policy");
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  async function save() {
    if (!form) return;
    setSaving(true);
    try {
      const body = {
        detection_enabled: form.detectionEnabled,
        corporate_domains: parseList(form.corporateDomains),
        allowed_workspace_ids: Object.fromEntries(
          ACCOUNT_APPS.filter((app) => app.supportsWorkspaceIds).map((app) => [app.id, parseList(form.workspaceIds[app.id] || "", false)]),
        ),
        personal_account_actions: form.actions,
        corporate_account_hints: Object.fromEntries(Object.entries(form.hints).filter(([, value]) => value.trim())),
        unknown_account_action: form.unknownAction,
        network_enforcement: {
          microsoft_allowed_tenants: parseList(form.msTenants),
          microsoft_tenant_id: form.msTenantId.trim(),
          microsoft_trv2_policy_id: form.msTrv2PolicyId.trim(),
          microsoft_block_consumer_accounts: form.msBlockConsumer,
          google_allowed_domains: parseList(form.googleDomains),
          google_allow_consumer_accounts: form.googleAllowConsumer,
        },
      };
      const saved = await api.saveAccountIdentityPolicy(body);
      setData(saved);
      setForm(formFromPolicy(saved));
      toast.success("Account policy saved. Browsers pick it up at their next policy sync.");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not save the account policy");
    } finally {
      setSaving(false);
    }
  }

  const observationRows = useMemo(
    () =>
      (observations?.items || []).map((item) => [
        item.user_email || item.user_id || "-",
        item.app_label,
        classificationBadge(item.classification),
        item.account_email_domain ? `@${item.account_email_domain}` : "-",
        item.workspace_type,
        classificationReasonLabel(item.classification_reason),
        detectionMethodLabel(item.detection_method),
        item.policy_action,
        formatDate(item.last_seen),
      ]),
    [observations],
  );

  const perAppRows = useMemo(() => {
    const byApp = observations?.summary.by_app || {};
    return ACCOUNT_APPS.map((app) => {
      const counts = byApp[app.id] || { corporate: 0, personal: 0, unknown: 0 };
      return [app.label, counts.corporate || 0, counts.personal || 0, counts.unknown || 0];
    });
  }, [observations]);

  if (loadError && !data) {
    return (
      <PageSection title="Personal vs corporate AI accounts" description="Which account people use in ChatGPT, Claude, Gemini and Copilot.">
        <p className="text-sm text-red-300">{loadError}</p>
      </PageSection>
    );
  }

  return (
    <div className="space-y-4">
      <AppProtectionPanel />
      <PageSection
        title="Personal vs corporate AI accounts"
        description="Account type per person and app, as the managed browser extension saw it. Only the account's email domain, a hashed reference and the plan type are collected: never the address, a token or a prompt."
      >
        <div className="mb-4 grid gap-3 sm:grid-cols-4">
          {[
            ["Corporate", observations?.summary.corporate ?? 0],
            ["Personal", observations?.summary.personal ?? 0],
            ["Unknown", observations?.summary.unknown ?? 0],
            ["People on personal accounts", observations?.summary.people_with_personal_accounts ?? 0],
          ].map(([label, value]) => (
            <div key={String(label)} className="rounded-lg border border-white/[0.07] bg-black/20 p-3">
              <p className="text-xs text-slate-500">{label}</p>
              <p className="mt-1 text-xl font-semibold text-slate-100">{value}</p>
            </div>
          ))}
        </div>
        <div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Show:</span>
          {(["", "personal", "corporate", "unknown"] as const).map((value) => (
            <Button key={value || "all"} size="sm" variant={filter === value ? "default" : "outline"} onClick={() => setFilter(value)}>
              {value ? value[0].toUpperCase() + value.slice(1) : "All"}
            </Button>
          ))}
        </div>
        <SimpleTable
          columns={["App", "Corporate", "Personal", "Unknown"]}
          rows={perAppRows}
          emptyLabel="No account detections yet"
        />
        <div className="mt-4">
          <SimpleTable
            columns={["Person", "App", "Account type", "Account domain", "Plan", "Why", "Detected from", "Action", "Last seen"]}
            rows={observationRows}
            emptyLabel="No account detections yet: they appear once people with the managed extension open an AI app."
          />
        </div>
      </PageSection>

      {form ? (
        <PageSection
          title="Personal account policy"
          description="Corporate email domains and approved workspaces decide what counts as corporate. The action applies in the browser in Block mode; in Mask mode a block is a warning, and in Monitor mode it is only recorded."
        >
          <div className="grid gap-4">
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={form.detectionEnabled}
                onChange={(event) => setForm({ ...form, detectionEnabled: event.target.checked })}
              />
              Detect the signed-in account on ChatGPT, Claude, Gemini, Copilot and Perplexity (Mistral, DeepSeek, Grok and Meta AI by site only)
            </label>
            <label className="grid gap-1 text-sm text-slate-300">
              Corporate email domains
              <Input
                aria-label="Corporate email domains"
                value={form.corporateDomains}
                placeholder="acme.com, acme.co.uk"
                onChange={(event) => setForm({ ...form, corporateDomains: event.target.value })}
              />
            </label>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm text-slate-300">
                <thead className="text-xs text-slate-500">
                  <tr>
                    <th className="py-2 pr-3">App</th>
                    <th className="py-2 pr-3">Personal account</th>
                    <th className="py-2 pr-3">Approved workspace / organization ids</th>
                    <th className="py-2">Where the corporate account is (link or text)</th>
                  </tr>
                </thead>
                <tbody>
                  {ACCOUNT_APPS.map((app) => (
                    <tr key={app.id} className="border-t border-white/[0.06]">
                      <td className="py-2 pr-3">{app.label}</td>
                      <td className="py-2 pr-3">
                        <select
                          aria-label={`Personal account action for ${app.label}`}
                          className="rounded-md border border-[#2a3348] bg-[#0f1520] px-2 py-1 text-sm"
                          value={form.actions[app.id]}
                          onChange={(event) => setForm({ ...form, actions: { ...form.actions, [app.id]: event.target.value as PersonalAccountAction } })}
                        >
                          <option value="allow">Allow (detect only)</option>
                          <option value="warn">Warn</option>
                          <option value="block">Block</option>
                        </select>
                      </td>
                      <td className="py-2 pr-3">
                        {app.supportsWorkspaceIds ? (
                          <Input
                            aria-label={`Approved workspace ids for ${app.label}`}
                            value={form.workspaceIds[app.id] || ""}
                            placeholder="workspace UUID"
                            onChange={(event) => setForm({ ...form, workspaceIds: { ...form.workspaceIds, [app.id]: event.target.value } })}
                          />
                        ) : (
                          <span className="text-xs text-slate-500">
                            {app.hostOnly ? "Classified by site only: the account is not visible" : "Not visible to the page: decided by email domain"}
                          </span>
                        )}
                      </td>
                      <td className="py-2">
                        <Input
                          aria-label={`Corporate account hint for ${app.label}`}
                          value={form.hints[app.id] || ""}
                          placeholder="https://..."
                          onChange={(event) => setForm({ ...form, hints: { ...form.hints, [app.id]: event.target.value } })}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <label className="grid gap-1 text-sm text-slate-300">
              When the account cannot be identified
              <select
                aria-label="Unknown account action"
                className="w-fit rounded-md border border-[#2a3348] bg-[#0f1520] px-2 py-1 text-sm"
                value={form.unknownAction}
                onChange={(event) => setForm({ ...form, unknownAction: event.target.value as "allow" | "warn" })}
              >
                <option value="allow">Allow</option>
                <option value="warn">Warn</option>
              </select>
            </label>

            <h3 className="mt-2 text-sm font-semibold text-slate-200">Network enforcement inputs (for your gateway)</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="grid gap-1 text-sm text-slate-300">
                Microsoft: allowed tenants (ids or domains)
                <Input value={form.msTenants} onChange={(event) => setForm({ ...form, msTenants: event.target.value })} />
              </label>
              <label className="grid gap-1 text-sm text-slate-300">
                Microsoft: your directory (tenant) id
                <Input value={form.msTenantId} onChange={(event) => setForm({ ...form, msTenantId: event.target.value })} />
              </label>
              <label className="grid gap-1 text-sm text-slate-300">
                Microsoft: tenant restrictions v2 policy id
                <Input value={form.msTrv2PolicyId} onChange={(event) => setForm({ ...form, msTrv2PolicyId: event.target.value })} />
              </label>
              <label className="grid gap-1 text-sm text-slate-300">
                Google Workspace domains (default: corporate domains)
                <Input value={form.googleDomains} onChange={(event) => setForm({ ...form, googleDomains: event.target.value })} />
              </label>
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input type="checkbox" checked={form.msBlockConsumer} onChange={(event) => setForm({ ...form, msBlockConsumer: event.target.checked })} />
                Block personal Microsoft accounts (restrict-msa)
              </label>
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input type="checkbox" checked={form.googleAllowConsumer} onChange={(event) => setForm({ ...form, googleAllowConsumer: event.target.checked })} />
                Keep personal Google accounts working (consumer_accounts)
              </label>
            </div>
            <div>
              <Button onClick={() => void save()} disabled={saving}>{saving ? "Saving..." : "Save account policy"}</Button>
              {data?.policy.updated_by_email ? (
                <span className="ml-3 text-xs text-slate-500">Last saved by {data.policy.updated_by_email} {formatDate(data.policy.updated_at)}</span>
              ) : null}
            </div>
          </div>
        </PageSection>
      ) : null}

      {data ? (
        <PageSection
          title="What is enforced where"
          description="Browser detection and the in-page warn / block run in the Hawk extension. Tenant-restriction headers are enforced by the AI vendor only once your own gateway adds them."
        >
          <SimpleTable
            columns={["App", "Detected from", "What it tells", "Confidence"]}
            rows={data.detection_coverage.map((row) => [
              ACCOUNT_APPS.find((app) => app.id === row.app)?.label || row.app,
              detectionMethodLabel(row.method),
              row.detects,
              row.confidence,
            ])}
          />
          <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs leading-5 text-amber-100">
            <p className="font-semibold">Advisory until applied in your gateway</p>
            <p>{data.network.hawk_proxy_limitation}</p>
          </div>
          <div className="mt-4 grid gap-3">
            {data.network.entries.map((entry) => (
              <div key={`${entry.vendor}-${entry.control}`} className="rounded-lg border border-white/[0.07] bg-black/20 p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-100">{entry.vendor}: {entry.control}</span>
                  <Badge className={entry.status === "ready" ? "" : "border-slate-500/40 bg-slate-500/10 text-slate-300"}>
                    {entry.status === "ready" ? "Config ready (apply in your gateway)" : "Needs input"}
                  </Badge>
                  <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-200">Not enforced by Hawk</Badge>
                </div>
                <p className="mt-1 text-xs text-slate-400">Hosts: {entry.hosts.join(", ")}</p>
                {entry.headers.length ? (
                  <pre className="mt-2 whitespace-pre-wrap break-all rounded-md border border-white/[0.07] bg-black/40 p-2 text-xs text-slate-200">
                    {entry.headers.map((header) => `${header.name}: ${header.value}`).join("\n")}
                  </pre>
                ) : (
                  <p className="mt-2 text-xs text-slate-400">Missing: {entry.missing.join("; ")}</p>
                )}
                <p className="mt-2 text-xs text-slate-500">{entry.notes}</p>
                <a className="mt-1 inline-block text-xs text-brand-300 underline" href={entry.doc_url} target="_blank" rel="noopener noreferrer">
                  Vendor documentation
                </a>
              </div>
            ))}
          </div>
        </PageSection>
      ) : null}
    </div>
  );
}

