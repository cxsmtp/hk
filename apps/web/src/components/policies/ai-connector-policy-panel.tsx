"use client";

import Link from "@/components/link";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  ATTEMPT_DECISION_LABELS,
  attemptProceeded,
  CONNECTOR_ACTION_LABELS,
  CONNECTOR_ACTIONS,
  effectiveConnectorAction,
  policyBody,
  type AiConnectorAttempt,
  type AiConnectorPolicyBody,
  type AiConnectorPolicyView,
  type ConnectorAction,
} from "@/lib/ai-connector-policy";

const SELECT_CLASS = "rounded-md border border-[#2a3348] bg-[#0d131d] px-2 py-1 text-xs text-slate-100";

function formFrom(view: AiConnectorPolicyView): AiConnectorPolicyBody {
  const { enabled, default_action, source_actions, app_actions } = view.policy;
  return {
    enabled,
    default_action,
    source_actions: { ...source_actions },
    app_actions: Object.fromEntries(Object.entries(app_actions).map(([app, actions]) => [app, { ...actions }])),
  };
}

/**
 * Policies: AI connectors. Whether employees may connect a company data source (Google Drive, Gmail, OneDrive /
 * SharePoint, Outlook, GitHub, Slack, ...) to an AI assistant in the browser. The managed extension stops the OAuth
 * consent page and shows a block page or a warning; every attempt is reported and links to where the grant is revoked.
 * Changes are audit-logged.
 */
export function AiConnectorPolicyPanel() {
  const [view, setView] = useState<AiConnectorPolicyView | null>(null);
  const [form, setForm] = useState<AiConnectorPolicyBody | null>(null);
  const [attempts, setAttempts] = useState<AiConnectorAttempt[] | null>(null);
  const [overrideApp, setOverrideApp] = useState("");
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    let cancelled = false;
    api.getAiConnectorPolicy()
      .then((value) => {
        if (cancelled) return;
        setView(value);
        setForm(formFrom(value));
        setLoadError("");
      })
      .catch((error) => {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : "Could not load the AI connector policy");
      });
    // Attempts need discovery access: without it the panel simply leaves them out.
    api.getAiConnectorAttempts(25)
      .then((value) => {
        if (!cancelled) setAttempts(value.attempts);
      })
      .catch(() => {
        if (!cancelled) setAttempts(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const dirty = useMemo(
    () => Boolean(view && form && JSON.stringify(policyBody(form)) !== JSON.stringify(policyBody(formFrom(view)))),
    [view, form],
  );
  const appLabels = useMemo(() => Object.fromEntries((view?.ai_apps || []).map((app) => [app.id, app.label])), [view]);
  const sourceLabels = useMemo(() => Object.fromEntries((view?.data_sources || []).map((s) => [s.id, s.label])), [view]);

  async function save(next: AiConnectorPolicyBody) {
    setSaving(true);
    try {
      const saved = await api.saveAiConnectorPolicy(policyBody(next));
      setView(saved);
      setForm(formFrom(saved));
      toast.success("AI connector policy saved. Browsers pick it up at their next policy sync.");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not save the AI connector policy");
    } finally {
      setSaving(false);
    }
  }

  function setSource(source: string, action: string) {
    if (!form) return;
    const source_actions = { ...form.source_actions };
    if (action) source_actions[source] = action as ConnectorAction;
    else delete source_actions[source];
    setForm({ ...form, source_actions });
  }

  function setAppSource(app: string, source: string, action: string) {
    if (!form) return;
    const current = { ...(form.app_actions[app] || {}) };
    if (action) current[source] = action as ConnectorAction;
    else delete current[source];
    const app_actions = { ...form.app_actions, [app]: current };
    if (!Object.keys(current).length) delete app_actions[app];
    setForm({ ...form, app_actions });
  }

  const description =
    "Stop employees connecting company data sources (Google Drive, Gmail, OneDrive / SharePoint, Outlook, GitHub, Slack and more) to AI assistants such as ChatGPT, Claude, Gemini or Copilot. The managed browser extension recognises the data source's OAuth consent page and blocks it, or shows a warning the employee can continue past.";

  if (loadError && !view) {
    return (
      <PageSection title="AI connectors" description={description}>
        <span id="ai-connectors" className="sr-only">AI connectors</span>
        <p className="text-sm text-red-300">{loadError}</p>
      </PageSection>
    );
  }
  if (!view || !form) {
    return (
      <PageSection title="AI connectors" description={description}>
        <span id="ai-connectors" className="sr-only">AI connectors</span>
        <p className="text-sm text-slate-400">Loading…</p>
      </PageSection>
    );
  }

  const overriddenApps = Object.keys(form.app_actions);

  return (
    <PageSection title="AI connectors" description={description}>
      <span id="ai-connectors" className="sr-only">AI connectors</span>
      <div className="grid gap-4">
        <div
          className={`flex flex-wrap items-center gap-2 rounded-lg border p-3 text-sm ${form.enabled ? "border-emerald-500/30 bg-emerald-500/[0.06]" : "border-amber-500/40 bg-amber-500/[0.08]"}`}
        >
          {view.policy.enabled
            ? <Badge className="border-emerald-500/40 bg-emerald-500/10 text-emerald-200">On</Badge>
            : <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-200">Off</Badge>}
          <span className="text-slate-300">
            {view.policy.enabled
              ? `Connections without a rule below: ${CONNECTOR_ACTION_LABELS[view.policy.default_action].toLowerCase()}.`
              : "Off: AI connector connections are allowed and only recorded."}
          </span>
        </div>

        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} />
          Enforce the AI connector policy in managed browsers
        </label>
        <label className="flex flex-wrap items-center gap-2 text-sm text-slate-300">
          Default for every data source
          <select
            aria-label="Default AI connector action"
            className={SELECT_CLASS}
            value={form.default_action}
            onChange={(event) => setForm({ ...form, default_action: event.target.value as ConnectorAction })}
          >
            {CONNECTOR_ACTIONS.map((action) => <option key={action} value={action}>{CONNECTOR_ACTION_LABELS[action]}</option>)}
          </select>
        </label>

        <div className="overflow-x-auto rounded-lg border border-white/[0.07]">
          <table className="w-full text-left text-xs">
            <thead className="bg-white/[0.03] text-slate-400">
              <tr>
                <th className="px-3 py-2 font-medium">Data source</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">Revoke existing access</th>
              </tr>
            </thead>
            <tbody>
              {view.data_sources.map((source) => (
                <tr key={source.id} className="border-t border-white/[0.05]">
                  <td className="px-3 py-2 text-slate-200">{source.label}</td>
                  <td className="px-3 py-2">
                    <select
                      aria-label={`AI connector action for ${source.label}`}
                      className={SELECT_CLASS}
                      value={form.source_actions[source.id] || ""}
                      onChange={(event) => setSource(source.id, event.target.value)}
                    >
                      <option value="">Default ({form.default_action})</option>
                      {CONNECTOR_ACTIONS.map((action) => <option key={action} value={action}>{CONNECTOR_ACTION_LABELS[action]}</option>)}
                    </select>
                  </td>
                  <td className="px-3 py-2">
                    <Link href={source.revoke.href} className="text-orange-200 hover:underline">{source.revoke.label}</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="grid gap-2 rounded-lg border border-white/[0.07] p-3">
          <p className="text-sm font-medium text-slate-200">Per AI app exceptions</p>
          <p className="text-xs text-slate-500">
            An AI app&apos;s own rule wins over the data source&apos;s. For example, allow Microsoft Copilot to reach OneDrive while
            other assistants are blocked.
          </p>
          {overriddenApps.map((app) => (
            <div key={app} className="grid gap-2 rounded-md border border-white/[0.05] p-2">
              <div className="flex items-center justify-between text-xs text-slate-300">
                <span className="font-semibold">{appLabels[app] || app}</span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    const app_actions = { ...form.app_actions };
                    delete app_actions[app];
                    setForm({ ...form, app_actions });
                  }}
                >
                  Remove exception
                </Button>
              </div>
              <div className="flex flex-wrap gap-3">
                {view.data_sources.map((source) => (
                  <label key={source.id} className="flex items-center gap-1 text-xs text-slate-400">
                    {source.label}
                    <select
                      aria-label={`AI connector action for ${source.label} in ${appLabels[app] || app}`}
                      className={SELECT_CLASS}
                      value={form.app_actions[app]?.[source.id] || ""}
                      onChange={(event) => setAppSource(app, source.id, event.target.value)}
                    >
                      <option value="">As above ({effectiveConnectorAction({ ...form, app_actions: {} }, source.id)})</option>
                      {CONNECTOR_ACTIONS.map((action) => <option key={action} value={action}>{action}</option>)}
                    </select>
                  </label>
                ))}
              </div>
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="AI app for a new exception" className={SELECT_CLASS} value={overrideApp} onChange={(event) => setOverrideApp(event.target.value)}>
              <option value="">Choose an AI app…</option>
              {view.ai_apps.filter((app) => !overriddenApps.includes(app.id)).map((app) => <option key={app.id} value={app.id}>{app.label}</option>)}
            </select>
            <Button
              size="sm"
              variant="outline"
              disabled={!overrideApp}
              onClick={() => {
                setForm({ ...form, app_actions: { ...form.app_actions, [overrideApp]: { ...(form.app_actions[overrideApp] || {}) } } });
                setOverrideApp("");
              }}
            >
              Add exception
            </Button>
          </div>
        </div>

        <p className="text-xs text-slate-500">
          Plain &quot;Sign in with Google&quot; or &quot;Sign in with Microsoft&quot; is never affected: only consent pages that ask an
          AI app for a data source&apos;s access are. Each attempt is reported (never the URL&apos;s values or any token) and appears
          in Activity, Findings and QuickScan. Changes are recorded in the audit log.
          {view.policy.updated_at ? ` Last changed ${new Date(view.policy.updated_at).toLocaleString()}${view.policy.updated_by_email ? ` by ${view.policy.updated_by_email}` : ""}.` : ""}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button disabled={saving || !dirty} onClick={() => void save(form)}>
            {saving ? "Saving…" : "Save AI connector policy"}
          </Button>
        </div>

        {attempts ? (
          <details className="rounded-lg border border-white/[0.07] bg-black/20 p-3 text-xs text-slate-400" open={attempts.some((a) => attemptProceeded(a.decision))}>
            <summary className="cursor-pointer font-medium text-slate-300">Recent connect attempts ({attempts.length})</summary>
            {attempts.length ? (
              <ul className="mt-2 grid gap-1">
                {attempts.map((attempt) => (
                  <li key={attempt.id} className="flex flex-wrap items-center gap-2">
                    <span className={attemptProceeded(attempt.decision) ? "text-red-300" : "text-slate-300"}>
                      {attempt.ai_app_name || attempt.ai_app || "AI app"} ← {sourceLabels[attempt.data_source || ""] || attempt.data_source || "data source"}
                    </span>
                    <span>{ATTEMPT_DECISION_LABELS[attempt.decision || ""] || attempt.decision}</span>
                    {attempt.at ? <span className="text-slate-500">{new Date(attempt.at).toLocaleString()}</span> : null}
                    {attemptProceeded(attempt.decision) && attempt.revoke_href ? (
                      <Link href={attempt.revoke_href} className="text-orange-200 hover:underline">Revoke: {attempt.revoke_label || "review access"}</Link>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-2">No employee has tried to connect a company data source to an AI assistant yet.</p>
            )}
          </details>
        ) : null}
      </div>
    </PageSection>
  );
}
