"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { RowActions, type RowAction } from "@/components/row-actions";
import { SimpleTable } from "@/components/simple-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { hostLabel, newSiteBody, runtimeAllowedHostsSnippet, siteStatus, type AiSite, type AiSitesView } from "@/lib/extension-ai-sites";
import { resolvePresentationState } from "@/lib/presentation-state";
import { askConfirm } from "@/components/confirm-dialog";

const EMPTY_FORM = { name: "", hosts: "", input: "", send: "", upload: "", serverWide: false };
const textareaClass = "min-h-[72px] w-full rounded-md border border-[#1e2433] bg-[#0f1117] px-3 py-2 font-mono text-xs text-slate-100";

/**
 * Deployments → AI sites: every AI site the browser extension inspects with a profile of its own (built in, from the
 * server's signed catalogue), the custom sites administrators add here (host patterns, and selectors if they know them),
 * and turning a site off. Owners and admins change them (deployments.manage; server-wide also settings.manage); every
 * change is in the audit log. apps/api/app/services/extension_ai_sites_service.py;
 * https://docs.cyquake.com/t/browser-extension-rollout#ai-sites.
 */
export default function AiSitesPage() {
  const [view, setView] = useState<AiSitesView | null>(null);
  const [extensionId, setExtensionId] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setView(await api.aiSites());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "AI sites unavailable.");
    }
    try {
      setExtensionId((await api.extensionRollout()).extensionId || "");
    } catch {
      setExtensionId("");
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function add() {
    setBusy(true);
    try {
      const site = await api.addAiSite(newSiteBody(form));
      toast.success(`${site.name} added: browsers pick it up at their next policy sync`);
      setForm(EMPTY_FORM);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not add the site");
    } finally {
      setBusy(false);
    }
  }

  async function toggle(site: AiSite) {
    const turningOff = site.enabled;
    if (turningOff && !(await askConfirm(site.kind === "builtin"
      ? `Turn ${site.name}'s own profile off? The extension still inspects it with the generic profile.`
      : `Turn ${site.name} off? The extension stops inspecting it.`))) return;
    try {
      await api.updateAiSite(site.appId, { enabled: !site.enabled, ...(site.scope === "server" ? { scope: "server" as const } : {}) });
      toast.success(turningOff ? `${site.name} turned off` : `${site.name} turned on`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not change the site");
    }
  }

  async function remove(site: AiSite) {
    if (!(await askConfirm(`Remove ${site.name}? The extension stops inspecting it.`))) return;
    try {
      await api.removeAiSite(site.appId, site.scope === "server" ? "server" : "workspace");
      toast.success(`${site.name} removed`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not remove the site");
    }
  }

  function actions(site: AiSite): RowAction[] {
    if (!view?.canManage) return [];
    if (site.scope === "server" && !view.canManageServer && site.kind === "custom") return [];
    const out: RowAction[] = [{ label: site.enabled ? "Turn off" : "Turn on", onClick: () => void toggle(site), variant: "outline" }];
    if (site.kind === "custom") out.push({ label: "Remove", onClick: () => void remove(site), variant: "destructive" });
    return out;
  }

  const state = resolvePresentationState({ loading, hasData: Boolean(view), unavailable: Boolean(error) });
  const builtin = view?.sites.filter((site) => site.kind === "builtin") || [];
  const custom = view?.sites.filter((site) => site.kind === "custom") || [];
  const row = (site: AiSite) => [
    <span key="n" className="font-medium text-slate-100">{site.name}</span>,
    <span key="h" className="font-mono text-xs">{site.hostPatterns.map(hostLabel).join(", ")}</span>,
    <Badge key="s" className={site.enabled ? "" : "opacity-60"}>{siteStatus(site)}</Badge>,
    site.updatedBy ? `${site.updatedBy}${site.updatedAt ? ` · ${new Date(site.updatedAt).toLocaleDateString()}` : ""}` : "",
    actions(site).length ? <RowActions key={site.appId} actions={actions(site)} /> : "",
  ];

  return (
    <AppShell>
      <div className="space-y-6" data-ui="deploy-ai-sites">
        <PageHeader
          eyebrow="Deployments"
          title="AI sites"
          description="The AI sites the browser extension inspects with a profile of its own: where the prompt field, send button, file inputs and attach or drop zones are. Add your own AI sites here, or turn one off. Browsers pick changes up at their next policy sync."
          actions={
            <>
              <Button variant="outline" asChild>
                <Link href="/deploy/silent-rollout">Silent rollout</Link>
              </Button>
              <Button variant="outline" asChild>
                <a href="https://docs.cyquake.com/t/browser-extension-rollout" target="_blank" rel="noopener noreferrer">Knowledge Center</a>
              </Button>
            </>
          }
        />

        <OperationalState state={state} onRetry={() => void load()} description={error || undefined} />

        {view && view.builtinCatalogue.status !== "verified" ? (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">
            The built-in catalogue shipped with this server did not pass its signature check ({view.builtinCatalogue.status}). Browsers keep the catalogue built into the extension; your custom sites still go out.
          </p>
        ) : null}

        <PageSection title="Built-in AI sites" description={`Catalogue ${view?.catalogueVersion || ""}. Turning a built-in site off sends the extension back to its generic profile there: prompts, paste, drop and file inputs are still inspected.`}>
          <SimpleTable columns={["Site", "Hosts", "Status", "Changed by", ""]} rows={builtin.map(row)} initialVisibleRows={25} emptyLabel="No built-in sites." />
        </PageSection>

        <PageSection title="Custom AI sites" description={`Up to ${view?.limits.customSites ?? 0}. A custom site the extension was not released with runs once its host is allowed: on a managed browser through policy (below), otherwise once per person from the extension's options.`}>
          <div className="space-y-4">
            <SimpleTable columns={["Site", "Hosts", "Status", "Changed by", ""]} rows={custom.map(row)} emptyLabel="No custom AI site yet." />
            {view?.canManage ? (
              <div className="space-y-3 rounded-lg border border-[#1e2433] bg-[#13161f] p-4" data-ui="add-ai-site">
                <h3 className="text-sm font-semibold text-slate-100">Add an AI site</h3>
                <div className="grid gap-3 md:grid-cols-2">
                  <label className="space-y-1 text-xs font-medium text-slate-400">
                    Name
                    <Input value={form.name} maxLength={60} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Corp Assistant" />
                  </label>
                  <label className="space-y-1 text-xs font-medium text-slate-400">
                    Host patterns (one per line: chat.example.com, *.example.ai, example.com/assistant)
                    <textarea className={textareaClass} value={form.hosts} onChange={(event) => setForm({ ...form, hosts: event.target.value })} />
                  </label>
                  <label className="space-y-1 text-xs font-medium text-slate-400">
                    Prompt field selectors (optional, one per line)
                    <textarea className={textareaClass} value={form.input} onChange={(event) => setForm({ ...form, input: event.target.value })} placeholder="textarea#prompt" />
                  </label>
                  <label className="space-y-1 text-xs font-medium text-slate-400">
                    Send button selectors (optional)
                    <textarea className={textareaClass} value={form.send} onChange={(event) => setForm({ ...form, send: event.target.value })} placeholder="button[aria-label='Send']" />
                  </label>
                  <label className="space-y-1 text-xs font-medium text-slate-400">
                    File input and attach selectors (optional)
                    <textarea className={textareaClass} value={form.upload} onChange={(event) => setForm({ ...form, upload: event.target.value })} placeholder="input[type='file']" />
                  </label>
                  <div className="space-y-2 text-xs text-slate-400">
                    <p>Selectors left empty use the generic profile, which catches a textarea or editable prompt field, Enter, a send button, paste, drop and file inputs on most chat pages.</p>
                    {view.canManageServer ? (
                      <label className="flex items-center gap-2">
                        <input type="checkbox" checked={form.serverWide} onChange={(event) => setForm({ ...form, serverWide: event.target.checked })} />
                        For every workspace on this server
                      </label>
                    ) : null}
                  </div>
                </div>
                <Button onClick={() => void add()} disabled={busy || !form.name.trim() || !form.hosts.trim()}>Add site</Button>
              </div>
            ) : (
              <p className="text-sm text-slate-400">Adding and turning off AI sites needs the Manage deployments permission.</p>
            )}
          </div>
        </PageSection>

        <PageSection title="Managed browsers" description="Chrome and Edge run the extension on a site its release does not list only once its host permission is granted. If your organisation keeps extensions off some sites with ExtensionSettings runtime_blocked_hosts, also allow these hosts for Hawk AI, or the browser withholds them.">
          <pre className="overflow-x-auto rounded-md bg-black/40 p-3 text-xs text-slate-100">{runtimeAllowedHostsSnippet(extensionId, view?.runtimeAllowedHosts || [])}</pre>
        </PageSection>
      </div>
    </AppShell>
  );
}
