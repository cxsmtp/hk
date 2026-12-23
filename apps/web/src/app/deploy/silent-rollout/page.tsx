"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { RowActions } from "@/components/row-actions";
import { SimpleTable } from "@/components/simple-table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  guidesByOs,
  lastSeenLabel,
  scriptForGuide,
  tokenStateText,
  type CreatedToken,
  type EnrollmentToken,
  type RolloutInfo,
  type RolloutScript,
} from "@/lib/extension-devices";
import { resolvePresentationState } from "@/lib/presentation-state";
import { askConfirm } from "@/components/confirm-dialog";

function save(script: RolloutScript) {
  const blob = new Blob([script.text], { type: script.contentType || "text/plain" });
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: script.fileName });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

/**
 * Deployments → Silent rollout: push the browser extension to every machine like an OS patch, with nobody signing in.
 * The administrator makes an enrolment token (shown once), downloads the script for their tool — Intune, Group Policy,
 * Configuration Manager, Jamf, Kandji, Linux or the Google Admin console — with the token already in it, and the
 * extension enrols by itself and reports its machine and person to Browser devices.
 * apps/api/app/services/extension_rollout_scripts.py; https://docs.cyquake.com/t/browser-extension-rollout.
 */
export default function SilentRolloutPage() {
  const [info, setInfo] = useState<RolloutInfo | null>(null);
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [canManage, setCanManage] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedToken | null>(null);
  const [label, setLabel] = useState("Browser extension rollout");
  const [expiresInDays, setExpiresInDays] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setInfo(await api.extensionRollout());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rollout information unavailable.");
    }
    try {
      setTokens((await api.enrollmentTokens()).tokens);
      setCanManage(true);
    } catch {
      setCanManage(false);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function makeToken(rotate: boolean) {
    if (rotate && !(await askConfirm("Rotate: make a new token and revoke every active one? Devices already enrolled keep working; new devices need the new scripts."))) return;
    setBusy(true);
    try {
      const days = Number.parseInt(expiresInDays, 10);
      const answer = await api.createEnrollmentToken({ label, rotate, expires_in_days: Number.isFinite(days) && days > 0 ? days : null });
      setCreated(answer);
      toast.success(rotate ? "Token rotated: download the new scripts now" : "Enrolment token made: download the scripts now");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not make a token");
    } finally {
      setBusy(false);
    }
  }

  async function revoke(token: EnrollmentToken) {
    if (!(await askConfirm(`Revoke ${token.prefix}…? New devices cannot enrol with it; enrolled devices keep working.`))) return;
    try {
      await api.revokeEnrollmentToken(token.id);
      toast.success("Token revoked");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not revoke the token");
    }
  }

  async function copyToken() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.token);
      toast.success("Token copied");
    } catch {
      toast.error("Copy failed: select the token and copy it");
    }
  }

  const scripts = created?.scripts || info?.scripts || null;
  const state = resolvePresentationState({ loading, hasData: Boolean(info), unavailable: Boolean(error) });

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader
          eyebrow="Deployments"
          title="Silent rollout"
          description="Push the Hawk AI browser extension to Chrome, Edge and Brave on every machine, like an OS patch. Nobody signs in: each install enrols with your token and reports its host name, serial number, OS and person."
          actions={
            <>
              <Button variant="outline" asChild>
                <Link href="/deploy/devices">Browser devices</Link>
              </Button>
              <Button variant="outline" asChild>
                <a href="https://docs.cyquake.com/t/browser-extension-rollout" target="_blank" rel="noopener noreferrer">Knowledge Center</a>
              </Button>
            </>
          }
        />

        <OperationalState state={state} onRetry={() => void load()} description={error || undefined} />

        {info?.notes.map((note) => (
          <p key={note} className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">{note}</p>
        ))}

        <PageSection title="1. Enrolment token" description={tokenStateText(info?.tokens)}>
          {canManage ? (
            <div className="space-y-4">
              <div className="grid gap-3 md:grid-cols-[2fr_1fr_auto_auto] md:items-end">
                <label className="space-y-1 text-xs font-medium text-slate-400">
                  Label
                  <Input value={label} onChange={(event) => setLabel(event.target.value)} maxLength={128} />
                </label>
                <label className="space-y-1 text-xs font-medium text-slate-400">
                  Expires after (days, empty for never)
                  <Input value={expiresInDays} onChange={(event) => setExpiresInDays(event.target.value.replace(/[^0-9]/g, ""))} inputMode="numeric" placeholder="Never" />
                </label>
                <Button onClick={() => void makeToken(false)} disabled={busy}>Make token</Button>
                <Button variant="outline" onClick={() => void makeToken(true)} disabled={busy || !tokens.some((t) => t.state === "active")}>Rotate</Button>
              </div>
              {created ? (
                <div className="space-y-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm">
                  <p className="font-medium text-emerald-200">Shown once: the scripts below now carry this token. Download them before you leave this page.</p>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="break-all rounded bg-black/40 px-2 py-1 text-xs text-slate-100">{created.token}</code>
                    <Button size="sm" variant="outline" onClick={() => void copyToken()}>Copy</Button>
                  </div>
                  {created.revokedPrefixes.length ? <p className="text-xs text-slate-300">Revoked: {created.revokedPrefixes.join(", ")}</p> : null}
                </div>
              ) : null}
              <SimpleTable
                columns={["Token", "Label", "State", "Devices enrolled", "Last used", "Expires", ""]}
                emptyLabel="No enrolment token yet."
                rows={tokens.map((token) => [
                  `${token.prefix}…`,
                  token.label,
                  token.state,
                  token.devices_enrolled,
                  lastSeenLabel(token.last_used_at),
                  token.expires_at ? new Date(token.expires_at).toLocaleDateString() : "Never",
                  token.state === "active" ? (
                    <RowActions key={token.id} actions={[{ label: "Revoke", onClick: () => void revoke(token), variant: "outline" }]} />
                  ) : "",
                ])}
              />
            </div>
          ) : (
            <p className="text-sm text-slate-400">Making and revoking enrolment tokens needs the Manage deployments permission.</p>
          )}
        </PageSection>

        <PageSection
          title="2. Script for your tool"
          description={created ? "These scripts carry the token you just made." : "These copies carry a placeholder instead of a token: make a token above to download them ready to run."}
        >
          <div className="space-y-6">
            {info && scripts ? guidesByOs(info.guides).map((group) => (
              <div key={group.os} className="space-y-3">
                <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-400">{group.label}</h3>
                <div className="grid gap-3 lg:grid-cols-2">
                  {group.guides.map((guide) => {
                    const script = scriptForGuide(scripts, guide);
                    return (
                      <div key={guide.id} className="space-y-2 rounded-lg border border-[#1e2433] bg-[#13161f] p-4">
                        <div className="flex items-center justify-between gap-2">
                          <h4 className="font-medium text-slate-100">{guide.tool}</h4>
                          <Button size="sm" variant={created ? "default" : "outline"} onClick={() => save(script)}>
                            Download {script.fileName.split(".").pop()}
                          </Button>
                        </div>
                        <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-300">
                          {guide.steps.map((step) => <li key={step}>{step}</li>)}
                        </ol>
                      </div>
                    );
                  })}
                </div>
              </div>
            )) : null}
          </div>
        </PageSection>

        <PageSection title="3. Check the devices" description="Each machine appears in Browser devices within minutes of its browser starting: host name, serial, OS, browser, extension version and the person (browser profile email, else the OS user).">
          <div className="space-y-2 text-sm text-slate-300">
            <p>What the scripts put in each browser's managed policy: {info?.managedKeys.map((key) => <code key={key} className="mr-1 rounded bg-black/30 px-1 text-xs">{key}</code>)}</p>
            <p>
              Server <code className="rounded bg-black/30 px-1 text-xs">{info?.apiBaseUrl}</code>, workspace <code className="rounded bg-black/30 px-1 text-xs">{info?.tenantId}</code>
              {info?.extensionId ? <>, extension <code className="rounded bg-black/30 px-1 text-xs">{info.extensionId}</code> {info.version}</> : null}.
            </p>
            <Button variant="outline" asChild>
              <Link href="/deploy/devices">Open Browser devices</Link>
            </Button>
          </div>
        </PageSection>
      </div>
    </AppShell>
  );
}
