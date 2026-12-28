"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { DEFAULT_LOG_DAYS, LOG_DAY_CHOICES, canDownloadLogs, clampLogDays, logDaysLabel, logsFileName } from "@/lib/logs-download";
import { useMyPermissions } from "@/lib/settings-console";

type Options = Awaited<ReturnType<typeof api.getLogOptions>>;

function save(blob: Blob, name: string) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

export default function LogsPage() {
  const permissions = useMyPermissions();
  const allowed = canDownloadLogs(permissions);
  const [days, setDays] = useState<number>(DEFAULT_LOG_DAYS);
  const [options, setOptions] = useState<Options | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!allowed) return;
    api.getLogOptions().then(setOptions).catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, [allowed]);

  async function download() {
    setBusy(true);
    setError("");
    try {
      const chosen = clampLogDays(days);
      const { blob, disposition } = await api.downloadLogs(chosen);
      save(blob, logsFileName(disposition, chosen));
      toast.success(`Logs downloaded (${logDaysLabel(chosen).toLowerCase()}).`);
    } catch (err) {
      const text = err instanceof Error ? err.message : String(err);
      setError(text);
      toast.error(text);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader eyebrow="Troubleshooting" title="Logs" description="Download Hawk AI's logs for troubleshooting: one .zip with every service's log, the audit log and a manifest. Passwords, tokens, cookies and licence keys are removed." />
        {permissions === null ? null : !allowed ? (
          <p data-ui="logs-not-allowed" className="rounded-xl border border-white/[0.08] bg-[#0a0f16] px-4 py-3 text-sm text-slate-300">
            You need the “Download logs” permission. Ask an owner or admin of this tenant.
          </p>
        ) : (
          <PageSection title="Download logs" description="Choose how far back. The download holds at most the last 15 days, which is how long Hawk AI keeps them.">
            <div data-ui="logs-download" className="space-y-4">
              <fieldset className="flex flex-wrap gap-2">
                <legend className="sr-only">How many days</legend>
                {LOG_DAY_CHOICES.map((choice) => (
                  <label key={choice} className={`cursor-pointer rounded-lg border px-3 py-2 text-sm ${days === choice ? "border-orange-300/50 bg-orange-300/10 text-orange-100" : "border-white/10 text-slate-300 hover:bg-white/[0.04]"}`}>
                    <input type="radio" name="log-days" value={choice} checked={days === choice} onChange={() => setDays(choice)} className="sr-only" />
                    {logDaysLabel(choice)}
                  </label>
                ))}
              </fieldset>
              <Button onClick={download} disabled={busy} data-ui="logs-download-button">
                {busy ? "Preparing the download…" : `Download ${logDaysLabel(days).toLowerCase()}`}
              </Button>
              {error ? <p role="alert" className="text-sm text-rose-300">{error}</p> : null}
              {options ? (
                <div className="space-y-1 text-xs text-slate-400">
                  <p>
                    Includes: {options.components.join(", ")}.
                    {options.scope === "tenant" ? " As an admin of this tenant you get the lines about your own tenant only." : ""}
                  </p>
                  {Object.entries(options.stdoutOnly).map(([part, note]) => (
                    <p key={part}>{note}</p>
                  ))}
                  <p>At most {options.limit.downloads} downloads every {options.limit.minutes} minutes. Every download is in the audit log.</p>
                </div>
              ) : null}
            </div>
          </PageSection>
        )}
      </div>
    </AppShell>
  );
}
