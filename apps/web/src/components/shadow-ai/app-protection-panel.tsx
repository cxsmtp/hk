"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  ALWAYS_ENFORCED_NOTE,
  APP_ACCESS_OPTIONS,
  PROTECTION_MODES,
  accountDetectionNote,
  protectionModeLabel,
  type AppAccess,
  type AppPolicySuggestion,
  type AppProtectionList,
  type AppProtectionMode,
  type AppProtectionRow,
} from "@/lib/protection-modes";
import { errorBody } from "@/lib/api-error";

function errorText(error: unknown, fallback: string): string {
  const raw = errorBody(error);
  try {
    const parsed = JSON.parse(raw) as { detail?: string };
    if (parsed.detail) return String(parsed.detail);
  } catch {
    // plain text
  }
  return raw || fallback;
}

function observedText(row: AppProtectionRow): string {
  const { accounts, people, machines } = row.observed;
  const total = accounts.corporate + accounts.personal + accounts.unknown;
  if (!total) return "Not seen yet";
  const parts = [];
  if (accounts.personal) parts.push(`${accounts.personal} personal`);
  if (accounts.corporate) parts.push(`${accounts.corporate} company`);
  if (accounts.unknown) parts.push(`${accounts.unknown} not identified`);
  return `${parts.join(", ")} · ${people} ${people === 1 ? "person" : "people"}${machines ? ` · ${machines} machine${machines === 1 ? "" : "s"}` : ""}`;
}

/**
 * Shadow AI → AI app policies: one row per known AI app (and per app with a policy), with its protection mode
 * (or the company-wide one), who may use it (company accounts only / any account / block entirely), and what the
 * extension saw. "Create from traffic" pre-fills a policy from the observations.
 */
export function AppProtectionPanel() {
  const [data, setData] = useState<AppProtectionList | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [suggestion, setSuggestion] = useState<AppPolicySuggestion | null>(null);

  async function load() {
    try {
      setData(await api.listAppProtection());
      setLoadError("");
    } catch (error) {
      setLoadError(errorText(error, "Could not load the AI app policies"));
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function save(row: AppProtectionRow, change: { mode?: AppProtectionMode; access?: AppAccess }) {
    setBusy(row.app);
    try {
      await api.updateAppProtection(row.app, change);
      toast.success(`${row.label}: saved. Browsers pick it up at their next policy sync.`);
      await load();
    } catch (error) {
      toast.error(errorText(error, "Could not save the app policy"));
    } finally {
      setBusy(null);
    }
  }

  async function suggest(row: AppProtectionRow) {
    setBusy(row.app);
    try {
      setSuggestion(await api.getAppPolicySuggestion(row.app));
    } catch (error) {
      toast.error(errorText(error, "Could not prepare a policy from traffic"));
    } finally {
      setBusy(null);
    }
  }

  async function createFromTraffic() {
    if (!suggestion) return;
    setBusy(suggestion.app);
    try {
      await api.createAppPolicyFromTraffic(suggestion.app, suggestion.suggested);
      toast.success(`${suggestion.label}: policy created from traffic.`);
      setSuggestion(null);
      await load();
    } catch (error) {
      toast.error(errorText(error, "Could not create the policy"));
    } finally {
      setBusy(null);
    }
  }

  const companyMode = data ? protectionModeLabel(data.company_mode) : "…";

  return (
    <PageSection
      title="AI app policies"
      description={`Per AI app: its protection mode (or the company-wide one, now ${companyMode}) and which accounts may use it. ${ALWAYS_ENFORCED_NOTE}`}
    >
      {loadError ? <p className="text-sm text-red-300">{loadError}</p> : null}
      {suggestion ? (
        <div className="mb-4 rounded-lg border border-sky-500/30 bg-sky-950/20 p-3 text-sm text-slate-200" data-ui="app-policy-suggestion">
          <p className="font-semibold">Policy for {suggestion.label}, from traffic</p>
          <p className="mt-1">{suggestion.summary}</p>
          <p className="mt-1">
            Suggested: mode <b>{protectionModeLabel(suggestion.suggested.mode)}</b>, access{" "}
            <b>{APP_ACCESS_OPTIONS.find((item) => item.id === suggestion.suggested.access)?.label}</b>.
          </p>
          <ul className="mt-1 list-disc pl-5 text-xs text-slate-400">
            {suggestion.reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
          <div className="mt-2 flex gap-2">
            <Button size="sm" disabled={busy === suggestion.app} onClick={() => createFromTraffic()}>
              Create policy
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSuggestion(null)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : null}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[860px] text-left text-sm text-slate-300">
          <thead className="text-xs text-slate-500">
            <tr>
              <th className="py-2 pr-3">AI app</th>
              <th className="py-2 pr-3">Mode</th>
              <th className="py-2 pr-3">Accounts</th>
              <th className="py-2 pr-3">Observed</th>
              <th className="py-2 pr-3">Account detection</th>
              <th className="py-2" />
            </tr>
          </thead>
          <tbody>
            {(data?.apps || []).map((row) => (
              <tr key={row.app} className="border-t border-white/[0.06]" data-app={row.app}>
                <td className="py-2 pr-3">
                  {row.label}
                  <div className="text-xs text-slate-500">{row.domains.join(", ")}</div>
                </td>
                <td className="py-2 pr-3">
                  <select
                    aria-label={`Protection mode for ${row.label}`}
                    className="rounded-md border border-[#2a3348] bg-[#0f1520] px-2 py-1 text-sm"
                    value={row.mode}
                    disabled={busy === row.app}
                    onChange={(event) => save(row, { mode: event.target.value as AppProtectionMode })}
                  >
                    <option value="inherit">Company-wide ({companyMode})</option>
                    {PROTECTION_MODES.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="py-2 pr-3">
                  <select
                    aria-label={`Accounts allowed for ${row.label}`}
                    className="rounded-md border border-[#2a3348] bg-[#0f1520] px-2 py-1 text-sm"
                    value={row.access}
                    disabled={busy === row.app}
                    onChange={(event) => save(row, { access: event.target.value as AppAccess })}
                  >
                    {APP_ACCESS_OPTIONS.filter((item) => item.id !== "company_only" || row.account_readable || row.access === "company_only").map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="py-2 pr-3 text-xs">{observedText(row)}</td>
                <td className="py-2 pr-3 text-xs">
                  {row.account_readable ? (
                    <span className="text-slate-400">{accountDetectionNote(row)}</span>
                  ) : (
                    <Badge className="border-slate-500/40 bg-slate-500/10 text-slate-300">{accountDetectionNote(row)}</Badge>
                  )}
                </td>
                <td className="py-2">
                  <Button size="sm" variant="outline" disabled={busy === row.app} onClick={() => suggest(row)}>
                    Create from traffic
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-slate-500">
        Company accounts only needs a corporate email domain or an approved workspace below, and the app&apos;s signed-in account to be readable. Apps
        classified by site only can be given a mode or blocked entirely.
      </p>
    </PageSection>
  );
}
