"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  CROWDSTRIKE_AI_ALERT_ITEM_TYPE,
  CROWDSTRIKE_TABS,
  falconCoverageTone,
  type CrowdStrikeCoverage,
  type CrowdStrikeIocOverview,
  type CrowdStrikeIocPreview,
  type CrowdStrikeTab,
} from "@/lib/crowdstrike-console";
import { previewLine, shortDate, syncTone } from "@/lib/defender-console";
import type { Connector, ConnectorItem } from "@/lib/types";
import { cn } from "@/lib/utils";

const TONE_TEXT = { ok: "text-emerald-200", warn: "text-amber-200", bad: "text-rose-200", none: "text-slate-400" } as const;

function message(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/** CrowdStrike Falcon's own view on the connector: coverage, custom IOCs and the alerts about AI (HK-00.03.76). */
export function CrowdStrikeConsole({ connector }: { connector: Connector }) {
  const [tab, setTab] = useState<CrowdStrikeTab>("coverage");
  return (
    <section className="mt-3 border border-[#273045] bg-[#0b1018]" data-ui="crowdstrike-console">
      <div className="flex flex-wrap gap-1 border-b border-[#273045] px-2 pt-2" role="tablist" aria-label="CrowdStrike">
        {CROWDSTRIKE_TABS.map((item) => (
          <button
            key={item.key}
            type="button"
            role="tab"
            aria-selected={tab === item.key}
            onClick={() => setTab(item.key)}
            className={cn("border-b-2 px-3 py-2 text-[11px] font-semibold", tab === item.key ? "border-cyan-300 text-cyan-100" : "border-transparent text-slate-400 hover:text-slate-200")}
          >
            {item.label}
          </button>
        ))}
      </div>
      <div className="p-3" role="tabpanel">
        {tab === "coverage" ? <FalconCoverage connectorId={connector.id} /> : null}
        {tab === "iocs" ? <FalconIocs connectorId={connector.id} /> : null}
        {tab === "ai_alerts" ? <FalconAiAlerts connectorId={connector.id} /> : null}
      </div>
    </section>
  );
}

function FalconCoverage({ connectorId }: { connectorId: string }) {
  const [includeServers, setIncludeServers] = useState(false);
  const [coverage, setCoverage] = useState<CrowdStrikeCoverage | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    api
      .crowdstrikeCoverage(connectorId, includeServers)
      .then((body) => live && (setCoverage(body), setError("")))
      .catch((err) => live && setError(message(err, "Coverage unavailable.")));
    return () => {
      live = false;
    };
  }, [connectorId, includeServers]);
  return (
    <div data-ui="crowdstrike-coverage" className="space-y-3 text-[11px] leading-5 text-slate-400">
      <p className={cn("text-sm font-semibold", TONE_TEXT[falconCoverageTone(coverage)])}>{coverage?.summary || "Loading coverage…"}</p>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={includeServers} onChange={(event) => setIncludeServers(event.target.checked)} />
        Include servers
      </label>
      {error ? <p className="text-rose-200">{error}</p> : null}
      {coverage?.hosts.length ? (
        <table className="w-full text-left">
          <thead className="text-slate-500">
            <tr><th className="py-1">Host without Hawk AI</th><th>Platform</th><th>Last seen</th><th>Status</th></tr>
          </thead>
          <tbody>
            {coverage.hosts.map((host) => (
              <tr key={host.falcon_id || host.name} className="border-t border-[#1d2433] text-slate-300">
                <td className="py-1">{host.name}</td><td>{host.platform}</td><td>{shortDate(host.last_seen)}</td><td>{host.status || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </div>
  );
}

function FalconIocs({ connectorId }: { connectorId: string }) {
  const [view, setView] = useState<CrowdStrikeIocOverview | null>(null);
  const [preview, setPreview] = useState<CrowdStrikeIocPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      setView(await api.crowdstrikeIocs(connectorId));
    } catch (err) {
      toast.error(message(err, "Custom IOCs unavailable"));
    }
  }, [connectorId]);
  useEffect(() => {
    void load();
  }, [load]);

  async function run(step: () => Promise<unknown>) {
    setBusy(true);
    try {
      await step();
      await load();
    } catch (err) {
      toast.error(message(err, "CrowdStrike refused"));
    } finally {
      setBusy(false);
    }
  }

  if (!view) return <p className="text-[11px] text-slate-400">Loading…</p>;
  const last = view.last_sync?.last_sync || view.last_sync;
  return (
    <div data-ui="crowdstrike-iocs" className="space-y-3 text-[11px] leading-5 text-slate-400">
      <p>
        Hawk AI&apos;s blocked apps and AI apps not approved become domain IOCs in Falcon ({view.cloud || "no cloud"}), needing the API client scope {view.scope}. Hawk AI only changes or
        removes its own IOCs. The first sync and big changes wait for your approval.
      </p>
      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={view.settings.enabled} disabled={busy} onChange={(event) => void run(() => api.saveCrowdstrikeIocSettings(connectorId, { enabled: event.target.checked }))} />
          Send Hawk AI blocks to CrowdStrike
        </label>
        <label className="flex items-center gap-2">
          Blocked apps as
          <select
            className="h-7 rounded-md border border-[#303a50] bg-[#0b1018] px-2 text-xs text-slate-200"
            value={view.settings.block_action}
            disabled={busy}
            onChange={(event) => void run(() => api.saveCrowdstrikeIocSettings(connectorId, { block_action: event.target.value as "detect" | "prevent" }))}
          >
            <option value="detect">detect</option>
            <option value="prevent">prevent</option>
          </select>
        </label>
        <Button variant="outline" size="sm" disabled={busy || !view.settings.enabled} onClick={() => void run(async () => setPreview(await api.previewCrowdstrikeIocs(connectorId)))}>
          Preview
        </Button>
      </div>
      {last ? <p className={TONE_TEXT[syncTone(last.status)]}>Last sync {shortDate(last.at)}: {last.message}</p> : null}
      {preview ? (
        <div className="border border-[#273045] p-2" data-ui="crowdstrike-ioc-preview">
          <p className="text-slate-200">{previewLine(preview.counts)}</p>
          <ul className="mt-1 max-h-40 overflow-auto">
            {preview.add.map((row) => <li key={`a-${row.value}`}>+ {row.value} ({row.action}, {row.app})</li>)}
            {preview.change.map((row) => <li key={`c-${row.value}`}>~ {row.value} ({row.from} → {row.action})</li>)}
            {preview.remove.map((row) => <li key={`r-${row.value}`}>− {row.value}</li>)}
          </ul>
          <div className="mt-2 flex gap-2">
            <Button size="sm" disabled={busy} onClick={() => void run(async () => { const result = await api.syncCrowdstrikeIocs(connectorId, preview.plan_hash); toast(result.message); setPreview(null); })}>
              Approve and send
            </Button>
            <Button size="sm" variant="outline" onClick={() => setPreview(null)}>Cancel</Button>
          </div>
        </div>
      ) : null}
      <p>{view.active} active · {view.failed} refused · {view.total} in all</p>
      {view.iocs.length ? (
        <table className="w-full text-left">
          <thead className="text-slate-500"><tr><th className="py-1">Domain</th><th>Action</th><th>App</th><th>State</th><th>Expires</th></tr></thead>
          <tbody>
            {view.iocs.map((ioc) => (
              <tr key={ioc.value} className="border-t border-[#1d2433] text-slate-300">
                <td className="py-1 font-mono">{ioc.value}</td><td>{ioc.action}</td><td>{ioc.app}</td>
                <td className={ioc.state === "failed" ? "text-rose-200" : ""} title={ioc.failure_reason}>{ioc.state}</td><td>{shortDate(ioc.expires_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </div>
  );
}

function FalconAiAlerts({ connectorId }: { connectorId: string }) {
  const [items, setItems] = useState<ConnectorItem[] | null>(null);
  useEffect(() => {
    let live = true;
    api
      .listConnectorItems(connectorId, { item_type: CROWDSTRIKE_AI_ALERT_ITEM_TYPE, limit: 50 })
      .then((page) => live && setItems(page.items))
      .catch(() => live && setItems([]));
    return () => {
      live = false;
    };
  }, [connectorId]);
  if (!items) return <p className="text-[11px] text-slate-400">Loading…</p>;
  if (!items.length) return <p className="text-[11px] text-slate-400">No alerts about AI in the alerts read so far.</p>;
  return (
    <ul className="space-y-1 text-[11px] text-slate-300" data-ui="crowdstrike-ai-alerts">
      {items.map((item) => (
        <li key={item.id} className="border-t border-[#1d2433] pt-1">
          <span className="font-semibold">{item.title}</span> <span className="text-slate-500">{item.severity} · {shortDate(item.observed_at)}</span>
        </li>
      ))}
    </ul>
  );
}
