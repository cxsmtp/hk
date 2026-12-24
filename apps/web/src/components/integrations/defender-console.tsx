"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { DefenderPermissionStatus } from "@/components/integrations/defender-permissions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import {
  ACTION_CLASS,
  DEFENDER_TABS,
  TAB_ITEM_TYPE,
  coverageHeadline,
  coverageQuery,
  previewLine,
  settingsPayload,
  shortDate,
  syncTone,
  type CoverageFilters,
  type DefenderCoverage,
  type DefenderTab,
  type IndicatorOverview,
  type IndicatorPreview,
} from "@/lib/defender-console";
import { defenderStatusOf } from "@/lib/defender-status";
import type { Connector, ConnectorItem } from "@/lib/types";
import { cn } from "@/lib/utils";

const TONE_TEXT = { ok: "text-emerald-200", warn: "text-amber-200", bad: "text-rose-200", none: "text-slate-400" } as const;

function message(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function save(blob: Blob, name: string) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

/** Microsoft Defender's own view on the connector card: status, coverage, indicators and what the pull found. */
export function DefenderConsole({ connector }: { connector: Connector }) {
  const [tab, setTab] = useState<DefenderTab>("status");
  return (
    <section className="mt-3 border border-[#273045] bg-[#0b1018]" data-ui="defender-console">
      <div className="flex flex-wrap gap-1 border-b border-[#273045] px-2 pt-2" role="tablist" aria-label="Microsoft Defender">
        {DEFENDER_TABS.map((item) => (
          <button
            key={item.key}
            type="button"
            role="tab"
            aria-selected={tab === item.key}
            onClick={() => setTab(item.key)}
            className={cn(
              "border-b-2 px-3 py-2 text-[11px] font-semibold",
              tab === item.key ? "border-cyan-300 text-cyan-100" : "border-transparent text-slate-400 hover:text-slate-200",
            )}
          >
            {item.label}
          </button>
        ))}
      </div>
      <div className="p-3" role="tabpanel">
        {tab === "status" ? <DefenderPermissionStatus status={defenderStatusOf(connector)} /> : null}
        {tab === "status" && !defenderStatusOf(connector) ? <p className="text-[11px] text-slate-400">Pull the connector once to see what each permission gave.</p> : null}
        {tab === "coverage" ? <CoverageTab connectorId={connector.id} /> : null}
        {tab === "indicators" ? <IndicatorsTab connectorId={connector.id} /> : null}
        {TAB_ITEM_TYPE[tab] ? <ItemsTab connectorId={connector.id} itemType={TAB_ITEM_TYPE[tab] as string} /> : null}
      </div>
    </section>
  );
}

function CoverageTab({ connectorId }: { connectorId: string }) {
  const [filters, setFilters] = useState<CoverageFilters>({ platform: "", includeServers: false, search: "" });
  const [coverage, setCoverage] = useState<DefenderCoverage | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setCoverage(await api.defenderCoverage(connectorId, coverageQuery(filters)));
      setError("");
    } catch (err) {
      setError(message(err, "Coverage unavailable."));
    }
  }, [connectorId, filters]);

  useEffect(() => {
    void load();
  }, [load]);

  async function exportCsv() {
    try {
      save(await api.exportDefenderCoverage(connectorId, coverageQuery(filters, "csv")), "defender-devices-without-hawk-ai.csv");
    } catch (err) {
      toast.error(message(err, "Export failed"));
    }
  }

  const headline = coverageHeadline(coverage);
  return (
    <div data-ui="defender-coverage" className="space-y-3 text-[11px] leading-5 text-slate-400">
      <p className={cn("text-sm font-semibold", TONE_TEXT[headline.tone])}>{headline.text}</p>
      {coverage && coverage.active ? (
        <p>
          Active means seen in Defender in the last {coverage.active_within_days} days, Windows or macOS, onboarded{coverage.include_servers ? "" : ", servers left out"}. Matched by
          Entra device id {coverage.matched_by.entra_device_id}, by host name {coverage.matched_by.hostname}. Windows {coverage.by_platform.windows?.covered ?? 0}/{coverage.by_platform.windows?.active ?? 0} · macOS{" "}
          {coverage.by_platform.macos?.covered ?? 0}/{coverage.by_platform.macos?.active ?? 0}.
        </p>
      ) : null}
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1">
          <span>Platform</span>
          <select
            className="h-8 rounded-md border border-[#303a50] bg-[#0b1018] px-2 text-xs text-slate-200"
            value={filters.platform}
            onChange={(event) => setFilters((current) => ({ ...current, platform: event.target.value as CoverageFilters["platform"] }))}
          >
            <option value="">Windows and macOS</option>
            <option value="windows">Windows</option>
            <option value="macos">macOS</option>
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span>Device or group</span>
          <Input className="h-8 w-48 text-xs" value={filters.search} onChange={(event) => setFilters((current) => ({ ...current, search: event.target.value }))} />
        </label>
        <label className="flex items-center gap-2 pb-1.5">
          <input type="checkbox" checked={filters.includeServers} onChange={(event) => setFilters((current) => ({ ...current, includeServers: event.target.checked }))} />
          Include servers
        </label>
        <Button variant="outline" size="sm" onClick={() => void exportCsv()} disabled={!coverage?.missing}>
          Export CSV
        </Button>
      </div>
      {error ? <p className="text-rose-200">{error}</p> : null}
      {coverage?.devices.length ? (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11px]" data-ui="defender-coverage-devices">
            <thead className="text-slate-500">
              <tr>
                <th className="py-1 pr-3 font-medium">Device without Hawk AI</th>
                <th className="py-1 pr-3 font-medium">Platform</th>
                <th className="py-1 pr-3 font-medium">Last seen</th>
                <th className="py-1 pr-3 font-medium">Health</th>
                <th className="py-1 pr-3 font-medium">Device group</th>
              </tr>
            </thead>
            <tbody>
              {coverage.devices.map((device) => (
                <tr key={device.defender_id || device.name} className="border-t border-[#1c2333] text-slate-300">
                  <td className="py-1 pr-3 font-mono">{device.name}{device.server ? <span className="ml-1 text-slate-500">(server)</span> : null}</td>
                  <td className="py-1 pr-3">{device.os_platform}</td>
                  <td className="py-1 pr-3">{shortDate(device.last_seen)}</td>
                  <td className="py-1 pr-3">{device.health}</td>
                  <td className="py-1 pr-3">{device.device_group || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {coverage.truncated ? <p className="mt-1 text-slate-500">Showing the first {coverage.devices.length} of {coverage.listed}; the CSV has them all.</p> : null}
        </div>
      ) : coverage && coverage.active ? (
        <p className="text-emerald-200">Every listed device has Hawk AI.</p>
      ) : null}
    </div>
  );
}

function IndicatorsTab({ connectorId }: { connectorId: string }) {
  const [view, setView] = useState<IndicatorOverview | null>(null);
  const [preview, setPreview] = useState<IndicatorPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [groups, setGroups] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const next = await api.defenderIndicators(connectorId);
      setView(next);
      setGroups(next.settings.device_groups.join(", "));
      setError("");
    } catch (err) {
      setError(message(err, "Indicators unavailable."));
    }
  }, [connectorId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function change(patch: Partial<IndicatorOverview["settings"]>) {
    if (!view) return;
    setBusy(true);
    try {
      const next = await api.saveDefenderIndicatorSettings(connectorId, settingsPayload({ ...view.settings, ...patch, device_groups: groups }));
      setView(next);
      toast.success("Saved");
    } catch (err) {
      toast.error(message(err, "Could not save"));
    } finally {
      setBusy(false);
    }
  }

  async function openPreview() {
    setBusy(true);
    try {
      setPreview(await api.previewDefenderIndicators(connectorId));
    } catch (err) {
      toast.error(message(err, "Preview failed"));
    } finally {
      setBusy(false);
    }
  }

  async function sync(plan?: string | null) {
    setBusy(true);
    try {
      const result = await api.syncDefenderIndicators(connectorId, plan);
      if (result.status === "needs_preview") {
        toast.info(result.message);
        await openPreview();
      } else {
        (result.status === "success" ? toast.success : toast.warning)(result.message);
        setPreview(null);
      }
      await load();
    } catch (err) {
      toast.error(message(err, "Sync failed"));
    } finally {
      setBusy(false);
    }
  }

  if (error) return <p className="text-[11px] text-rose-200">{error}</p>;
  if (!view) return <p className="text-[11px] text-slate-400">Loading…</p>;
  const settings = view.settings;
  const last = view.last_sync;
  const lastReal = last && last.status === "needs_preview" ? last.last_sync : last;
  return (
    <div data-ui="defender-indicators" className="space-y-3 text-[11px] leading-5 text-slate-400">
      <label className="flex items-start gap-2 text-xs text-slate-200">
        <input type="checkbox" className="mt-1" checked={settings.enabled} disabled={busy} onChange={(event) => void change({ enabled: event.target.checked })} />
        <span>
          <span className="font-semibold">Send Hawk AI blocks to Defender</span>
          <span className="block text-[11px] text-slate-400">
            Defender for Endpoint then enforces Hawk AI&apos;s decisions on every onboarded device, in every browser, as custom indicators (needs <span className="font-mono">{view.permission}</span>,
            network protection in block mode, and Custom network indicators on in Settings → Endpoints → Advanced features). Off by default.
          </span>
        </span>
      </label>
      <div className="grid gap-2 sm:grid-cols-3">
        {(
          [
            ["block", "Block", "AI apps blocked in Hawk AI"],
            ["warn", "Warn", "AI apps found and not approved (shadow AI)"],
            ["audit", "Audit", "AI apps for company accounts only (Defender records visits)"],
          ] as const
        ).map(([key, action, text]) => (
          <label key={key} className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={settings[key]} disabled={busy} onChange={(event) => void change({ [key]: event.target.checked })} />
            <span>
              <span className={cn("mr-1 border px-1 font-mono text-[10px]", ACTION_CLASS[action])}>{action}</span>
              {text}
            </span>
          </label>
        ))}
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1">
          <span>Expire after (days, renewed each sync)</span>
          <Input className="h-8 w-24 text-xs" type="number" min={1} max={365} defaultValue={settings.expiry_days} onBlur={(event) => void change({ expiry_days: Number(event.target.value) })} />
        </label>
        <label className="flex flex-col gap-1">
          <span>Ask for a preview above (changes)</span>
          <Input className="h-8 w-24 text-xs" type="number" min={0} defaultValue={settings.preview_threshold} onBlur={(event) => void change({ preview_threshold: Number(event.target.value) })} />
        </label>
        <label className="flex flex-col gap-1">
          <span>Defender device groups (empty: all devices)</span>
          <Input className="h-8 w-64 text-xs" value={groups} onChange={(event) => setGroups(event.target.value)} onBlur={() => void change({})} />
        </label>
        <label className="flex items-center gap-2 pb-1.5">
          <input type="checkbox" checked={settings.generate_alert} disabled={busy} onChange={(event) => void change({ generate_alert: event.target.checked })} />
          Defender alert on each match
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void openPreview()}>
          Preview
        </Button>
        <Button size="sm" disabled={busy || !settings.enabled} onClick={() => void sync()}>
          Sync now
        </Button>
        <span>
          In Defender now: Block {view.active.Block ?? 0} · Warn {view.active.Warn ?? 0} · Audit {view.active.Audit ?? 0}
          {view.failed ? ` · ${view.failed} refused` : ""} (Defender keeps up to {view.limit.toLocaleString()} per tenant)
        </span>
      </div>
      {last ? (
        <p className={TONE_TEXT[syncTone(last.status)]} data-ui="defender-indicators-last-sync">
          {last.status === "needs_preview" ? `${last.message} ` : ""}
          {lastReal ? `Last sync ${shortDate(lastReal.at)}: ${lastReal.message}` : ""}
        </p>
      ) : (
        <p>Not synced yet. The first sync waits for you to check the preview.</p>
      )}
      {preview ? <PreviewDialog preview={preview} busy={busy} onClose={() => setPreview(null)} onApprove={() => void sync(preview.plan_hash)} /> : null}
      {view.indicators.length ? (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11px]" data-ui="defender-indicator-ledger">
            <thead className="text-slate-500">
              <tr>
                <th className="py-1 pr-3 font-medium">Site</th>
                <th className="py-1 pr-3 font-medium">Action</th>
                <th className="py-1 pr-3 font-medium">App · why</th>
                <th className="py-1 pr-3 font-medium">Expires</th>
                <th className="py-1 pr-3 font-medium">State</th>
              </tr>
            </thead>
            <tbody>
              {view.indicators.map((row) => (
                <tr key={`${row.type}:${row.value}`} className="border-t border-[#1c2333] text-slate-300">
                  <td className="py-1 pr-3 font-mono">{row.value}</td>
                  <td className="py-1 pr-3"><span className={cn("border px-1 font-mono text-[10px]", ACTION_CLASS[row.action])}>{row.action}</span></td>
                  <td className="py-1 pr-3">{row.app} · {row.reason}</td>
                  <td className="py-1 pr-3">{shortDate(row.expires_at)}</td>
                  <td className={cn("py-1 pr-3", row.state === "failed" ? "text-rose-200" : "text-emerald-200")}>{row.state === "failed" ? `Refused: ${row.failure_reason}` : "In Defender"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}

function PreviewDialog({ preview, busy, onClose, onApprove }: { preview: IndicatorPreview; busy: boolean; onClose: () => void; onApprove: () => void }) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const groups: Array<[string, Array<{ value: string; action: string; app: string; reason: string; from?: string }>]> = [
    ["Will add", preview.add],
    ["Will change", preview.change],
    ["Will remove (Hawk AI's own only)", preview.remove],
  ];
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-label="Defender indicator preview" onClick={onClose}>
      <div className="max-h-[80vh] w-full max-w-2xl overflow-y-auto border border-[#303a50] bg-[#0e141e] p-4 text-[11px] leading-5 text-slate-300" onClick={(event) => event.stopPropagation()} data-ui="defender-indicator-preview">
        <h3 className="text-sm font-semibold text-slate-100">What the sync will send to Defender</h3>
        <p className="mt-1 text-slate-400">{previewLine(preview.counts)}</p>
        {preview.needs_approval ? (
          <p className="mt-1 text-amber-200">{preview.counts.add + preview.counts.change + preview.counts.remove > preview.threshold ? `More than ${preview.threshold} changes: ` : "First sync: "}nothing is sent until you approve this plan.</p>
        ) : null}
        {groups.map(([title, rows]) =>
          rows.length ? (
            <div key={title} className="mt-3">
              <div className="font-semibold text-slate-200">{title} ({rows.length})</div>
              <ul className="mt-1 space-y-0.5">
                {rows.map((row) => (
                  <li key={`${title}:${row.value}`}>
                    <span className={cn("mr-1 border px-1 font-mono text-[10px]", ACTION_CLASS[row.action])}>{row.from ? `${row.from} → ${row.action}` : row.action}</span>
                    <span className="font-mono">{row.value}</span>
                    <span className="text-slate-500"> · {row.app} · {row.reason}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null,
        )}
        {preview.notes.length ? <ul className="mt-3 list-disc pl-4 text-slate-400">{preview.notes.map((note) => <li key={note}>{note}</li>)}</ul> : null}
        <div className="mt-4 flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" disabled={busy || !preview.enabled} onClick={onApprove} title={preview.enabled ? undefined : "Turn on Send Hawk AI blocks to Defender first"}>
            Approve and sync
          </Button>
        </div>
      </div>
    </div>
  );
}

function ItemsTab({ connectorId, itemType }: { connectorId: string; itemType: string }) {
  const [items, setItems] = useState<ConnectorItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    let live = true;
    setItems(null);
    api
      .listConnectorItems(connectorId, { item_type: itemType, limit: 100 })
      .then((page) => {
        if (!live) return;
        setItems(page.items);
        setTotal(page.total);
        setError("");
      })
      .catch((err: unknown) => live && setError(message(err, "Items unavailable.")));
    return () => {
      live = false;
    };
  }, [connectorId, itemType]);

  if (error) return <p className="text-[11px] text-rose-200">{error}</p>;
  if (!items) return <p className="text-[11px] text-slate-400">Loading…</p>;
  if (!items.length) return <p className="text-[11px] text-slate-400">Nothing yet: the next pull fills this in (it needs its permission on the Status tab).</p>;
  return (
    <div className="overflow-x-auto" data-ui={`defender-items-${itemType}`}>
      <table className="w-full text-left text-[11px]">
        <thead className="text-slate-500">
          <tr>
            <th className="py-1 pr-3 font-medium">What</th>
            <th className="py-1 pr-3 font-medium">Severity</th>
            <th className="py-1 pr-3 font-medium">Kind</th>
            <th className="py-1 pr-3 font-medium">Seen</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id} className="border-t border-[#1c2333] text-slate-300">
              <td className="py-1 pr-3">
                {item.url ? (
                  <a href={item.url} target="_blank" rel="noreferrer" className="text-cyan-200 underline decoration-cyan-300/40 underline-offset-4">
                    {item.title}
                  </a>
                ) : (
                  item.title
                )}
              </td>
              <td className="py-1 pr-3">{item.severity}</td>
              <td className="py-1 pr-3">{item.category || item.status}</td>
              <td className="py-1 pr-3">{shortDate(item.observed_at || item.last_seen_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {total > items.length ? <p className="mt-1 text-slate-500">Showing {items.length} of {total}; Fetched items has them all.</p> : null}
    </div>
  );
}
