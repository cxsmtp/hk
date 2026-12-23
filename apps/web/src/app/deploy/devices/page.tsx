"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { KpiStrip } from "@/components/kpi-strip";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { RowActions } from "@/components/row-actions";
import { SimpleTable } from "@/components/simple-table";
import { FilterInput, FilterLabel, FilterSelect, TableFilters } from "@/components/table-filters";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  accountSummary,
  browserLabel,
  deploymentHealth,
  deviceQuery,
  EMPTY_FILTERS,
  filterDevices,
  lastSeenLabel,
  osLabel,
  personLabel,
  STATUS_TONES,
  statusLabel,
  type DeviceFilters,
  type DeviceListing,
  type ExtensionDevice,
} from "@/lib/extension-devices";
import type { DefenderCoverage } from "@/lib/defender-console";
import { resolvePresentationState } from "@/lib/presentation-state";
import { askConfirm } from "@/components/confirm-dialog";

const TONE_CLASS: Record<string, string> = {
  success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  default: "border-slate-500/30 bg-slate-500/10 text-slate-300",
};

/** HK-00.03.72: how much of what Microsoft Defender sees has Hawk AI, with the list on the Defender connector. */
function DefenderCoverageLine() {
  const [coverage, setCoverage] = useState<DefenderCoverage | null>(null);
  useEffect(() => {
    let live = true;
    api
      .defenderRolloutCoverage()
      .then((body) => live && setCoverage(body.coverage))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  if (!coverage || !coverage.active) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.08] bg-[#0a0f16] px-4 py-3 text-xs text-slate-300" data-ui="defender-rollout-coverage">
      <span>
        <span className="font-semibold text-slate-100">Microsoft Defender:</span> {coverage.summary}
        {coverage.missing ? ` ${coverage.missing} without Hawk AI.` : ""}
      </span>
      {coverage.connector_id ? (
        <Link href={`/integrations?connector=${encodeURIComponent(coverage.connector_id)}`} className="font-semibold text-cyan-200 underline decoration-cyan-300/40 underline-offset-4">
          See the devices
        </Link>
      ) : null}
    </div>
  );
}

function StatusChip({ device }: { device: ExtensionDevice }) {
  const tone = STATUS_TONES[device.status] || "default";
  return <span className={`inline-flex rounded-full border px-2 py-0.5 text-xs ${TONE_CLASS[tone]}`}>{statusLabel(device.status)}</span>;
}

function save(blob: Blob, name: string) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

/**
 * Deployments → Browser devices: every machine the browser extension is installed on (pushed silently by IT, or
 * signed in), the person using it, when it last checked in, and the AI apps and account types seen on it — which
 * Claude or ChatGPT account is used on which machine. Filters, CSV export and the deployment health summary
 * (installed vs active vs stale). apps/api/app/api/routers/extension_devices.py.
 */
export default function BrowserDevicesPage() {
  const [listing, setListing] = useState<DeviceListing | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<DeviceFilters>(EMPTY_FILTERS);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setListing(await api.extensionDevices());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Devices unavailable.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const devices = useMemo(() => filterDevices(listing?.devices || [], filters), [listing, filters]);
  const health = listing ? deploymentHealth(listing.summary) : null;
  const state = resolvePresentationState({ loading, hasData: Boolean(listing?.devices.length), unavailable: Boolean(error) });
  const set = (patch: Partial<DeviceFilters>) => setFilters((current) => ({ ...current, ...patch }));

  async function exportCsv() {
    try {
      save(await api.exportExtensionDevices(deviceQuery(filters)), "hawk-ai-browser-devices.csv");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Export failed");
    }
  }

  async function revoke(device: ExtensionDevice) {
    if (!(await askConfirm(`Remove ${device.hostname || device.device_id} from Hawk AI? Its extension stops reporting until you restore it.`))) return;
    try {
      await api.revokeExtensionDevice(device.device_id);
      toast.success("Device removed");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not remove the device");
    }
  }

  async function restore(device: ExtensionDevice) {
    try {
      await api.restoreExtensionDevice(device.device_id);
      toast.success("Device restored: it enrols again at its next check-in");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not restore the device");
    }
  }

  const summary = listing?.summary;
  const dash = loading && !listing ? "—" : undefined;

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader
          eyebrow="Deployments"
          title="Browser devices"
          description="Every machine the Hawk AI extension runs on, who uses it and which AI apps and accounts are seen there. Devices check in on start, when they come back online and every 15 minutes."
          actions={
            <>
              <Button variant="outline" asChild>
                <Link href="/deploy/silent-rollout">Silent rollout</Link>
              </Button>
              <Button variant="outline" onClick={() => void exportCsv()} disabled={!listing}>Export CSV</Button>
              <Button variant="outline" onClick={() => void load()}>Refresh</Button>
            </>
          }
        />

        <OperationalState state={state} onRetry={() => void load()} description={error ? "Device list unavailable. No device count is inferred." : undefined} />

        <KpiStrip
          items={[
            { label: "Installed", value: dash ?? summary?.installed ?? 0, tone: "info" },
            { label: `Active (< ${listing?.thresholds.online_within_minutes ?? 30} min)`, value: dash ?? `${summary?.active ?? 0} · ${health?.activePercent ?? 0}%`, tone: "success" },
            { label: "Stale", value: dash ?? `${summary?.stale ?? 0} · ${health?.stalePercent ?? 0}%`, tone: "warning" },
            { label: `Not seen ${listing?.thresholds.not_seen_after_days ?? 7} days`, value: dash ?? `${summary?.not_seen ?? 0} · ${health?.notSeenPercent ?? 0}%`, tone: "critical" },
            { label: "Silently enrolled", value: dash ?? `${summary?.managed ?? 0} · ${health?.managedPercent ?? 0}%`, tone: "default" },
            { label: "Person identified", value: dash ?? `${summary?.identified ?? 0} · ${health?.identifiedPercent ?? 0}%`, tone: "default" },
          ]}
        />

        <DefenderCoverageLine />

        <TableFilters actions={<Button variant="outline" onClick={() => setFilters(EMPTY_FILTERS)}>Clear filters</Button>}>
          <FilterLabel label="Search">
            <FilterInput value={filters.query} onChange={(value) => set({ query: value })} placeholder="Host name, serial, email, app" />
          </FilterLabel>
          <FilterLabel label="Status">
            <FilterSelect
              value={filters.status}
              onChange={(value) => set({ status: value })}
              options={[
                { value: "", label: "All" },
                { value: "online", label: "Online" },
                { value: "stale", label: "Stale" },
                { value: "not_seen", label: "Not seen 7 days" },
                { value: "revoked", label: "Removed" },
              ]}
            />
          </FilterLabel>
          <FilterLabel label="Operating system">
            <FilterSelect
              value={filters.os}
              onChange={(value) => set({ os: value })}
              options={[
                { value: "", label: "All" },
                { value: "windows", label: "Windows" },
                { value: "macos", label: "macOS" },
                { value: "linux", label: "Linux" },
                { value: "chromeos", label: "ChromeOS" },
              ]}
            />
          </FilterLabel>
          <FilterLabel label="AI accounts">
            <FilterSelect
              value={filters.personal ? "personal" : ""}
              onChange={(value) => set({ personal: value === "personal" })}
              options={[
                { value: "", label: "All devices" },
                { value: "personal", label: "Personal AI account seen" },
              ]}
            />
          </FilterLabel>
        </TableFilters>

        <PageSection title="Devices" description={loading && !listing ? "Loading devices…" : `${devices.length} of ${listing?.devices.length ?? 0} devices`}>
          <SimpleTable
            initialVisibleRows={25}
            emptyLabel={listing?.devices.length ? "No device matches the filters." : "No device has reported yet. Roll the extension out from Silent rollout."}
            columns={["Host name", "Serial / asset", "OS", "Browser", "Extension", "Person", "Last seen", "Status", "AI apps and accounts", ""]}
            rows={devices.map((device) => {
              const person = personLabel(device);
              const accounts = accountSummary(device);
              return [
                <div key="host">
                  <div className="font-medium text-slate-100">{device.hostname || "Unknown host"}</div>
                  <div className="text-xs text-slate-500">{device.managed ? "Silent rollout" : "Signed in"} · {device.device_id}</div>
                </div>,
                <div key="serial">
                  <div>{device.serial_number || "—"}</div>
                  {device.asset_tag ? <div className="text-xs text-slate-500">{device.asset_tag}</div> : null}
                </div>,
                osLabel(device),
                browserLabel(device),
                device.extension_version || "—",
                <div key="person">
                  <div>{person.primary}</div>
                  <div className="text-xs text-slate-500">{person.secondary}</div>
                </div>,
                <span key="seen" title={device.last_seen_at || ""}>{lastSeenLabel(device.last_seen_at)}</span>,
                <StatusChip key="status" device={device} />,
                <div key="apps" className="space-y-0.5">
                  {device.ai_apps.length ? <div>{device.ai_apps.join(", ")}</div> : <div className="text-slate-500">None seen</div>}
                  {accounts.map((line) => <div key={line} className="text-xs text-slate-400">{line}</div>)}
                </div>,
                device.status === "revoked" ? (
                  <RowActions key="actions" actions={[{ label: "Restore", onClick: () => void restore(device), variant: "outline" }]} />
                ) : (
                  <RowActions key="actions" actions={[{ label: "Remove", onClick: () => void revoke(device), variant: "outline" }]} />
                ),
              ];
            })}
          />
        </PageSection>
      </div>
    </AppShell>
  );
}
