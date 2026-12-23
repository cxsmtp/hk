"use client";

import { CheckCircle2, ExternalLink, MinusCircle, PlugZap, XCircle } from "lucide-react";
import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { Connector, ConnectorItemPage, ConnectorTestResult } from "@/lib/types";
import { cn } from "@/lib/utils";

/** What a connector fetched (GET /monitoring/connectors/{id}/items) and Test connection (POST …/test), under the
 * selected connector on Integrations. Refreshed after each pull. */

const TYPE_LABELS: Record<string, string> = {
  finding: "Findings",
  project: "Projects",
  scan: "Scans",
  alerts: "Alerts",
  incidents: "Incidents",
  // Microsoft Defender for Endpoint.
  device: "Devices",
  ai_app: "AI apps on endpoints",
  vulnerability: "Vulnerabilities",
  endpoint_alert: "Endpoint alerts",
  ai_traffic: "AI domains reached",
};

const SEVERITY_TONE: Record<string, string> = {
  critical: "border-rose-400/40 bg-rose-400/10 text-rose-200",
  high: "border-orange-400/40 bg-orange-400/10 text-orange-200",
  medium: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  low: "border-sky-400/30 bg-sky-400/10 text-sky-200",
};

function typeLabel(kind: string): string {
  return TYPE_LABELS[kind] || kind.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function when(value?: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function ConnectorFetchedItems({ connector }: { connector: Connector }) {
  const [page, setPage] = useState<ConnectorItemPage | null>(null);
  const [itemType, setItemType] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<ConnectorTestResult | null>(null);

  useEffect(() => {
    setTest(null);
    setItemType("");
  }, [connector.id]);

  useEffect(() => {
    let active = true;
    setError(null);
    api
      .listConnectorItems(connector.id, { item_type: itemType || undefined, limit: 50 })
      .then((payload) => {
        if (active) setPage(payload);
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : "Fetched items unavailable");
      });
    return () => {
      active = false;
    };
  }, [connector.id, connector.last_run_at, itemType]);

  async function runTest() {
    setTesting(true);
    try {
      setTest(await api.testConnector(connector.id));
    } catch (reason) {
      setTest({ ok: false, message: reason instanceof Error ? reason.message : "Test failed", steps: [] });
    } finally {
      setTesting(false);
    }
  }

  const counts = page?.type_counts || {};
  return (
    <section id="fetched-items" data-ui="connector-fetched-items" className="border border-[#293348] bg-[#0e141e]">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#293348] px-4 py-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Fetched items</h3>
          <p className="mt-1 text-[11px] leading-5 text-slate-500">
            What this connector read from {connector.name}, newest first. Pulled every {connector.polling_interval_minutes || 15} minutes and on Run live evaluation.
            {connector.last_success_at ? ` Last worked ${when(connector.last_success_at)}.` : " It has not fetched anything yet."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {connector.setup_guide_href ? (
            <a href={connector.setup_guide_href} target="_blank" rel="noopener noreferrer" className="text-[11px] font-semibold text-cyan-200 underline decoration-cyan-300/40 underline-offset-4">Setup steps</a>
          ) : null}
          <Button variant="outline" onClick={runTest} disabled={testing || !connector.enabled}>
            <PlugZap className={cn("mr-2 h-4 w-4", testing && "animate-pulse")} aria-hidden="true" />
            Test connection
          </Button>
        </div>
      </div>

      {test ? (
        <div role="status" data-ui="connector-test-result" className={cn("border-b border-[#293348] px-4 py-3 text-xs", test.ok ? "text-emerald-100" : "text-rose-100")}>
          <div className="font-semibold">{test.ok ? "Connection works" : "Connection test failed"}</div>
          <p className="mt-1 leading-5 text-slate-300">{test.message}</p>
          {test.steps.length ? (
            <ul className="mt-2 space-y-1">
              {test.steps.map((step) => (
                <li key={`${step.step}-${step.message}`} className="flex items-start gap-2 leading-5">
                  {step.skipped ? <MinusCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-label="Skipped" /> : step.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" aria-hidden="true" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-300" aria-hidden="true" />}
                  <span><span className="font-semibold text-slate-200">{step.step}:</span> <span className="text-slate-400">{step.message}</span></span>
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {connector.last_pull_message && connector.last_pull_status !== "success" ? (
        <p className={cn("border-b border-[#293348] px-4 py-3 text-xs leading-5", connector.last_pull_status === "error" ? "text-rose-200" : "text-amber-200")}>
          {connector.last_pull_message}
        </p>
      ) : null}

      <div className="flex flex-wrap gap-1.5 px-4 pt-3">
        <button type="button" onClick={() => setItemType("")} className={cn("border px-2 py-1 font-mono text-[10px] uppercase", !itemType ? "border-cyan-300/50 text-cyan-100" : "border-[#343e53] text-slate-500")}>
          All {Object.values(counts).reduce((sum, value) => sum + value, 0)}
        </button>
        {Object.entries(counts).map(([kind, count]) => (
          <button key={kind} type="button" onClick={() => setItemType(kind)} className={cn("border px-2 py-1 font-mono text-[10px] uppercase", itemType === kind ? "border-cyan-300/50 text-cyan-100" : "border-[#343e53] text-slate-500")}>
            {typeLabel(kind)} {count}
          </button>
        ))}
      </div>

      {error ? <p className="px-4 py-3 text-xs text-rose-200">{error}</p> : null}
      {page && !page.items.length && !error ? (
        <p className="px-4 py-4 text-xs text-slate-500">Nothing fetched yet. Use Test connection to see what is wrong, or Run live evaluation to pull now.</p>
      ) : null}
      {page?.items.length ? (
        <div className="overflow-x-auto px-4 py-3">
          <table className="w-full min-w-[560px] text-left text-[11px]">
            <thead className="text-[9px] uppercase tracking-[0.12em] text-slate-600">
              <tr>
                <th className="py-1 pr-3 font-semibold">Severity</th>
                <th className="py-1 pr-3 font-semibold">Item</th>
                <th className="py-1 pr-3 font-semibold">Type</th>
                <th className="py-1 pr-3 font-semibold">Status</th>
                <th className="py-1 font-semibold">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((item) => (
                <tr key={item.id} className="border-t border-[#202938] align-top">
                  <td className="py-2 pr-3">
                    {item.severity ? <span className={cn("border px-1.5 py-0.5 font-mono text-[9px] uppercase", SEVERITY_TONE[item.severity] || "border-slate-500/30 text-slate-300")}>{item.severity}</span> : <span className="text-slate-600">–</span>}
                  </td>
                  <td className="py-2 pr-3 text-slate-200">
                    {item.url ? (
                      <a href={item.url} target="_blank" rel="noreferrer" className="inline-flex items-start gap-1 hover:text-cyan-100">
                        {item.title}
                        <ExternalLink className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                      </a>
                    ) : (
                      item.title
                    )}
                    {item.category ? <div className="font-mono text-[9px] uppercase text-slate-500">{item.category}</div> : null}
                  </td>
                  <td className="py-2 pr-3 text-slate-400">{typeLabel(item.item_type)}</td>
                  <td className="py-2 pr-3 text-slate-400">{item.status || "–"}</td>
                  <td className="py-2 text-slate-500">{when(item.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {page.total > page.items.length ? <p className="mt-2 text-[10px] text-slate-500">Showing {page.items.length} of {page.total}.</p> : null}
        </div>
      ) : null}
    </section>
  );
}
