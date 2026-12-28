"use client";

import Link from "@/components/link";
import { useEffect, useMemo, useState } from "react";
import { Archive, Clock3, FileCheck2, Fingerprint, RefreshCw } from "lucide-react";

import { WorkspaceHeader } from "@/components/lifecycle/workspace-header";
import { WorkspaceLinks } from "@/components/lifecycle/workspace-links";
import { OperationalState } from "@/components/operational-state";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { resolvePresentationState } from "@/lib/presentation-state";
import type { EvidenceNode, JobStatusItem } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLicensedModules } from "@/components/licence-modules";
import { moduleLicensed } from "@/lib/licence";
import {
  GOVERN_LEDGER_TEXT,
  canListAllEvidence,
  describeEvidenceFilter,
  evidenceLoadError,
  evidenceWorkspaceLinks,
  evidenceNodeLinks,
  hasEvidenceFilter,
  parseEvidenceFilter,
  type EvidenceFilter,
} from "@/lib/evidence-filter";

const PAGE_SIZE = 50;

function humanizeJobName(value: string): string {
  return value.replaceAll("_", " ").replaceAll("-", " ").replace(/\b\w/g, (character) => character.toUpperCase());
}

export function EvidenceWorkspace() {
  const [nodes, setNodes] = useState<EvidenceNode[]>([]);
  const [jobs, setJobs] = useState<JobStatusItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nodesState, setNodesState] = useState<"loading" | "loaded" | "error">("loading");
  const [jobsState, setJobsState] = useState<"loading" | "loaded" | "error">("loading");
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loadingMore, setLoadingMore] = useState(false);
  const [nodesError, setNodesError] = useState<string | null>(null);
  const [filter, setFilter] = useState<EvidenceFilter>({});
  const govern = moduleLicensed(useLicensedModules(), "govern");
  const ledgerClosed = !canListAllEvidence(govern, filter);
  async function load(activeFilter: EvidenceFilter = filter) {
    setLoading(true);
    // Without Govern only linked evidence opens (the server refuses the whole ledger): ask for nothing else.
    const nodesRequest = canListAllEvidence(govern, activeFilter) ? api.listEvidenceNodes(activeFilter, 1, PAGE_SIZE) : Promise.resolve({ items: [] as EvidenceNode[], total: 0 });
    const [evidenceResult, statusResult] = await Promise.allSettled([nodesRequest, api.listJobStatus(3)]);
    const unavailable: string[] = [];
    if (evidenceResult.status === "fulfilled") {
      setNodes(evidenceResult.value.items || []);
      setTotal(Number(evidenceResult.value.total ?? (evidenceResult.value.items || []).length));
      setPage(1);
      setNodesState("loaded");
      setNodesError(null);
    } else {
      setNodes([]);
      setTotal(0);
      setNodesState("error");
      setNodesError(evidenceLoadError(evidenceResult.reason));
      unavailable.push("Evidence source");
    }
    if (statusResult.status === "fulfilled") {
      setJobs(statusResult.value.items || []);
      setJobsState("loaded");
    } else {
      setJobsState("error");
      unavailable.push("Audit job status");
    }
    setError(unavailable.length ? `${unavailable.join(" and ")} unavailable. Available records remain visible.` : null);
    setLoading(false);
  }
  async function loadMore() {
    setLoadingMore(true);
    try {
      const next = await api.listEvidenceNodes(filter, page + 1, PAGE_SIZE);
      setNodes((current) => {
        const seen = new Set(current.map((node) => node.id));
        return [...current, ...(next.items || []).filter((node) => !seen.has(node.id))];
      });
      setTotal(Number(next.total ?? total));
      setPage(page + 1);
    } catch (err) {
      setNodesError(evidenceLoadError(err));
    } finally {
      setLoadingMore(false);
    }
  }
  function clearFilter() {
    setFilter({});
    if (typeof window !== "undefined") window.history.replaceState(null, "", "/evidence");
    void load({});
  }
  useEffect(() => {
    const initial = typeof window === "undefined" ? {} : parseEvidenceFilter(window.location.search);
    setFilter(initial);
    void load(initial);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const latest = useMemo(() => [...nodes].sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))[0], [nodes]);
  const freshness = latest ? Math.max(0, Date.now() - Date.parse(latest.created_at)) : null;
  const freshnessLabel = freshness === null ? "Unknown" : freshness < 15 * 60_000 ? "Current" : freshness < 24 * 60 * 60_000 ? "Aging" : "Stale";
  const failedJobs = jobs.flatMap((job) => job.runs).filter((run) => run.status === "fail").length;
  const presentationState = resolvePresentationState({
    loading,
    hasData: nodes.length > 0 || jobs.length > 0,
    unavailable: Boolean(error),
    stale: Boolean(latest && freshness !== null && freshness >= 24 * 60 * 60_000),
  });
  return <div className="space-y-5">
    <WorkspaceHeader eyebrow="Evidence" title="Prove what Hawk observed and controlled" description="Trace decisions from identity and policy through execution, evidence nodes, audit jobs and exportable proof without treating missing artifacts as success." actions={<Button variant="outline" onClick={() => void load()} disabled={loading}><RefreshCw className={cn("mr-2 h-4 w-4", loading && "animate-spin")} />Refresh evidence</Button>} />
    <OperationalState state={presentationState} onRetry={() => void load()} description={error ? "Evidence source unavailable. No proof count is inferred from the failed source." : undefined} />
    <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{[
      { label: "Evidence nodes", value: loading ? "—" : nodesState === "error" ? "Unavailable" : total.toLocaleString(), icon: FileCheck2 },
      { label: "Freshness", value: loading ? "—" : nodesState === "error" ? "Unavailable" : freshnessLabel, icon: Clock3 },
      { label: "Evidence types", value: loading ? "—" : nodesState === "error" ? "Unavailable" : new Set(nodes.map((node) => node.node_type)).size.toLocaleString(), icon: Fingerprint },
      { label: "Failed audit jobs", value: loading ? "—" : jobsState === "error" ? "Unavailable" : failedJobs.toLocaleString(), icon: Archive },
    ].map((item) => { const MetricIcon = item.icon; return <div key={item.label} className="rounded-[20px] border border-white/[0.07] bg-[#0c1016] p-4"><div className="flex items-center justify-between"><p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">{item.label}</p><MetricIcon className="h-4 w-4 text-orange-300/70" /></div><p className="mt-3 text-2xl font-semibold text-white">{item.value}</p></div>; })}</section>
    <section className="grid gap-4 xl:grid-cols-[1.1fr_0.9fr]">
      <div data-ui="evidence-ledger" className="rounded-[22px] border border-white/[0.07] bg-[#0c1016] p-5">
        <div className="flex items-center justify-between"><div><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-orange-300/70">Proof ledger</p><h2 className="mt-2 text-lg font-semibold text-white">{hasEvidenceFilter(filter) ? "Linked evidence" : "Recent evidence"}</h2></div>{govern ? <Button asChild variant="outline" size="sm"><Link href={evidenceWorkspaceLinks(true)[0].href}>Open auditor</Link></Button> : null}</div>
        {hasEvidenceFilter(filter) ? <div data-ui="evidence-filter" className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-orange-300/15 bg-orange-300/[0.04] px-3 py-2 text-xs text-orange-100"><span>{describeEvidenceFilter(filter)}</span><Button variant="outline" size="sm" onClick={clearFilter}>Show all evidence</Button></div> : null}
        <div className="mt-4 space-y-2">
          {nodes.map((node) => {
            const links = evidenceNodeLinks(node.payload);
            return <details key={node.id} data-ui="evidence-node" className="rounded-2xl border border-white/[0.055] bg-white/[0.018] p-3.5">
              <summary className="grid cursor-pointer gap-2 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center"><div className="min-w-0"><p className="truncate text-sm font-medium text-slate-200">{node.label || node.signal_type}</p><p className="mt-1 text-[10px] text-slate-600">{new Date(node.created_at).toLocaleString()} · {node.signal_type}</p></div><span className="text-[10px] text-slate-500">Open</span></summary>
              <div className="mt-3 space-y-2 text-[11px] text-slate-400">
                <div className="space-y-1 font-mono text-[10px] text-slate-500"><p>UUID: {node.id}</p><p>Type: {node.node_type}</p><p>Signal: {node.signal_type}</p>{node.correlation_id ? <p>Correlation: {node.correlation_id}</p> : null}</div>
                {links.length || node.correlation_id ? <div className="flex flex-wrap gap-2">{links.map((link) => <Link key={link.href} href={link.href} className="rounded-md border border-white/10 px-2.5 py-1.5 text-[10px] font-semibold text-slate-200 hover:text-white">{link.label}</Link>)}{node.correlation_id ? <Link href={`/evidence?correlation_id=${encodeURIComponent(node.correlation_id)}`} onClick={() => { const next = { correlation_id: node.correlation_id || undefined }; setFilter(next); void load(next); }} className="rounded-md border border-white/10 px-2.5 py-1.5 text-[10px] font-semibold text-slate-200 hover:text-white">Same event</Link> : null}</div> : null}
                <pre className="max-h-64 overflow-auto rounded-xl border border-white/[0.06] bg-black/30 p-3 text-[10px] leading-4 text-slate-400">{JSON.stringify(node.payload ?? {}, null, 2)}</pre>
              </div>
            </details>;
          })}
          {!loading && nodesState === "loaded" && nodes.length < total ? <Button variant="outline" size="sm" onClick={() => void loadMore()} disabled={loadingMore}>{loadingMore ? "Loading…" : `Show more (${nodes.length.toLocaleString()} of ${total.toLocaleString()})`}</Button> : null}
          {!loading && nodesState === "error" ? <div className="rounded-2xl border border-dashed border-amber-400/20 p-6 text-center text-sm text-amber-200"><p>{nodesError || "Evidence source unavailable."}</p><Button className="mt-3" variant="outline" size="sm" onClick={() => void load()}>Retry</Button></div> : !loading && !nodes.length ? <p className="rounded-2xl border border-dashed border-white/[0.08] p-8 text-center text-sm text-slate-600">{ledgerClosed ? GOVERN_LEDGER_TEXT : hasEvidenceFilter(filter) ? "No evidence nodes are linked to this yet. Hawk is not claiming post-action proof for it." : "No evidence nodes are available. Hawk is not claiming post-action proof."}</p> : null}
        </div>
      </div>
      <div className="rounded-[22px] border border-white/[0.07] bg-[#0c1016] p-5"><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Audit processing</p><h2 className="mt-2 text-lg font-semibold text-white">Audit checks</h2><div className="mt-4 space-y-2">{jobs.map((job) => { const recent = job.runs[0]; return <div key={job.job_name} className="rounded-2xl border border-white/[0.055] bg-white/[0.018] p-3.5"><div className="flex items-center justify-between gap-3"><p className="text-sm font-medium text-slate-200">{humanizeJobName(job.job_name)}</p><span className={cn("rounded-full border px-2 py-1 text-[9px] font-semibold uppercase", recent?.status === "success" ? "border-emerald-400/20 bg-emerald-400/[0.07] text-emerald-300" : recent?.status === "fail" ? "border-rose-400/20 bg-rose-400/[0.07] text-rose-300" : "border-slate-400/20 text-slate-500")}>{recent?.status || "Unknown"}</span></div><p className="mt-2 text-[10px] text-slate-600">{recent?.finished_at ? new Date(recent.finished_at).toLocaleString() : "No recorded execution"}</p><details className="mt-2 text-[10px] text-slate-500"><summary className="cursor-pointer">Technical details</summary><div className="mt-2 space-y-1 font-mono"><p>Raw job name: {job.job_name}</p><p>Source: audit job status API</p><p>Status: {recent?.status || "Unknown"}</p></div></details></div>; })}{!loading && jobsState === "error" ? <p className="rounded-2xl border border-dashed border-amber-400/20 p-8 text-center text-sm text-amber-200">Audit job status is unavailable.</p> : !loading && !jobs.length ? <p className="rounded-2xl border border-dashed border-white/[0.08] p-8 text-center text-sm text-slate-600">No audit checks have run.</p> : null}</div></div>
    </section>
    <WorkspaceLinks links={evidenceWorkspaceLinks(govern)} />
  </div>;
}
