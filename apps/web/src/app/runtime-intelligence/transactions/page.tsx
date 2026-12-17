"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { OperationalState } from "@/components/operational-state";
import { PageHeader } from "@/components/page-header";
import { PageSection } from "@/components/page-section";
import { RuntimeIntelligenceTabs } from "@/components/runtime-intelligence/module-tabs";
import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";
import { errorText } from "@/lib/api-error";
import { readableStatus } from "@/lib/runtime-transactions";
import type { BankingCisoTransactionSummary } from "@/lib/types";

// The AI transactions recorded in the current evidence window (GET /runtime-control/banking-transactions/summary/ciso,
// its recent transactions): the way in to each transaction's page, which before could only be reached by a typed URL.
export default function RuntimeTransactionsPage() {
  const [items, setItems] = useState<BankingCisoTransactionSummary[]>([]);
  const [evidenceWindow, setEvidenceWindow] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const summary = await api.bankingCisoSummary();
      setItems(summary.recent_transactions || []);
      setEvidenceWindow(summary.evidence_window || "");
      setError("");
    } catch (reason) {
      setError(errorText(reason, "The AI transactions could not be loaded. Try again in a moment."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  return (
    <AppShell>
      <div className="space-y-6">
        <PageHeader
          eyebrow="Runtime Intelligence"
          title="AI transactions"
          description="Each regulated AI transaction Hawk recorded: the agent, the tool it used, Hawk's decision and whether every control has evidence. Open one to see its full chain."
          actions={<RuntimeIntelligenceTabs />}
        />
        <PageSection title="Recent transactions" description={evidenceWindow ? `Evidence window: ${evidenceWindow}.` : "The most recent transactions Hawk recorded."}>
          {loading ? <OperationalState state="loading" /> : error ? (
            <OperationalState state="unavailable" title="Transactions could not be loaded" description={error} onRetry={() => void load()} />
          ) : !items.length ? (
            <OperationalState state="ready-empty" title="No AI transactions recorded yet" description="Transactions appear here once an AI agent's actions pass through Hawk's runtime controls." />
          ) : (
            <ul className="divide-y divide-white/[0.06]">
              {items.map((item) => (
                <li key={item.ai_transaction_id}>
                  <Link href={`/runtime-intelligence/transactions/${encodeURIComponent(item.ai_transaction_id)}`} className="flex flex-wrap items-center justify-between gap-3 px-1 py-3 hover:bg-white/[0.02]">
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-medium text-slate-100">{readableStatus(item.tool_reference, "Unknown tool")}</span>
                      <span className="block text-xs text-slate-500">{readableStatus(item.agent_reference, "Unknown agent")} · {readableStatus(item.transport)}</span>
                    </span>
                    <span className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span>Decision: {readableStatus(item.decision)}</span>
                      <span>Integrity: {readableStatus(item.integrity_status)}</span>
                      <Badge className={item.coverage_complete ? "bg-emerald-950 text-emerald-300" : "bg-amber-950 text-amber-300"}>{item.coverage_complete ? "Every control has evidence" : "Evidence gaps"}</Badge>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </PageSection>
      </div>
    </AppShell>
  );
}
