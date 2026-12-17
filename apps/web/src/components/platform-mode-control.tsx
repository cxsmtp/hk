"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { getSession } from "@/lib/auth";
import { ALWAYS_ENFORCED_NOTE, PROTECTION_MODES, confirmedProtectionMode, type ProtectionMode } from "@/lib/protection-modes";
import { errorBody } from "@/lib/api-error";

function boundedError(error: unknown): string {
  const raw = errorBody(error) || "Request failed";
  try {
    const parsed = JSON.parse(raw) as { detail?: string };
    if (parsed.detail) return String(parsed.detail).slice(0, 240);
  } catch {
    // The API client may return plain text rather than JSON.
  }
  return raw.trim().slice(0, 240) || "Request failed";
}

const MODE_TONES: Record<ProtectionMode, { badge: string; active: string; idle: string }> = {
  monitor: {
    badge: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
    active: "",
    idle: "",
  },
  mask: {
    badge: "border-sky-500/40 bg-sky-500/10 text-sky-200",
    active: "bg-sky-400 text-black hover:bg-sky-300",
    idle: "border-sky-500/40 text-sky-200 hover:bg-sky-500/10",
  },
  block: {
    badge: "border-orange-500/50 bg-orange-500/10 text-orange-200",
    active: "bg-orange-400 hover:bg-orange-300",
    idle: "border-orange-500/40 text-orange-200 hover:bg-orange-500/10",
  },
};

function modeLabel(mode: ProtectionMode): string {
  return PROTECTION_MODES.find((item) => item.id === mode)?.label || mode;
}

/**
 * The company-wide protection mode: Monitor (record only), Mask (placeholders, never blocks) or Block (full
 * enforcement). Monitor and Mask apply at once; Block asks for confirmation first. Per-app overrides are under
 * Shadow AI → AI app policies.
 */
export function PlatformModeControl({ compact = false }: { compact?: boolean } = {}) {
  const [confirmedMode, setConfirmedMode] = useState<ProtectionMode | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmingBlock, setConfirmingBlock] = useState(false);
  const [pendingMode, setPendingMode] = useState<ProtectionMode | null>(null);

  const role = String(getSession()?.userRole || "").trim().toLowerCase();
  const canManage = ["owner", "admin"].includes(role);

  const refreshConfirmedMode = useCallback(async () => {
    try {
      const response = await api.getPlatformMode();
      setConfirmedMode(confirmedProtectionMode(response));
      setError(null);
    } catch (requestError) {
      setError(`Mode could not be confirmed: ${boundedError(requestError)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshConfirmedMode().catch(() => undefined);
    window.addEventListener("focus", refreshConfirmedMode);
    return () => window.removeEventListener("focus", refreshConfirmedMode);
  }, [refreshConfirmedMode]);

  const applyMode = useCallback(async (targetMode: ProtectionMode) => {
    if (saving || targetMode === confirmedMode) return;
    setSaving(true);
    setPendingMode(targetMode);
    setError(null);
    try {
      const updated = await api.updatePlatformMode(targetMode);
      setConfirmedMode(confirmedProtectionMode(updated));
      setConfirmingBlock(false);
      try {
        const refreshed = await api.getPlatformMode();
        setConfirmedMode(confirmedProtectionMode(refreshed));
      } catch (revalidationError) {
        setError(
          `Mode changed to ${modeLabel(confirmedProtectionMode(updated))}, but revalidation is temporarily unavailable: ${boundedError(revalidationError)}`,
        );
      }
    } catch (requestError) {
      setError(`Mode change failed: ${boundedError(requestError)}`);
    } finally {
      setSaving(false);
      setPendingMode(null);
    }
  }, [confirmedMode, saving]);

  const requestMode = useCallback((targetMode: ProtectionMode) => {
    if (!canManage || saving || loading || confirmedMode === null || targetMode === confirmedMode) return;
    if (targetMode === "block") {
      setConfirmingBlock(true);
      return;
    }
    setConfirmingBlock(false);
    applyMode(targetMode).catch(() => undefined);
  }, [applyMode, canManage, confirmedMode, loading, saving]);

  const status = useMemo(() => {
    if (loading) return { label: "Checking", tone: "border-slate-700 bg-slate-900 text-slate-300" };
    if (confirmedMode) return { label: modeLabel(confirmedMode), tone: MODE_TONES[confirmedMode].badge };
    return { label: "Unavailable", tone: "border-rose-500/40 bg-rose-500/10 text-rose-200" };
  }, [confirmedMode, loading]);

  const controlsDisabled = loading || saving || confirmedMode === null || !canManage;

  const modeButtons = (size: "sm" | "default") =>
    PROTECTION_MODES.map((item) => (
      <Button
        key={item.id}
        type="button"
        size={size}
        title={item.summary}
        variant={confirmedMode === item.id ? "default" : "outline"}
        aria-pressed={confirmedMode === item.id}
        disabled={controlsDisabled || confirmedMode === item.id}
        onClick={() => requestMode(item.id)}
        className={confirmedMode === item.id ? MODE_TONES[item.id].active : MODE_TONES[item.id].idle}
      >
        {saving && pendingMode === item.id ? `${item.label}…` : item.label}
      </Button>
    ));

  const confirmation = (
    <>
      <p className="font-semibold text-orange-100">Confirm Block for the entire organisation</p>
      <p className="mt-1 text-sm text-orange-200/70">
        Prompts, uploads and sites are stopped where a rule says block, on verified inline Browser, Gateway, MCP, SDK, Foundry, and Endpoint paths. Bypassed paths remain Not Covered. Per-app settings still take precedence.
      </p>
    </>
  );

  if (compact) {
    return (
      <section aria-label="Protection mode" className="rounded-xl border border-[#2b3448] bg-[#0c1018] px-4 py-3 shadow-[0_12px_36px_rgba(0,0,0,0.2)]">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5">
            <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-brand-300">Tenant mode</p>
            <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${status.tone}`}>{status.label}</span>
            <p className="text-[10px] text-slate-500">Applies only to verified inline paths; it does not prove endpoint acknowledgement.</p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {modeButtons("sm")}
            <Button asChild variant="ghost" size="sm"><Link href="/interaction-security">View decision evidence</Link></Button>
          </div>
        </div>
        {!canManage && !loading ? <p className="mt-2 text-[10px] text-slate-600">Owner or administrator access is required to change the protection mode.</p> : null}
        {error ? <div role="alert" className="mt-2 rounded-md border border-rose-900/60 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">{error}</div> : null}
        {confirmingBlock ? (
          <div className="mt-3 flex flex-col justify-between gap-3 border-t border-orange-500/25 pt-3 lg:flex-row lg:items-center">
            <div className="text-xs">{confirmation}</div>
            <div className="flex shrink-0 gap-2">
              <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={() => setConfirmingBlock(false)}>Cancel</Button>
              <Button type="button" size="sm" disabled={saving} onClick={() => applyMode("block").catch(() => undefined)} className="bg-orange-400 text-black hover:bg-orange-300">{saving ? "Activating…" : "Confirm Block"}</Button>
            </div>
          </div>
        ) : null}
      </section>
    );
  }

  return (
    <section
      aria-labelledby="platform-mode-heading"
      className="relative overflow-hidden rounded-xl border border-[#2b3448] bg-[#0c1018] shadow-[0_18px_50px_rgba(0,0,0,0.24)]"
    >
      <div className="absolute inset-y-0 left-0 w-1 bg-gradient-to-b from-brand-400 via-orange-400 to-emerald-400" />
      <div className="grid gap-5 px-5 py-5 lg:grid-cols-[minmax(0,1.3fr)_minmax(310px,0.7fr)] lg:items-center lg:px-6">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-brand-300">Tenant control authority</p>
            <span className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${status.tone}`}>
              {status.label}
            </span>
          </div>
          <h2 id="platform-mode-heading" className="mt-2 text-xl font-semibold tracking-tight text-slate-50">
            Protection mode
          </h2>
          <ul className="mt-2 max-w-3xl space-y-1 text-sm leading-6 text-slate-400">
            {PROTECTION_MODES.map((item) => (
              <li key={item.id}>
                <span className="font-semibold text-slate-200">{item.label}:</span> {item.summary}
              </li>
            ))}
          </ul>
          <p className="mt-1 max-w-3xl text-xs text-slate-500">{ALWAYS_ENFORCED_NOTE}</p>
          <div className="mt-4 flex flex-wrap items-center gap-2">
            {modeButtons("default")}
            <Button asChild variant="ghost" size="sm">
              <Link href="/interaction-security">View decision evidence</Link>
            </Button>
          </div>
          {!canManage && !loading ? (
            <p className="mt-3 text-xs text-slate-500">Owner or administrator access is required to change the protection mode.</p>
          ) : null}
          {error ? (
            <div role="alert" className="mt-3 rounded-md border border-rose-900/60 bg-rose-950/30 px-3 py-2 text-sm text-rose-200">
              {error}
            </div>
          ) : null}
        </div>

        <div className="rounded-lg border border-[#252d3e] bg-[#10151f] px-4 py-4">
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-300">Activation truth</p>
          <p className="mt-2 text-sm leading-6 text-slate-400">
            The badge is the confirmed tenant setting. Endpoint agents apply it on their next authenticated policy refresh; this setting alone does not prove endpoint acknowledgement.
          </p>
          <div className="mt-3 flex items-center justify-between border-t border-[#252d3e] pt-3 text-xs">
            <span className="text-slate-500">Scope</span>
            <span className="font-semibold text-slate-200">Entire tenant, unless an app has its own mode</span>
          </div>
        </div>
      </div>

      {confirmingBlock ? (
        <div className="border-t border-orange-500/30 bg-orange-950/20 px-5 py-4 lg:px-6">
          <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
            <div>{confirmation}</div>
            <div className="flex shrink-0 gap-2">
              <Button type="button" variant="ghost" disabled={saving} onClick={() => setConfirmingBlock(false)}>
                Cancel
              </Button>
              <Button
                type="button"
                disabled={saving}
                onClick={() => applyMode("block").catch(() => undefined)}
                className="bg-orange-400 text-black hover:bg-orange-300"
              >
                {saving ? "Activating…" : "Confirm Block"}
              </Button>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}
