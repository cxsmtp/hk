"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

import { request } from "@/lib/api";
import { countdown, delegatedTenantId, PROVIDER_SESSION_EVENT, switchHome, type ProviderSession } from "@/lib/provider";
import { SESSION_CHANGE_EVENT } from "@/lib/auth";

/**
 * "You are working in <tenant> as provider operator — ends in mm:ss — Leave": on every page while the console is
 * switched to a customer tenant through a delegated session (HK-00.03.78). The API's record decides: the banner asks it
 * every 30 seconds, and when the session is over (left, ended by the tenant, past its end) the console goes back to the
 * operator's own tenant.
 */
export function ProviderBanner() {
  const router = useRouter();
  const [tenantId, setTenantId] = useState<string | null>(null);
  const [session, setSession] = useState<ProviderSession | null>(null);
  const [left, setLeft] = useState(0);
  const [busy, setBusy] = useState(false);

  const goHome = useCallback(() => {
    switchHome();
    setSession(null);
    router.push("/provider");
  }, [router]);

  const check = useCallback(async () => {
    const delegated = delegatedTenantId();
    setTenantId(delegated);
    if (!delegated) return;
    try {
      // Asked of the operator's own account, not the customer tenant: /provider/session needs no tenant.
      const answer = await request<{ session: ProviderSession | null }>("/provider/session");
      const row = answer.session;
      if (!row || row.status !== "active" || row.tenantId !== delegated) {
        goHome();
        return;
      }
      setSession(row);
      setLeft(row.secondsLeft);
    } catch {
      // Not answered (offline): the API refuses every request once the session is over anyway.
    }
  }, [goHome]);

  useEffect(() => {
    void check();
    const poll = window.setInterval(() => void check(), 30_000);
    const again = () => void check();
    window.addEventListener(PROVIDER_SESSION_EVENT, again);
    window.addEventListener(SESSION_CHANGE_EVENT, again);
    return () => {
      window.clearInterval(poll);
      window.removeEventListener(PROVIDER_SESSION_EVENT, again);
      window.removeEventListener(SESSION_CHANGE_EVENT, again);
    };
  }, [check]);

  useEffect(() => {
    if (!session) return;
    const tick = window.setInterval(() => {
      setLeft((value) => {
        if (value <= 1) {
          window.clearInterval(tick);
          goHome();
          return 0;
        }
        return value - 1;
      });
    }, 1000);
    return () => window.clearInterval(tick);
  }, [session, goHome]);

  async function leave() {
    setBusy(true);
    try {
      await request("/provider/session/leave", { method: "POST", body: "{}" });
    } catch {
      // Ended already, or not answered: back home all the same.
    } finally {
      setBusy(false);
      goHome();
    }
  }

  if (!tenantId || !session) return null;
  return (
    <div
      role="status"
      data-ui="provider-banner"
      className="flex flex-wrap items-center justify-between gap-3 border-b border-amber-400/30 bg-amber-500/15 px-4 py-2 text-sm text-amber-100"
    >
      <span>
        You are working in <b>{session.tenantName}</b> as provider operator — ends in <b data-ui="provider-countdown">{countdown(left)}</b>
      </span>
      <button type="button" className="rounded-md border border-amber-300/40 px-3 py-1 text-xs font-semibold hover:bg-amber-400/20" disabled={busy} onClick={() => void leave()}>
        Leave
      </button>
    </div>
  );
}
