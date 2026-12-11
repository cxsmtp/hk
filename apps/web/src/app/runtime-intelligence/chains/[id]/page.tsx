"use client";

import { useParams, useRouter } from "next/navigation";
import { useEffect } from "react";

// A chain's own address opens its evidence (the chain's summary, events and graph link), as /graph opens the activity
// map: before, it was a 404 that reloaded the whole page.
export default function RuntimeChainPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const chainId = decodeURIComponent(String(params.id || "")).trim();

  useEffect(() => {
    router.replace(`/runtime-intelligence/chains/${encodeURIComponent(chainId)}/evidence`);
  }, [chainId, router]);

  return <div className="p-6 text-sm text-slate-400">Opening the chain…</div>;
}
