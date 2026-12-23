"use client";

import Link from "@/components/link";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { LICENCE_CHANGED_EVENT, moduleLabel, moduleNotLicensedText } from "@/lib/licence";
import type { AdminLicence, LicenceModuleId, LicenceModules } from "@/lib/licence";

/**
 * The licence's modules in the console (https://docs.cyquake.com/t/licence): read once per page load from /auth/me and shared
 * by the menu (greyed items) and the page shell (the explanation in place of a page of a module not licensed). The
 * API refuses those routes anyway (403 module_not_licensed); this only says so plainly.
 */
let shared: Promise<LicenceModules | null> | null = null;

function loadModules(): Promise<LicenceModules | null> {
  if (!shared) {
    shared = api
      .me()
      .then((me) => me?.modules ?? null)
      .catch(() => {
        shared = null;
        return null;
      });
  }
  return shared;
}

export function useLicensedModules(): LicenceModules | null {
  const [modules, setModules] = useState<LicenceModules | null>(null);
  useEffect(() => {
    let cancelled = false;
    loadModules().then((value) => {
      if (!cancelled) setModules(value);
    });
    const changed = (event: Event) => {
      const detail = (event as CustomEvent<AdminLicence | null>).detail;
      if (detail?.modules) {
        shared = Promise.resolve(detail.modules);
        setModules(detail.modules);
      }
    };
    window.addEventListener(LICENCE_CHANGED_EVENT, changed);
    return () => {
      cancelled = true;
      window.removeEventListener(LICENCE_CHANGED_EVENT, changed);
    };
  }, []);
  return modules;
}

/** In place of a page of a module the licence leaves out. */
export function ModuleNotLicensed({ module }: { module: LicenceModuleId }) {
  return (
    <section data-ui="module-not-licensed" className="mx-auto mt-8 max-w-2xl rounded-2xl border border-white/[0.08] bg-white/[0.03] p-6">
      <p className="text-[11px] font-semibold uppercase tracking-[0.16em] text-slate-500">Not licensed</p>
      <h1 className="mt-2 text-xl font-semibold text-white">{moduleLabel(module)}</h1>
      <p className="mt-3 text-sm leading-6 text-slate-300">{moduleNotLicensedText(module)}</p>
      <Link href="/settings/activation" className="mt-4 inline-block text-sm font-semibold text-orange-300 hover:text-orange-200">
        Settings → Licence
      </Link>
    </section>
  );
}
