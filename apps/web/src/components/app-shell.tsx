"use client";

import { useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";

import "@/app/settings/ftr-settings.css";

import { Sidebar } from "@/components/sidebar";
import { Topbar } from "@/components/topbar";
import { LicenceBanner } from "@/components/licence-banner";
import { ModuleNotLicensed, useLicensedModules } from "@/components/licence-modules";
import { BackupNotice } from "@/components/backup-notice";
import { IntegrityNotice } from "@/components/integrity-notice";
import { ProviderBanner } from "@/components/provider-banner";
import { MobileLifecycleNav } from "@/components/mobile-lifecycle-nav";
import { SettingsNav } from "@/components/settings-nav";
import { SectionTabs } from "@/components/section-tabs";
import { ResponsiveTables } from "@/components/responsive-tables";
import { useBranding } from "@/lib/settings-console";
import { getSession, SESSION_CHANGE_EVENT } from "@/lib/auth";
import { moduleForConsolePath, moduleLicensed } from "@/lib/licence";
import { useDevRouteWarmup } from "@/hooks/use-dev-route-warmup";

export function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname() || "";
  // FTR: under Settings, its own menu beside the page (public/js/shell.js .set-wrap).
  const inSettings = pathname.startsWith("/settings/");
  useBranding();
  const [hasSession, setHasSession] = useState(false);
  const [sessionReady, setSessionReady] = useState(false);
  useDevRouteWarmup();
  // A page of a module the licence leaves out says so in its place (https://docs.cyquake.com/t/licence).
  const modules = useLicensedModules();
  const pageModule = moduleForConsolePath(pathname);
  const page = pageModule && !moduleLicensed(modules, pageModule) ? <ModuleNotLicensed module={pageModule} /> : children;

  useEffect(() => {
    const checkSession = () => {
      const session = getSession();
      // The tokens are cookies the page cannot see: a remembered sign-in is enough here, and the first refused
      // request (no cookie, or one that cannot be refreshed) clears it and comes back to the sign-in page.
      const active = !!session?.tenantId;
      setHasSession(active);
      setSessionReady(true);
      if (!active) {
        router.push("/login");
      }
    };

    checkSession();
    window.addEventListener(SESSION_CHANGE_EVENT, checkSession);
    window.addEventListener("storage", checkSession);
    return () => {
      window.removeEventListener(SESSION_CHANGE_EVENT, checkSession);
      window.removeEventListener("storage", checkSession);
    };
  }, [router]);

  // Keep server and first client render identical to avoid hydration mismatches.
  if (!sessionReady) return null;
  if (!hasSession) return null;

  return (
    <div className="hawk-shell min-h-screen overflow-x-clip bg-transparent lg:flex">
      <ResponsiveTables />
      <Sidebar />
      <main className="min-w-0 flex-1 overflow-x-clip">
        {/* A provider operator working in a customer tenant: whose tenant, until when, and Leave (HK-00.03.78). */}
        <ProviderBanner />
        <LicenceBanner />
        <BackupNotice />
        <IntegrityNotice />
        <Topbar leading={<MobileLifecycleNav />} />
        {inSettings ? (
          // FTR's .set-wrap: the menu in a column of its own (188 px, 164 px up to 1360 px wide), above the page up to 900 px.
          <div className="set-wrap min-w-0 items-start min-[901px]:grid min-[901px]:grid-cols-[164px_minmax(0,1fr)] min-[1361px]:grid-cols-[188px_minmax(0,1fr)]">
            {/* Taller than a short screen: the menu scrolls on its own, so its last items are reachable without first
                scrolling a long page (Compliance) to its end. */}
            <div className="ftr-settings set-side min-[901px]:sticky min-[901px]:top-0 min-[901px]:max-h-screen min-[901px]:overflow-y-auto min-[901px]:overscroll-contain">
              <SettingsNav />
            </div>
            <div className="set-main hawk-page mx-auto w-full min-w-0 max-w-[1800px] px-4 pb-8 pt-4 sm:px-6 sm:pt-6">{page}</div>
          </div>
        ) : (
          <div className="hawk-page mx-auto w-full min-w-0 max-w-[1800px] px-4 pb-8 pt-4 sm:px-6 sm:pt-6">
            {/* The other pages of this page's section, when it has some (lib/navigation.ts SECTION_TABS). */}
            <SectionTabs />
            {page}
          </div>
        )}
      </main>
    </div>
  );
}
