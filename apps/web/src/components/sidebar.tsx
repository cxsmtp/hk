"use client";

import Link from "@/components/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Boxes,
  ChevronDown,
  FileCheck2,
  Home,
  MoreHorizontal,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Rocket,
  ScrollText,
  Settings,
  Building2,
  ShieldCheck,
  Radar,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { cn } from "@/lib/utils";
import { displayVersion } from "@/lib/access";
import {
  isLifecycleItemActive,
  isLifecyclePathActive,
  LIFECYCLE_NAV_ITEMS,
  SETTINGS_ENTRY,
  SPECIALIST_WORKSPACES,
} from "@/lib/navigation";
import { BrandLogo } from "@/components/brand-logo";
import { useBranding, useMyPermissions } from "@/lib/settings-console";
import { canDownloadLogs } from "@/lib/logs-download";
import { moduleForConsolePath, moduleLicensed } from "@/lib/licence";
import { useLicensedModules } from "@/components/licence-modules";
import { api } from "@/lib/api";

const SIDEBAR_COLLAPSE_KEY = "hawk_ui_sidebar_collapsed";

export const NAV_ICONS: Record<(typeof LIFECYCLE_NAV_ITEMS)[number]["label"], LucideIcon> = {
  Overview: Home,
  Inventory: Boxes,
  Activity,
  Policies: ShieldCheck,
  Deployments: Rocket,
  Reports: FileCheck2,
  Integrations: Plug,
};

export function Sidebar() {
  const pathname = usePathname();
  const [collapsed, setCollapsed] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const specialistRef = useRef<HTMLDivElement>(null);
  const version = displayVersion(process.env.NEXT_PUBLIC_HAWK_VERSION || "");
  // Settings → Branding: the name, the line under it and the logo (FTR brandHtml()).
  const brand = useBranding();
  const inSettings = pathname.startsWith("/settings/");
  // Logs → Download at the very bottom of the menu, for those who hold logs.download.
  const showLogs = canDownloadLogs(useMyPermissions());
  const inLogs = pathname === "/logs";
  // Menu items of a module the licence leaves out are greyed, with "Not licensed" (https://docs.cyquake.com/t/licence).
  const modules = useLicensedModules();
  // The provider console, for provider operators only (the API answers 404 to anyone else).
  const [providerOperator, setProviderOperator] = useState(false);
  const inProvider = pathname.startsWith("/provider");
  // Hawk AI Deceive (HK-00.03.82): shown only when the licence includes it (a separately licensed module).
  const deceive = modules?.deceive === true;
  const inDeception = pathname.startsWith("/deception");

  useEffect(() => {
    let live = true;
    api
      .me()
      .then((me) => {
        if (live) setProviderOperator(me?.provider_operator === true);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    try {
      setCollapsed(window.localStorage.getItem(SIDEBAR_COLLAPSE_KEY) === "1");
    } catch {
      setCollapsed(false);
    }
  }, []);

  function setSidebarCollapsed(next: boolean) {
    setCollapsed(next);
    try {
      window.localStorage.setItem(SIDEBAR_COLLAPSE_KEY, next ? "1" : "0");
    } catch {
      // Local preference only. Navigation remains fully usable without storage.
    }
  }

  // Opening Specialist tools at the foot of a short window: bring the whole list into view in the menu's own scroll.
  useEffect(() => {
    if (moreOpen && !collapsed) specialistRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [moreOpen, collapsed]);

  const specialistLinks = SPECIALIST_WORKSPACES.map((group) => (
    <div key={group.label} className="mb-3 last:mb-0">
      <p className="px-2 py-1 text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-600">{group.label}</p>
      {group.items.map((item) => (
        <Link key={item.href} href={item.href} className="block rounded-lg px-2 py-1.5 text-xs text-slate-400 transition hover:bg-white/5 hover:text-white">
          {item.label}
        </Link>
      ))}
    </div>
  ));

  return (
    <aside
      className={cn(
        "sticky top-0 hidden h-screen shrink-0 border-r border-white/[0.07] bg-[#090c11]/95 px-3 py-4 backdrop-blur-xl lg:flex lg:flex-col",
        "transition-[width] duration-200",
        collapsed ? "w-[5.25rem]" : "w-[17.5rem]",
      )}
      aria-label="Primary navigation"
    >
      <div className={cn("flex items-center", collapsed ? "justify-center" : "justify-between px-2")}>
        <Link href="/dashboard/command-center" className="flex min-w-0 items-center gap-3" aria-label={`${brand.appName} home`}>
          <BrandLogo className="h-10 w-10 rounded-xl" />
          {!collapsed ? (
            <span className="min-w-0">
              <span className="block truncate text-[15px] font-semibold tracking-[-0.02em] text-white">{brand.appName}</span>
              {brand.tagline ? <span className="block truncate text-[10px] uppercase tracking-[0.16em] text-slate-500">{brand.tagline}</span> : null}
            </span>
          ) : null}
        </Link>
        {!collapsed ? (
          <button
            type="button"
            onClick={() => setSidebarCollapsed(true)}
            className="grid h-8 w-8 place-items-center rounded-lg text-slate-500 transition hover:bg-white/5 hover:text-white"
            aria-label="Collapse navigation"
          >
            <PanelLeftClose className="h-4 w-4" />
          </button>
        ) : null}
      </div>

      {/* Everything below the logo scrolls, so no entry (Specialist tools last) is ever out of reach on a short window
          or at a high zoom. */}
      <div data-ui="sidebar-scroll" className="-mx-3 flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-3 pb-1">
      {collapsed ? (
        <button
          type="button"
          onClick={() => setSidebarCollapsed(false)}
          className="mx-auto mt-3 grid h-8 w-8 place-items-center rounded-lg text-slate-500 transition hover:bg-white/5 hover:text-white"
          aria-label="Expand navigation"
        >
          <PanelLeftOpen className="h-4 w-4" />
        </button>
      ) : (
        <div className="mx-2 mt-5 rounded-xl border border-white/[0.06] bg-white/[0.025] px-3 py-2.5">
          <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Customer controls</p>
          <p className="mt-1 text-xs text-slate-300">Overview → Activity → Policies → Evidence</p>
        </div>
      )}

      <nav className="mt-5 space-y-1" aria-label="Customer areas">
        {LIFECYCLE_NAV_ITEMS.map((item) => {
          const Icon = NAV_ICONS[item.label];
          const active = isLifecycleItemActive(pathname, item);
          const parentCurrent = isLifecyclePathActive(pathname, item.href);
          return (
            <div key={item.href}>
              <Link
                href={item.href}
                title={collapsed ? `${item.label} — ${item.description}` : undefined}
                aria-current={parentCurrent ? "page" : undefined}
                aria-expanded={item.children?.length ? active && !collapsed : undefined}
                className={cn(
                  "group flex items-center rounded-xl transition",
                  collapsed ? "mx-auto h-11 w-11 justify-center" : "gap-3 px-3 py-2.5",
                  active
                    ? "bg-orange-400/[0.11] text-orange-200 shadow-[inset_0_0_0_1px_rgba(251,146,60,0.15)]"
                    : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
                )}
              >
                <Icon className={cn("h-[18px] w-[18px] shrink-0", active && "text-orange-300")} strokeWidth={1.8} />
                {!collapsed ? (
                  <span className="min-w-0">
                    <span className="block text-sm font-medium">{item.label}</span>
                    <span className={cn("mt-0.5 block truncate text-[11px]", active ? "text-orange-200/60" : "text-slate-600 group-hover:text-slate-500")}>{item.description}</span>
                  </span>
                ) : null}
              </Link>

              {active && !collapsed && item.children?.length ? (
                <div
                  aria-label={`${item.label} workspace navigation`}
                  className="ml-[1.3rem] mt-1 space-y-0.5 border-l border-orange-300/15 pl-4"
                >
                  {item.children.map((child) => {
                    const childActive = isLifecyclePathActive(pathname, child.href);
                    const childModule = moduleForConsolePath(child.href);
                    const notLicensed = !moduleLicensed(modules, childModule);
                    return (
                      <Link
                        key={child.href}
                        href={child.href}
                        aria-current={childActive ? "page" : undefined}
                        title={notLicensed ? `${child.description} (not licensed)` : child.description}
                        data-licensed={notLicensed ? "false" : undefined}
                        className={cn(
                          "relative block rounded-lg px-3 py-2 text-xs transition",
                          childActive
                            ? "bg-white/[0.05] font-semibold text-orange-100"
                            : "text-slate-500 hover:bg-white/[0.035] hover:text-slate-200",
                          notLicensed && "opacity-50",
                        )}
                      >
                        {childActive ? <span className="absolute -left-[1.08rem] top-1/2 h-1.5 w-1.5 -translate-y-1/2 rounded-full bg-orange-300" /> : null}
                        {child.label}
                        {notLicensed ? <span className="ml-1.5 text-[10px] uppercase tracking-[0.08em] text-slate-600">Not licensed</span> : null}
                      </Link>
                    );
                  })}
                </div>
              ) : null}
            </div>
          );
        })}
        {deceive ? (
          <Link
            href="/deception"
            data-ui="sidebar-deception"
            title={collapsed ? "Deceive" : undefined}
            aria-current={inDeception ? "page" : undefined}
            className={cn(
              "group flex items-center rounded-xl transition",
              collapsed ? "mx-auto h-11 w-11 justify-center" : "gap-3 px-3 py-2.5",
              inDeception
                ? "bg-orange-400/[0.11] text-orange-200 shadow-[inset_0_0_0_1px_rgba(251,146,60,0.15)]"
                : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
            )}
          >
            <Radar className={cn("h-[18px] w-[18px] shrink-0", inDeception && "text-orange-300")} strokeWidth={1.8} />
            {!collapsed ? (
              <span className="min-w-0">
                <span className="block text-sm font-medium">Deceive</span>
                <span className="mt-0.5 block truncate text-[11px] text-slate-600 group-hover:text-slate-500">Decoy tools and credentials</span>
              </span>
            ) : null}
          </Link>
        ) : null}
        {providerOperator ? (
          <Link
            href="/provider"
            data-ui="sidebar-provider"
            title={collapsed ? "Provider console" : undefined}
            aria-current={inProvider ? "page" : undefined}
            className={cn(
              "group flex items-center rounded-xl transition",
              collapsed ? "mx-auto h-11 w-11 justify-center" : "gap-3 px-3 py-2.5",
              inProvider
                ? "bg-orange-400/[0.11] text-orange-200 shadow-[inset_0_0_0_1px_rgba(251,146,60,0.15)]"
                : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
            )}
          >
            <Building2 className={cn("h-[18px] w-[18px] shrink-0", inProvider && "text-orange-300")} strokeWidth={1.8} />
            {!collapsed ? (
              <span className="min-w-0">
                <span className="block text-sm font-medium">Provider console</span>
                <span className="mt-0.5 block truncate text-[11px] text-slate-600 group-hover:text-slate-500">Customer tenants and their health</span>
              </span>
            ) : null}
          </Link>
        ) : null}
        {/* FTR: Settings in the main menu, after the areas; open (and marked) on every Settings page. */}
        <Link
          href={SETTINGS_ENTRY.href}
          title={collapsed ? SETTINGS_ENTRY.label : undefined}
          aria-current={inSettings ? "page" : undefined}
          className={cn(
            "group flex items-center rounded-xl transition",
            collapsed ? "mx-auto h-11 w-11 justify-center" : "gap-3 px-3 py-2.5",
            inSettings
              ? "bg-orange-400/[0.11] text-orange-200 shadow-[inset_0_0_0_1px_rgba(251,146,60,0.15)]"
              : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100",
          )}
        >
          <Settings className={cn("h-[18px] w-[18px] shrink-0", inSettings && "text-orange-300")} strokeWidth={1.8} />
          {!collapsed ? (
            <span className="min-w-0">
              <span className="block text-sm font-medium">{SETTINGS_ENTRY.label}</span>
              <span className={cn("mt-0.5 block truncate text-[11px]", inSettings ? "text-orange-200/60" : "text-slate-600 group-hover:text-slate-500")}>People, records and the system</span>
            </span>
          ) : null}
        </Link>
        {/* This build's version under Settings, opening Settings → Updates: the version running, the newest one
            published, Update now and auto-update. */}
        <Link
          href="/settings/updates"
          data-ui="sidebar-version"
          title={collapsed ? `${version}: updates` : "Updates: the version running and the newest one"}
          aria-label={`Hawk AI version ${version}: updates`}
          className={cn(
            "block rounded-lg font-mono text-[11px] text-slate-500 transition hover:bg-white/[0.04] hover:text-orange-200",
            collapsed ? "mx-auto w-11 py-1 text-center text-[9px]" : "ml-[2.6rem] px-2 py-1",
          )}
        >
          {collapsed ? version.replace(/^HK-/, "") : version}
        </Link>
      </nav>

      <div className="mt-auto pt-4">
        <div className="border-t border-white/[0.06] pt-4">
          <button
            type="button"
            onClick={() => setMoreOpen((current) => !current)}
            className={cn(
              "flex w-full items-center rounded-xl text-slate-400 transition hover:bg-white/[0.04] hover:text-white",
              collapsed ? "h-11 justify-center" : "justify-between px-3 py-2.5",
            )}
            aria-expanded={moreOpen}
          >
            <span className="flex items-center gap-3">
              <MoreHorizontal className="h-[18px] w-[18px]" />
              {!collapsed ? <span className="text-sm font-medium">Specialist tools</span> : null}
            </span>
            {!collapsed ? <ChevronDown className={cn("h-4 w-4 transition", moreOpen && "rotate-180")} /> : null}
          </button>
          {moreOpen && !collapsed ? (
            <div ref={specialistRef} data-ui="specialist-tools" className="mt-2 rounded-xl border border-white/[0.07] bg-[#0d1118] p-2 shadow-2xl">
              {specialistLinks}
            </div>
          ) : null}
          {showLogs ? (
            <Link
              href="/logs"
              data-ui="sidebar-logs"
              title={collapsed ? "Logs: download for troubleshooting" : undefined}
              aria-current={inLogs ? "page" : undefined}
              className={cn(
                "mt-1 flex items-center rounded-xl transition",
                collapsed ? "mx-auto h-11 w-11 justify-center" : "gap-3 px-3 py-2.5",
                inLogs ? "bg-orange-400/[0.11] text-orange-200" : "text-slate-400 hover:bg-white/[0.04] hover:text-white",
              )}
            >
              <ScrollText className="h-[18px] w-[18px] shrink-0" strokeWidth={1.8} />
              {!collapsed ? <span className="text-sm font-medium">Logs</span> : null}
            </Link>
          ) : null}
        </div>
      </div>
      </div>

      {/* Collapsed menu: the list opens beside it, outside the scrolling part so it is never cut off, and scrolls
          itself when it is taller than the window. */}
      {moreOpen && collapsed ? (
        <div
          data-ui="specialist-tools"
          className="absolute bottom-4 left-[4.75rem] z-50 max-h-[calc(100vh-2rem)] w-72 overflow-y-auto rounded-xl border border-white/[0.07] bg-[#0d1118] p-2 shadow-2xl"
        >
          {specialistLinks}
        </div>
      ) : null}
    </aside>
  );
}
