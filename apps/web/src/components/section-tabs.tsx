"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { isLifecyclePathActive, sectionTabsFor } from "@/lib/navigation";
import { cn } from "@/lib/utils";

/** The tabs of the section this page belongs to (lib/navigation.ts SECTION_TABS), above the page; none elsewhere. */
export function SectionTabs() {
  const pathname = usePathname() || "";
  const group = sectionTabsFor(pathname);
  if (!group) return null;
  return (
    <nav data-ui="section-tabs" aria-label={`${group.label} pages`} className="mb-4 overflow-x-auto">
      <ul className="flex min-w-max gap-1 border-b border-white/[0.07]">
        {group.tabs.map((tab) => {
          const current = isLifecyclePathActive(pathname, tab.href);
          return (
            <li key={tab.href}>
              <Link
                href={tab.href}
                aria-current={current ? "page" : undefined}
                className={cn(
                  "-mb-px block whitespace-nowrap border-b-2 px-3 py-2 text-xs font-medium transition",
                  current ? "border-orange-300 text-orange-100" : "border-transparent text-slate-400 hover:text-slate-100",
                )}
              >
                {tab.label}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
