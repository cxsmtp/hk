"use client";

import { useCallback, useEffect, useState } from "react";

import { saveBlob } from "@/components/licence-tools";
import { PageSection } from "@/components/page-section";
import { api } from "@/lib/api";
import { errorMessageFrom, graceLine, LICENCE_MODULES, shortDate, usageLine } from "@/lib/licence";
import type { LicenceModules, LicenceUsage, LicenceUsageView, LicensedPerson } from "@/lib/licence";
import { errorBody } from "@/lib/api-error";

/**
 * Settings → Licence, v3 (https://docs.cyquake.com/t/licence): the modules the licence turns on, and the licensed users: people
 * seen using AI through Hawk AI in the last 30 days against the licence's number, what is left to deploy, the grace
 * period when over it, the 90-day trend, people whose seats free up soon or have been released, the top teams and
 * the CSV export. Owners and admins (GET /licence/usage).
 */
export function LicenceModulesList({ modules }: { modules: LicenceModules | null | undefined }) {
  if (!modules) return null;
  return (
    <ul className="grid gap-2 sm:grid-cols-2" data-ui="licence-modules">
      {LICENCE_MODULES.map((module) => {
        const on = modules[module.id] !== false;
        return (
          <li key={module.id} className="rounded-lg border border-white/[0.07] px-3 py-2 text-sm" data-module={module.id} data-licensed={on ? "true" : "false"}>
            <span className={`mr-2 inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.08em] ${on ? "bg-emerald-500/15 text-emerald-300" : "bg-white/[0.06] text-slate-500"}`}>
              {on ? "On" : "Not licensed"}
            </span>
            <strong className={on ? "text-slate-100" : "text-slate-400"}>{module.label}</strong>
            <span className="mt-0.5 block text-xs text-slate-500">{module.description}</span>
          </li>
        );
      })}
    </ul>
  );
}

function UsageBar({ usage }: { usage: LicenceUsage }) {
  if (usage.cap == null) return null;
  const percent = Math.min(100, Math.round((usage.used * 100) / Math.max(1, usage.cap)));
  const tone = usage.level === "over" ? "bg-red-400" : usage.level === "grace" || usage.level === "near" ? "bg-amber-300" : "bg-emerald-400";
  return (
    <div
      className="h-2.5 w-full overflow-hidden rounded-full bg-white/[0.07]"
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={usage.cap}
      aria-valuenow={usage.used}
      aria-label="Licensed users in use"
    >
      <div className={`h-full rounded-full ${tone}`} style={{ width: `${percent}%` }} />
    </div>
  );
}

/** The last 90 days: a bar per day (in grace: amber), the licence's number as a line. */
function Trend({ trend }: { trend: LicenceUsageView["trend"] }) {
  if (!trend.length) return <p className="text-xs text-slate-500">The trend starts today: a point is kept each day.</p>;
  const width = 360;
  const height = 80;
  const max = Math.max(1, ...trend.map((d) => Math.max(d.used, d.cap ?? 0)));
  const step = width / Math.max(trend.length, 30);
  const cap = trend[trend.length - 1].cap;
  const capY = cap != null ? height - (cap / max) * (height - 4) : null;
  return (
    <figure className="min-w-0">
      <svg viewBox={`0 0 ${width} ${height}`} className="h-24 w-full max-w-xl" role="img" aria-label={`Licensed users each day, ${trend[0].day} to ${trend[trend.length - 1].day}`}>
        {trend.map((d, i) => {
          const h = Math.max(1, (d.used / max) * (height - 4));
          return (
            <rect key={d.day} x={i * step + 0.5} y={height - h} width={Math.max(1, step - 1)} height={h} className={d.inGrace ? "fill-amber-300" : "fill-orange-300/70"}>
              <title>{`${d.day}: ${d.used}${d.cap != null ? ` of ${d.cap}` : ""}`}</title>
            </rect>
          );
        })}
        {capY != null ? <line x1={0} x2={width} y1={capY} y2={capY} className="stroke-slate-400" strokeDasharray="4 3" strokeWidth={1} /> : null}
      </svg>
      <figcaption className="text-[11px] text-slate-500">
        {trend[0].day} – {trend[trend.length - 1].day}
        {cap != null ? " · dashed line: the licence's number" : ""}
      </figcaption>
    </figure>
  );
}

function People({ people, empty, when }: { people: LicensedPerson[]; empty: string; when: (p: LicensedPerson) => string }) {
  if (!people.length) return <p className="text-xs text-slate-500">{empty}</p>;
  return (
    <ul className="space-y-1 break-words text-xs text-slate-300">
      {people.slice(0, 25).map((person) => (
        <li key={person.email}>
          <strong className="font-medium text-slate-200">{person.email}</strong>
          {person.team ? ` · ${person.team}` : ""} · {when(person)}
        </li>
      ))}
      {people.length > 25 ? <li className="text-slate-500">and {people.length - 25} more (in the CSV export)</li> : null}
    </ul>
  );
}

export function LicenceUsageSection() {
  const [view, setView] = useState<LicenceUsageView | null>(null);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setView(await api.getLicenceUsage());
      setProblem("");
    } catch (error) {
      setProblem(errorMessageFrom(errorBody(error), "The licensed users are unavailable."));
    }
  }, []);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  async function exportCsv() {
    setBusy(true);
    try {
      saveBlob(await api.downloadLicenceUsageCsv(), "hawk-ai-licensed-users.csv");
    } catch (error) {
      setProblem(errorMessageFrom(errorBody(error), "The CSV could not be downloaded."));
    } finally {
      setBusy(false);
    }
  }

  const usage = view?.usage;
  return (
    <PageSection
      title="Licensed users"
      description="A licensed user is a person seen using AI through Hawk AI (the browser extension or the gateway) in the last 30 days. The desktop guard is in Preview — not yet available for download. Administrators who do not use AI, and application keys, are not counted."
    >
      {problem ? <p className="text-sm text-red-400">{problem}</p> : null}
      {!view && !problem ? <p className="text-sm text-slate-500">Loading…</p> : null}
      {view && usage ? (
        <div className="space-y-5" data-ui="licence-usage">
          <div className="space-y-2">
            <p className="text-sm font-semibold text-slate-100" data-ui="licence-usage-line">{usageLine(usage)}</p>
            <UsageBar usage={usage} />
            {graceLine(usage) ? (
              <p className={`text-sm ${usage.level === "over" ? "text-red-300" : "text-amber-300"}`} data-ui="licence-grace">{graceLine(usage)}</p>
            ) : usage.cap != null ? (
              <p className="text-xs text-slate-500">Over the number, up to 10% more people are admitted for 7 days while you get a licence with more users; after that, people beyond it are told the licence is full.</p>
            ) : null}
          </div>
          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">Last 90 days</h3>
            <Trend trend={view.trend} />
          </div>
          {view.topTeams.length ? (
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">Top teams</h3>
              <ul className="space-y-1 text-xs text-slate-300">
                {view.topTeams.map((team) => (
                  <li key={team.team}>
                    {team.team}: {team.users}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <div className="grid gap-5 md:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">Quiet for 14 days or more</h3>
              <People people={view.quiet} empty="Everyone counted has used AI in the last 14 days." when={(p) => `last seen ${shortDate(p.lastSeen)}, seat frees on ${shortDate(p.seatFreesOn)}`} />
            </div>
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">Inactive over 30 days (seat released)</h3>
              <People people={view.inactive} empty="Nobody: no seat has been released yet." when={(p) => `last seen ${shortDate(p.lastSeen)}`} />
            </div>
          </div>
          <button
            type="button"
            data-ui="licence-usage-csv"
            onClick={exportCsv}
            disabled={busy}
            className="min-h-[38px] rounded-lg border border-white/[0.12] px-4 text-sm font-semibold text-slate-200 hover:bg-white/[0.06] disabled:opacity-60"
          >
            Export licensed users (CSV)
          </button>
        </div>
      ) : null}
    </PageSection>
  );
}
