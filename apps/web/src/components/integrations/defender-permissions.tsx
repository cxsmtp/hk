"use client";

import { CheckCircle2, CircleDashed, ExternalLink, MinusCircle, XCircle } from "lucide-react";

import { defenderMissing, defenderPermissionsByApi, defenderRowState, type DefenderPermission, type DefenderStatus } from "@/lib/defender-status";
import { cn } from "@/lib/utils";

const WHERE: Record<string, string> = {
  "Microsoft Graph": "API permissions → Add a permission → Microsoft Graph → Application permissions",
  WindowsDefenderATP: "API permissions → Add a permission → APIs my organization uses → WindowsDefenderATP → Application permissions",
};

/** The permissions to add to the app registration, from the catalog's one list (HK-00.03.71). */
export function DefenderPermissionList({ permissions }: { permissions: DefenderPermission[] | undefined }) {
  const groups = defenderPermissionsByApi(permissions);
  if (!groups.length) return null;
  return (
    <ul className="mt-2 space-y-1.5" data-ui="defender-permission-list">
      {groups.map((group) => (
        <li key={group.api}>
          <span className="font-semibold text-slate-200">{group.api}</span>
          <span className="text-slate-500"> ({WHERE[group.api] ?? "Application permissions"}): </span>
          {group.required.map((permission, index) => (
            <span key={permission}>
              {index ? ", " : ""}
              <span className="font-mono text-cyan-100">{permission}</span>
            </span>
          ))}
          {group.optional.length ? (
            <>
              {group.required.length ? "; optional " : "optional "}
              {group.optional.map((permission, index) => (
                <span key={permission}>
                  {index ? ", " : ""}
                  <span className="font-mono text-cyan-100">{permission}</span>
                </span>
              ))}
            </>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

const TONE_ICON = {
  ok: CheckCircle2,
  missing: XCircle,
  partial: CircleDashed,
  off: MinusCircle,
  unknown: CircleDashed,
} as const;

const TONE_CLASS = {
  ok: "text-emerald-200",
  missing: "text-rose-200",
  partial: "text-amber-200",
  off: "text-slate-500",
  unknown: "text-slate-400",
} as const;

/** What the last pull found, per permission, with the admin-consent link when something is missing. */
export function DefenderPermissionStatus({ status }: { status: DefenderStatus | null }) {
  if (!status) return null;
  const missing = defenderMissing(status);
  return (
    <div className="mt-3 border border-[#273045] bg-[#0b1018] p-3" data-ui="defender-permission-status">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs font-semibold text-slate-200">Permissions at the last pull · {status.cloud_label}</div>
        {status.admin_consent_url ? (
          <a href={status.admin_consent_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[11px] font-semibold text-cyan-200 underline decoration-cyan-300/40 underline-offset-4">
            Grant admin consent <ExternalLink className="h-3 w-3" aria-hidden="true" />
          </a>
        ) : null}
      </div>
      <ul className="mt-2 space-y-1">
        {status.permissions.map((row) => {
          const state = defenderRowState(row, status.endpoint_api);
          const Icon = TONE_ICON[state.tone];
          return (
            <li key={`${row.api}:${row.permission}`} className={cn("flex items-start gap-2 text-[11px] leading-5", TONE_CLASS[state.tone])}>
              <Icon className="mt-1 h-3 w-3 shrink-0" aria-hidden="true" />
              <span>
                <span className="font-mono">{row.permission}</span>
                <span className="text-slate-500"> · {row.label}{row.required ? "" : " (optional)"}: </span>
                {state.text}
              </span>
            </li>
          );
        })}
      </ul>
      {missing.length ? (
        <p className="mt-2 text-[11px] leading-5 text-amber-200" data-ui="defender-permission-next-step">
          Add {missing.join(", ")} to the app registration, then grant admin consent; the next pull (or Test connection) signs in again and reads them.
        </p>
      ) : null}
    </div>
  );
}
