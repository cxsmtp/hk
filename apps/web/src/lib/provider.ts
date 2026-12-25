/**
 * The provider console (HK-00.03.78, apps/api/app/api/routers/provider.py): types, the delegated session's switch of
 * the console's tenant, and small helpers the pages and tests share.
 *
 * Entering a customer tenant only changes which tenant the console asks for (the session's tenantId). The API
 * decides on every request, from its own record of the delegated session: this operator, this tenant, not ended,
 * not past its end. The tenant the operator came from is kept here so that Leave (or the end) brings them back.
 */

import { getSession, setSession } from "@/lib/auth";

export type ProviderSession = {
  id: string;
  tenantId: string;
  tenantName: string;
  operator: string;
  operatorName: string;
  reason: string;
  status: "pending" | "active" | "ended" | "denied" | "cancelled";
  minutes: number;
  requestedAt: string | null;
  decidedAt: string | null;
  startedAt: string | null;
  expiresAt: string | null;
  secondsLeft: number;
  endedAt: string | null;
  endedReason: string | null;
};

export type TenantHealth = {
  id: string;
  name: string;
  slug: string;
  active: boolean;
  installation: boolean;
  protectionMode: string;
  providerAccess: "always" | "approval" | "never";
  createdByProvider: boolean;
  people: number;
  seatCap: number | null;
  browsers: number;
  endpoints: number;
  openCritical: number;
  connectorErrors: number;
  lastActivity: string | null;
  providerSession: string | null;
  createdAt: string | null;
};

export type ProviderLicence = {
  active: boolean;
  reason?: string | null;
  until?: string | null;
  daysLeft?: number | null;
  warn?: boolean;
  licenceType?: string | null;
  maxTenants?: number | null;
  activeTenants: number;
  maxUsersPerTenant?: number | null;
};

export type ProviderOverview = { tenants: TenantHealth[]; licence: ProviderLicence; sessionMinutes: number[] };

export type ProviderAuditEntry = {
  id: string;
  at: string | null;
  action: string;
  actor: string;
  actorType: string;
  tenantId: string | null;
  resourceType: string;
  resourceId: string | null;
  route: string | null;
  method: string | null;
  status: number | null;
  outcome: string | null;
  reason: string | null;
};

export type ProviderAccessView = {
  access: "always" | "approval" | "never";
  modes: string[];
  createdByProvider: boolean;
  pending: ProviderSession[];
  active: ProviderSession[];
  recent: ProviderSession[];
  canChange: boolean;
};

export const ACCESS_LABELS: Record<string, string> = {
  always: "Always (sessions start at once)",
  approval: "Require approval (an owner or admin approves each session)",
  never: "Never (the provider cannot work in this tenant)",
};

const HOME_KEY = "hawk-provider-home";
export const PROVIDER_SESSION_EVENT = "hawk-provider-session";

/** mm:ss for the banner (hh:mm:ss past an hour). */
export function countdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds || 0));
  const two = (n: number) => String(n).padStart(2, "0");
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}:${two(m)}:${two(s % 60)}` : `${two(m)}:${two(s % 60)}`;
}

/** A reason the API accepts: 8 to 500 characters once trimmed. */
export function validReason(text: string): boolean {
  const trimmed = (text || "").trim();
  return trimmed.length >= 8 && trimmed.length <= 500;
}

/** Filters of the tenant table: by text (name or short name), status and attention needed. */
export function filterTenants(rows: TenantHealth[], query: string, state: "all" | "active" | "suspended" | "attention"): TenantHealth[] {
  const q = (query || "").trim().toLowerCase();
  return rows.filter((row) => {
    if (q && !row.name.toLowerCase().includes(q) && !row.slug.toLowerCase().includes(q)) return false;
    if (state === "active") return row.active;
    if (state === "suspended") return !row.active;
    if (state === "attention") return row.openCritical > 0 || row.connectorErrors > 0 || (row.seatCap != null && row.people >= row.seatCap);
    return true;
  });
}

type Home = { tenantId: string; userRole?: string };

function readHome(): Home | null {
  if (typeof window === "undefined") return null;
  try {
    const parsed = JSON.parse(window.localStorage.getItem(HOME_KEY) || "null") as Home | null;
    return parsed && typeof parsed.tenantId === "string" && parsed.tenantId ? parsed : null;
  } catch {
    return null;
  }
}

/** The tenant the operator is working in through a delegated session, if the console is switched to one. */
export function delegatedTenantId(): string | null {
  const home = readHome();
  const session = getSession();
  return home && session && session.tenantId !== home.tenantId ? session.tenantId : null;
}

/** Work in the customer tenant of an active session: the console asks for that tenant from now on. */
export function switchToDelegated(row: ProviderSession) {
  const session = getSession();
  if (!session || row.status !== "active") return;
  if (!readHome()) window.localStorage.setItem(HOME_KEY, JSON.stringify({ tenantId: session.tenantId, userRole: session.userRole }));
  setSession({ ...session, tenantId: row.tenantId, userRole: "provider_operator" });
  window.dispatchEvent(new Event(PROVIDER_SESSION_EVENT));
}

/** Back to the operator's own tenant (after Leave, or when the session ended). */
export function switchHome() {
  const home = readHome();
  const session = getSession();
  if (typeof window !== "undefined") window.localStorage.removeItem(HOME_KEY);
  if (home && session) setSession({ ...session, tenantId: home.tenantId, userRole: home.userRole });
  if (typeof window !== "undefined") window.dispatchEvent(new Event(PROVIDER_SESSION_EVENT));
}
