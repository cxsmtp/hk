/** Settings → Private access (HK-00.03.83): the private access gate's state (apps/api/app/api/routers/private_gate.py). */

export type PrivateAccessDevice = {
  id: string;
  name: string;
  user_agent?: string;
  ip?: string;
  approved_at?: number;
  approved_by?: string;
  last_seen_at?: number;
  expires_at?: number;
  current: boolean;
};

export type PrivateAccessRequest = {
  id: string;
  code: string;
  user_agent?: string;
  ip?: string;
  created_at?: number;
  expires_at?: number;
  status: string;
};

export type PrivateAccessView = {
  enabled: boolean;
  devices: PrivateAccessDevice[];
  pending: PrivateAccessRequest[];
  enrolment_open_until: number | null;
  setup_code_pending: boolean;
};

/** Enrolment windows an administrator can open (minutes): at most 24 hours, as the API allows. */
export const ENROLMENT_CHOICES: { minutes: number; label: string }[] = [
  { minutes: 60, label: "1 hour" },
  { minutes: 240, label: "4 hours" },
  { minutes: 1440, label: "24 hours" },
];

/** A gate timestamp (seconds since 1970) for people. */
export function gateTime(seconds?: number | null): string {
  if (!seconds) return "—";
  return new Date(seconds * 1000).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

/** Whether an enrolment window is open now. */
export function enrolmentOpen(view: Pick<PrivateAccessView, "enrolment_open_until"> | null, now: number = Date.now()): boolean {
  return Boolean(view?.enrolment_open_until && view.enrolment_open_until * 1000 > now);
}
