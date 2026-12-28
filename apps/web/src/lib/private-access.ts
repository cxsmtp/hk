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

/** What the gate really does on this server (the API checks the proxy's configuration, not only the setting). */
export type PrivateAccessStatus = "on" | "off" | "not_enforced" | "not_supported" | "misconfigured";

export type PrivateAccessView = {
  enabled: boolean;
  status: PrivateAccessStatus;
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

/** The status panel's label and explanation. Only "on" means requests are really being checked. */
export function gateStatusText(status: PrivateAccessStatus): { label: string; text: string } {
  switch (status) {
    case "on":
      return {
        label: "on",
        text: "Every request to this server is checked first: a browser that is not approved sees only a page asking for approval, before Hawk AI's own sign-in. Approved devices stay approved for 180 days.",
      };
    case "not_enforced":
      return {
        label: "not enforced",
        text: "HAWK_PRIVATE_GATE is on, but this server's proxy does not check requests yet: until it does, anyone who can reach the server sees Hawk AI's sign-in. Restart Hawk AI so the proxy picks up its configuration.",
      };
    case "not_supported":
      return { label: "not supported", text: "Private access is not supported on Kubernetes: its state is kept on one server. Restrict access at your ingress instead." };
    case "misconfigured":
      return { label: "misconfigured", text: "HAWK_PRIVATE_GATE must be on or off. Hawk AI refuses to start with any other value." };
    default:
      return {
        label: "off",
        text: "Private access is off on this server. It is turned on where Hawk AI is installed (HAWK_PRIVATE_GATE=on), for an installation only its administrators should reach.",
      };
  }
}
