/** Types for notifications.mjs (Settings → Alert destinations, SIEM streaming, Scheduled reports). */
export function parseRecipients(text: string): string[];
export function invalidRecipients(list: readonly string[]): string[];
export function weekdays(): string[];
export function scheduleText(schedule: { frequency: string; weekday?: number; dayOfMonth?: number; hourUtc?: number }): string;
export function destinationBody(input: { kind?: string; name: string; url?: string; eventTypes: readonly string[]; minSeverity: string; enabled?: boolean }): {
  kind?: string;
  name: string;
  url?: string;
  eventTypes: string[];
  minSeverity: string;
  enabled: boolean;
};

export type SiemKind = "syslog" | "splunk_hec" | "sentinel";
export type SiemField = { key: string; label: string; placeholder?: string; type?: "number"; options?: string[]; multiline?: boolean; secret?: string };
export const SIEM_FIELDS: Record<SiemKind, SiemField[]>;
export function siemConfig(kind: string, values: Record<string, string | number | undefined>): Record<string, string | number>;

export type Tone = "" | "ok" | "warn" | "bad";
export function streamState(stream: SiemStream): { tone: Tone; text: string };
export function deliveryState(delivery: AlertDelivery): { tone: Tone; text: string };

export type AlertDestination = {
  id: string;
  kind: string;
  kindLabel: string;
  name: string;
  enabled: boolean;
  address: string;
  eventTypes: string[];
  minSeverity: string;
  lastDeliveryAt: string | null;
  lastStatus: string;
  lastError: string;
  hasSigningSecret: boolean;
  createdAt: string | null;
  createdBy: string;
  queue?: { pending: number; failed: number; delivered: number };
};

export type AlertDelivery = {
  id: string;
  destinationId: string;
  eventType: string;
  severity: string;
  title: string;
  occurrences: number;
  status: "pending" | "delivered" | "failed";
  attempts: number;
  nextAttemptAt: string | null;
  lastError: string;
  lastHttpStatus: number | null;
  deliveredAt: string | null;
  createdAt: string | null;
  isTest: boolean;
};

export type AlertsView = {
  destinations: AlertDestination[];
  eventTypes: { id: string; label: string; severity: string; help: string }[];
  severities: string[];
  kinds: { id: string; label: string }[];
  deliveries: AlertDelivery[];
  failed: AlertDelivery[];
  limits: { destinations: number; groupWindowMinutes: number; rateLimit: number; attempts: number; replayWindowSeconds: number };
  installationEvents: boolean;
  /** Whether the worker is sending alerts (it runs every minute). */
  sender?: { lastRunAt: string; running: boolean; message: string };
};

export type SiemStream = {
  id: string;
  kind: SiemKind;
  kindLabel: string;
  name: string;
  enabled: boolean;
  config: Record<string, string | number | boolean>;
  cursor: number;
  head: number;
  backlog: number;
  sent: number;
  status: string;
  consecutiveFailures: number;
  lastSentAt: string | null;
  lastAttemptAt: string | null;
  nextAttemptAt: string | null;
  lastError: string;
  createdAt: string | null;
  createdBy: string;
};

export type SiemView = {
  streams: SiemStream[];
  kinds: { id: SiemKind; label: string }[];
  formats: string[];
  limits: { streams: number; batch: number };
  defaults: { sourcetype: string; streamName: string; port: number };
};

export type ReportSchedule = {
  id: string;
  name: string;
  report: string;
  reportLabel: string;
  format: string;
  frequency: string;
  weekday: number;
  dayOfMonth: number;
  hourUtc: number;
  recipients: string[];
  enabled: boolean;
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastStatus: string;
  lastError: string;
  createdBy: string;
};

export type ReportSchedulesView = {
  schedules: ReportSchedule[];
  reports: { id: string; label: string; allowed: boolean }[];
  formats: string[];
  frequencies: string[];
  limits: { recipients: number; schedules: number };
  email: { configured: boolean; verified: boolean };
};
