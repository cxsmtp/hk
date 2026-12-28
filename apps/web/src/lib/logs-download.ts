// Logs → Download: the choices and the file name, kept free of React so the node tests can check them.

export const LOG_DAY_CHOICES = [1, 3, 7, 15] as const;
export const DEFAULT_LOG_DAYS = 15;

/** 1, 3, 7 or 15: anything else becomes the nearest choice not above it, never above 15. */
export function clampLogDays(value: unknown): number {
  const days = Math.floor(Number(value));
  if (!Number.isFinite(days)) return DEFAULT_LOG_DAYS;
  if (days <= 1) return 1;
  if (days >= 15) return 15;
  return [...LOG_DAY_CHOICES].reverse().find((choice) => choice <= days) ?? 1;
}

export function logDaysLabel(days: number): string {
  return days === 1 ? "Last 24 hours" : `Last ${days} days`;
}

/** The server's file name from Content-Disposition, or one made here. */
export function logsFileName(disposition: string | null, days: number, now = new Date()): string {
  const match = /filename="?([^";]+)"?/i.exec(disposition || "");
  if (match && /^hawk-ai-logs-[A-Za-z0-9-]+\.zip$/.test(match[1])) return match[1];
  const stamp = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return `hawk-ai-logs-${stamp}-${clampLogDays(days)}d.zip`;
}

export const LOGS_PERMISSION = "logs.download";

export function canDownloadLogs(permissions: string[] | null | undefined): boolean {
  return Boolean(permissions?.includes(LOGS_PERMISSION));
}
