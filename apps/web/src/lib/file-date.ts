/**
 * The date in a downloaded file's name: the day on this computer's own calendar (YYYY-MM-DD), not UTC's, so an export
 * made at 02:20 in Dubai on 11 December is named 2026-12-11, not 2026-12-10. Settings → Audit log, Updates, Backups &
 * health and People use it.
 */
export function localFileDate(now: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}
