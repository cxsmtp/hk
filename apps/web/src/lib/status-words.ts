/**
 * Status words as a person reads them: "no_data" → "No scan yet", "drift_detected" → "Drift detected". Pages show
 * these instead of the API's enum values in capitals ("NO_DATA").
 */
const KNOWN: Record<string, string> = {
  no_data: "No scan yet",
  not_started: "Not started",
  queued: "Waiting to start",
  running: "Running",
  completed: "Completed",
  complete: "Completed",
  succeeded: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
  partially_complete: "Partly completed",
};

export function readableStatus(value: string | null | undefined, fallback = "Unknown"): string {
  const text = String(value || "").trim();
  if (!text || text.toLowerCase() === "unknown") return fallback;
  const known = KNOWN[text.toLowerCase()];
  if (known) return known;
  const words = text.replace(/[._-]+/g, " ").toLowerCase();
  return `${words[0].toUpperCase()}${words.slice(1)}`;
}
