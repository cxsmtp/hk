/**
 * Settings → Alert destinations, SIEM streaming and Scheduled reports (apps/api/app/api/routers/notifications.py):
 * the request bodies the pages send and the words they show, kept here so they are tested without a browser.
 */

/** A recipient list typed as one box: commas, semicolons, spaces or new lines; each address once, in the order typed. */
export function parseRecipients(text) {
  const seen = new Set();
  const out = [];
  for (const part of String(text || "").split(/[\s,;]+/)) {
    const address = part.trim();
    if (!address) continue;
    const key = address.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(address);
  }
  return out;
}

/** The same shape check as the server's (app/services/mailer.py EMAIL): the server decides, this only warns early. */
export function invalidRecipients(list) {
  return list.filter((address) => !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(address));
}

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
export const weekdays = () => WEEKDAYS.slice();

const two = (n) => String(n).padStart(2, "0");

/** "Every Monday at 06:00 UTC", "Daily at 07:00 UTC", "On day 1 of each month at 06:00 UTC". */
export function scheduleText(schedule) {
  const at = `${two(schedule.hourUtc ?? 0)}:00 UTC`;
  if (schedule.frequency === "daily") return `Daily at ${at}`;
  if (schedule.frequency === "monthly") return `On day ${schedule.dayOfMonth ?? 1} of each month at ${at}`;
  return `Every ${WEEKDAYS[schedule.weekday ?? 0] ?? WEEKDAYS[0]} at ${at}`;
}

/** The body that adds an alert destination; the address is sent only when typed (an edit keeps the saved one). */
export function destinationBody({ kind, name, url, eventTypes, minSeverity, enabled = true }) {
  const body = { name: String(name || "").trim(), eventTypes: [...(eventTypes || [])], minSeverity: minSeverity || "medium", enabled: Boolean(enabled) };
  if (kind) body.kind = kind;
  const address = String(url || "").trim();
  if (address) body.url = address;
  return body;
}

/** Which form fields each SIEM target has; secrets are written only, never shown back. */
export const SIEM_FIELDS = {
  syslog: [
    { key: "host", label: "Collector host", placeholder: "siem.example.com" },
    { key: "port", label: "Port", placeholder: "6514", type: "number" },
    { key: "format", label: "Format", options: ["cef", "json"] },
    { key: "hostname", label: "Host name in each message (optional)", placeholder: "hawk-ai" },
    { key: "server_fingerprint", label: "Server certificate SHA-256 fingerprint (optional pin)", placeholder: "AB:CD:…" },
    { key: "ca_pem", label: "CA certificate, PEM (pins the collector's issuer; empty uses the system's)", multiline: true },
    { key: "client_cert_pem", label: "Client certificate, PEM (optional, for mutual TLS)", multiline: true },
    { key: "client_key_pem", label: "Client private key, PEM", multiline: true, secret: "hasClientKey" },
  ],
  splunk_hec: [
    { key: "url", label: "HEC address", placeholder: "https://http-inputs-acme.splunkcloud.com" },
    { key: "token", label: "HEC token", secret: "hasToken" },
    { key: "index", label: "Index (optional)", placeholder: "hawk" },
    { key: "sourcetype", label: "Source type", placeholder: "hawk:audit" },
  ],
  sentinel: [
    { key: "directory_id", label: "Directory (tenant) ID" },
    { key: "client_id", label: "Application (client) ID" },
    { key: "client_secret", label: "Client secret", secret: "hasClientSecret" },
    { key: "dce_url", label: "Data collection endpoint (logs ingestion)", placeholder: "https://hawk-abcd.westeurope-1.ingest.monitor.azure.com" },
    { key: "dcr_id", label: "Data collection rule immutable ID", placeholder: "dcr-0123456789abcdef0123456789abcdef" },
    { key: "stream_name", label: "Stream name", placeholder: "Custom-HawkAI_CL" },
  ],
};

/**
 * A SIEM stream's config from the form: empty secrets are left out (the saved one stays), the port is a number,
 * and fields the target does not have are dropped.
 */
export function siemConfig(kind, values) {
  const config = {};
  for (const field of SIEM_FIELDS[kind] || []) {
    const raw = values?.[field.key];
    if (raw === undefined || raw === null) continue;
    const value = typeof raw === "string" ? raw.trim() : raw;
    if (field.secret && !value) continue;
    if (field.type === "number") {
      if (value === "") continue;
      config[field.key] = Number(value);
      continue;
    }
    config[field.key] = value;
  }
  return config;
}

/** "Up to date", "12 events behind", "Failing: …", "Paused". */
export function streamState(stream) {
  if (!stream.enabled) return { tone: "", text: "Paused" };
  if (stream.status === "failing") return { tone: "bad", text: `Failing (${stream.consecutiveFailures} in a row)` };
  if (!stream.backlog) return { tone: "ok", text: "Up to date" };
  return { tone: "warn", text: `${stream.backlog.toLocaleString("en")} event${stream.backlog === 1 ? "" : "s"} behind` };
}

/** A delivery's state as the console words it. */
export function deliveryState(delivery) {
  if (delivery.status === "delivered") return { tone: "ok", text: "Delivered" };
  if (delivery.status === "failed") return { tone: "bad", text: `Failed after ${delivery.attempts} attempt${delivery.attempts === 1 ? "" : "s"}` };
  return { tone: "warn", text: delivery.attempts ? `Retrying (attempt ${delivery.attempts + 1})` : "Queued" };
}
