/**
 * The console's own security headers, sent with every page by src/middleware.ts (the front proxy adds nosniff,
 * X-Frame-Options and Referrer-Policy to everything, app/services/https_proxy.py).
 *
 * Content-Security-Policy: scripts only from this origin and only the ones the server marked with this response's
 * nonce (Next.js puts it on its own scripts, app/layout.tsx on the theme script); 'strict-dynamic' lets those load the
 * page's other chunks. Styles allow inline: React's style attributes and the toasts' style tag need it, and a nonce
 * cannot cover attributes. Requests go to this origin only (the API is /api behind the proxy), or to the API's own
 * address when the console was built with one (NEXT_PUBLIC_API_URL).
 */

/** What the console never asks the browser for. */
export const PERMISSIONS_POLICY = [
  "accelerometer=()",
  "autoplay=()",
  "camera=()",
  "display-capture=()",
  "geolocation=()",
  "gyroscope=()",
  "magnetometer=()",
  "microphone=()",
  "midi=()",
  "payment=()",
  "usb=()",
  "serial=()",
  "hid=()",
  "bluetooth=()",
  "xr-spatial-tracking=()",
  "interest-cohort=()",
  "browsing-topics=()",
].join(", ");

const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

/** Origins besides this one that the console calls: none for a path ("/api"), else the API's origin (with its loopback
 * spellings, as lib/api-url.ts swaps them to the page's own). */
export function apiOrigins(apiUrl) {
  const raw = String(apiUrl || "").trim();
  if (!raw || /^\/(?!\/)/.test(raw)) return [];
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return [];
    if (LOOPBACK.includes(url.hostname)) {
      return LOOPBACK.map((host) => `${url.protocol}//${host}${url.port ? `:${url.port}` : ""}`);
    }
    return [url.origin];
  } catch {
    return [];
  }
}

/** A fresh nonce for one response (Web Crypto: the middleware runs on the edge runtime). */
export function makeNonce() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text);
}

/** The Content-Security-Policy for one page. ``dev``: next dev's fast refresh needs eval and its own websocket. */
export function contentSecurityPolicy({ nonce, apiUrl = "", dev = false }) {
  const api = apiOrigins(apiUrl);
  const script = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'", ...(dev ? ["'unsafe-eval'"] : [])];
  const connect = ["'self'", ...api, ...(dev ? ["ws:", "wss:"] : [])];
  const directives = [
    ["default-src", ["'self'"]],
    ["script-src", script],
    ["style-src", ["'self'", "'unsafe-inline'"]],
    ["img-src", ["'self'", "data:", "blob:", ...api]],
    ["font-src", ["'self'", "data:"]],
    ["connect-src", connect],
    ["worker-src", ["'self'", "blob:"]],
    ["manifest-src", ["'self'"]],
    ["media-src", ["'self'"]],
    ["object-src", ["'none'"]],
    ["base-uri", ["'self'"]],
    ["form-action", ["'self'"]],
    ["frame-ancestors", ["'none'"]],
  ];
  return directives.map(([name, values]) => `${name} ${values.join(" ")}`).join("; ");
}
