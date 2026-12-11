import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { apiOrigins, contentSecurityPolicy, makeNonce, PERMISSIONS_POLICY } from "../src/lib/security-headers.mjs";

// The console's own security headers (src/middleware.ts, lib/security-headers.mjs): a nonce-based CSP on every page,
// and the same Permissions-Policy as the front proxy (apps/api/app/services/https_proxy.py).
const source = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const directives = (policy) => Object.fromEntries(policy.split("; ").map((part) => {
  const [name, ...values] = part.split(" ");
  return [name, values];
}));

test("the production policy runs only this response's scripts and keeps the page out of frames", () => {
  const nonce = makeNonce();
  const csp = directives(contentSecurityPolicy({ nonce, apiUrl: "/api" }));
  assert.deepEqual(csp["default-src"], ["'self'"]);
  assert.deepEqual(csp["script-src"], ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"]);
  assert.ok(!csp["script-src"].includes("'unsafe-inline'") && !csp["script-src"].includes("'unsafe-eval'"));
  assert.deepEqual(csp["connect-src"], ["'self'"], "the API and its event streams are /api on this origin");
  assert.deepEqual(csp["img-src"], ["'self'", "data:", "blob:"]);
  assert.deepEqual(csp["frame-ancestors"], ["'none'"]);
  assert.deepEqual(csp["object-src"], ["'none'"]);
  assert.deepEqual(csp["base-uri"], ["'self'"]);
  assert.deepEqual(csp["form-action"], ["'self'"]);
});

test("each response gets a different nonce", () => {
  const seen = new Set(Array.from({ length: 50 }, () => makeNonce()));
  assert.equal(seen.size, 50);
  for (const nonce of seen) assert.match(nonce, /^[A-Za-z0-9+/]{22}==$/);
});

test("an API on another address is allowed for requests and images, and only in development is eval", () => {
  assert.deepEqual(apiOrigins("/api"), []);
  assert.deepEqual(apiOrigins("https://hawk.localhost:3443/api"), ["https://hawk.localhost:3443"]);
  assert.deepEqual(apiOrigins("http://127.0.0.1:8000"), ["http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"]);
  assert.deepEqual(apiOrigins("javascript:alert(1)"), []);
  const remote = directives(contentSecurityPolicy({ nonce: "n", apiUrl: "https://hawk.localhost:3443/api" }));
  assert.deepEqual(remote["connect-src"], ["'self'", "https://hawk.localhost:3443"]);
  assert.ok(remote["img-src"].includes("https://hawk.localhost:3443"));
  const dev = directives(contentSecurityPolicy({ nonce: "n", dev: true }));
  assert.ok(dev["script-src"].includes("'unsafe-eval'") && dev["connect-src"].includes("ws:"));
});

test("the middleware sends the policy on the response and to Next.js, and the layout puts the nonce on its script", () => {
  const middleware = source("src/middleware.ts");
  assert.match(middleware, /forwarded\.set\("x-nonce", nonce\)/);
  assert.match(middleware, /forwarded\.set\("Content-Security-Policy", policy\)/);
  assert.match(middleware, /response\.headers\.set\("Content-Security-Policy", policy\)/);
  assert.match(middleware, /response\.headers\.set\("Permissions-Policy", PERMISSIONS_POLICY\)/);
  assert.match(middleware, /dev: process\.env\.NODE_ENV !== "production"/);
  const layout = source("src/app/layout.tsx");
  assert.match(layout, /\(await headers\(\)\)\.get\("x-nonce"\)/);
  assert.match(layout, /<script nonce=\{nonce\}/);
  // No other inline script in the console's own code that would need the nonce.
  assert.equal((layout.match(/<script/g) || []).length, 1);
});

test("the console and the proxy deny the same browser features", () => {
  for (const feature of ["camera", "microphone", "geolocation", "payment", "usb", "display-capture"]) {
    assert.ok(PERMISSIONS_POLICY.includes(`${feature}=()`), feature);
  }
  const proxy = readFileSync(new URL("../../api/app/services/https_proxy.py", import.meta.url), "utf8");
  const block = proxy.slice(proxy.indexOf("PERMISSIONS_POLICY = "), proxy.indexOf(")\n)", proxy.indexOf("PERMISSIONS_POLICY = ")));
  const features = [...block.matchAll(/"([a-z-]+)",/g)].map((match) => `${match[1]}=()`).join(", ");
  assert.equal(features, PERMISSIONS_POLICY);
});
