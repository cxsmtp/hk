import { NextResponse, type NextRequest } from "next/server";

import { contentSecurityPolicy, makeNonce, PERMISSIONS_POLICY } from "@/lib/security-headers";

/**
 * Every page gets its own nonce and the Content-Security-Policy that allows only scripts carrying it
 * (lib/security-headers.mjs). Next.js reads the policy from the request to put the nonce on its scripts, and
 * app/layout.tsx reads x-nonce for the theme script; the browser gets the same policy on the response.
 */
export function middleware(request: NextRequest) {
  const nonce = makeNonce();
  const policy = contentSecurityPolicy({
    nonce,
    apiUrl: process.env.NEXT_PUBLIC_API_URL || "",
    dev: process.env.NODE_ENV !== "production",
  });
  const forwarded = new Headers(request.headers);
  forwarded.set("x-nonce", nonce);
  forwarded.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers: forwarded } });
  response.headers.set("Content-Security-Policy", policy);
  response.headers.set("Permissions-Policy", PERMISSIONS_POLICY);
  return response;
}

export const config = {
  // Pages only: not the built files (they are not documents) and not prefetches (they are not shown).
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico|.*\\.(?:png|jpg|jpeg|svg|ico|webp|crx|zip|txt|json)$).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
