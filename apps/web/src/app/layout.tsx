import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import { Toaster } from "sonner";

import { AccessGate } from "@/components/access-gate";
import { ConfirmHost } from "@/components/confirm-dialog";
import { DemoDataBanner } from "@/components/demo-data-banner";
import { LicenceGate } from "@/components/licence-gate";
import { VersionTag } from "@/components/version-tag";
import { THEME_BOOT } from "@/lib/theme";

import "./globals.css";

export const metadata: Metadata = {
  title: "Hawk AI Observatory",
  description: "Observe every AI surface, signal, event, and autonomous decision from one assurance control plane.",
};

// The phone's own width, no zoom on load, and the page drawn edge to edge (globals.css keeps clear of the notch).
export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#05070d" },
    { media: "(prefers-color-scheme: light)", color: "#f4f6f9" },
  ],
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // This response's nonce (src/middleware.ts): the Content-Security-Policy runs only scripts that carry it. Reading it
  // renders every page per request, which a nonce needs (a page built ahead would carry none).
  const nonce = (await headers()).get("x-nonce") || undefined;
  return (
    <html lang="en" data-theme="light" suppressHydrationWarning>
      <head>
        {/* The remembered look (light unless this browser chose dark), set before anything is drawn. */}
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
      </head>
      <body>
        <DemoDataBanner />
        <LicenceGate>
          <AccessGate>{children}</AccessGate>
        </LicenceGate>
        <VersionTag />
        <ConfirmHost />
        <Toaster richColors position="top-right" />
      </body>
    </html>
  );
}
