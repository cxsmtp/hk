"use client";

import NextLink from "next/link";
import type { ComponentProps } from "react";

/**
 * Every link in the console: next/link without prefetching. Every page is rendered per request (its CSP nonce,
 * src/app/layout.tsx), so a prefetch is a full server render: with next/link's default, each page view rendered every
 * page linked from it (about 40 from the menus) and a click waited behind them, for seconds on a busy server, as if
 * nothing had happened (0.3.63). A page opens on click instead, in a fraction of a second. Pass prefetch to override.
 */
export default function Link({ prefetch = false, ...props }: ComponentProps<typeof NextLink>) {
  return <NextLink prefetch={prefetch} {...props} />;
}
