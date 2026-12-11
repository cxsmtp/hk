/** Types for security-headers.mjs (the console's Content-Security-Policy and Permissions-Policy). */
export const PERMISSIONS_POLICY: string;
export function apiOrigins(apiUrl: string | undefined | null): string[];
export function makeNonce(): string;
export function contentSecurityPolicy(options: { nonce: string; apiUrl?: string; dev?: boolean }): string;
