/**
 * A workspace's single sign-on (apps/api/app/api/routers/sso.py, GET/PUT /sso/settings): SAML 2.0, enforcement with a
 * break-glass Owner, SCIM provisioning tokens and identity-provider group mappings. Used by Settings → Single sign-on
 * and Settings → Provisioning (SCIM).
 */

export type SamlCertificate = { subject: string; notAfter: string; sha256: string; expired: boolean };

export type ScimTokenRow = {
  id: string;
  name: string;
  prefix: string;
  createdBy: string;
  createdAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  active: boolean;
};

export type GroupMapping = { id: string; group: string; teamId: string | null; team: string; role: string | null; priority: number; createdBy: string };

export type WorkspaceSso = {
  workspace: string;
  saml: {
    enabled: boolean;
    ready: boolean;
    idpEntityId: string;
    idpSsoUrl: string;
    certificates: SamlCertificate[];
    metadataUrl: string;
    signatureMode: "assertion" | "response" | "both";
    signatureModes: string[];
    allowIdpInitiated: boolean;
    attributes: { email: string; name: string; groups: string };
    testedAt: string | null;
  };
  sp: { entityId: string; acsUrl: string; metadataUrl: string; nameIdFormat: string };
  jit: { enabled: boolean; role: string; roles: Array<{ id: string; name: string }> };
  domains: string[];
  enforce: { on: boolean; breakGlassUserId: string | null; owners: Array<{ id: string; email: string; name: string; hasPassword: boolean }>; basis: "saml" | "oidc" | "" };
  oidc: Array<{ key: string; label: string; issuer: string }>;
  scim: { baseUrl: string; tokens: ScimTokenRow[] };
  mappings: GroupMapping[];
  teams: Array<{ id: string; name: string; path: string }>;
  roles: Array<{ id: string; name: string }>;
  groups: string[];
};

export type SamlTestResult = {
  ok: boolean;
  step: "assertion" | "person" | "done";
  error?: string;
  code?: string;
  email?: string;
  name?: string;
  nameId?: string;
  groups?: string[];
  attributes?: string[];
  sentence?: string;
  mappings?: Array<{ group: string; teamId: string | null; role: string | null }>;
};

export const SIGNATURE_MODE_LABELS: Record<string, string> = {
  assertion: "The assertion (recommended)",
  response: "The whole response",
  both: "Both the response and the assertion",
};

/** The key of a "Test sign-in" result in /settings/sso#samltest=<key>, or "". */
export function samlTestKey(hash: string): string {
  return /^#samltest=([A-Za-z0-9_-]{10,80})$/.exec(String(hash || ""))?.[1] ?? "";
}

/** A sign-in page provider key for a workspace's SAML ("saml:<workspace>"): the workspace, or "". */
export function samlWorkspace(providerKey: string): string {
  return providerKey.startsWith("saml:") ? providerKey.slice(5) : "";
}

/** "3 Dec 2026, 14:05" or "never". */
export function when(iso: string | null | undefined, never = "never"): string {
  if (!iso) return never;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? never : date.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
