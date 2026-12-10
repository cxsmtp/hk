/**
 * Deployments → AI sites (apps/api/app/api/routers/extension_ai_sites.py): the AI sites the browser extension
 * inspects, built in or added here, and their status. Pure helpers here (tests/extension-ai-sites.test.mjs); the page is
 * app/deploy/ai-sites.
 */

export type AiSiteKind = "builtin" | "custom";
export type AiSiteScope = "workspace" | "server";

export type AiSite = {
  appId: string;
  name: string;
  kind: AiSiteKind;
  /** Where the row that changed it lives; null for a built-in site nobody changed. */
  scope: AiSiteScope | null;
  enabled: boolean;
  hostPatterns: string[];
  inputSelectors: string[];
  sendSelectors: string[];
  uploadSelectors: string[];
  updatedAt: string | null;
  updatedBy: string;
};

export type AiSitesView = {
  sites: AiSite[];
  catalogueVersion: string;
  builtinCatalogue: { version: string; status: string };
  runtimeAllowedHosts: string[];
  canManage: boolean;
  canManageServer: boolean;
  limits: { customSites: number };
};

export type AiSiteInput = {
  name?: string;
  host_patterns?: string[];
  input_selectors?: string[];
  send_selectors?: string[];
  upload_selectors?: string[];
  enabled?: boolean;
  scope?: AiSiteScope;
};

/** The status word of a site, as the table shows it. */
export function siteStatus(site: AiSite): string {
  if (site.kind === "builtin") return site.enabled ? "Built in" : "Built in · off (generic profile)";
  const where = site.scope === "server" ? "every workspace" : "this workspace";
  return site.enabled ? `Custom · ${where}` : `Custom · off · ${where}`;
}

/** "https://chat.example.com/*" -> "chat.example.com"; "https://huggingface.co/chat*" -> "huggingface.co/chat". */
export function hostLabel(pattern: string): string {
  return String(pattern || "").replace(/^https:\/\//, "").replace(/\/\*$/, "").replace(/\*$/, "");
}

/** One entry per line or comma: what an administrator typed in a box. */
export function splitLines(text: string): string[] {
  return String(text || "")
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** One selector per line (a selector may hold a comma, so lines only). */
export function selectorLines(text: string): string[] {
  return String(text || "")
    .split(/\n+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** The body of "Add a site": selectors left empty are not sent (the generic profile's are used). */
export function newSiteBody(form: { name: string; hosts: string; input: string; send: string; upload: string; serverWide: boolean }): AiSiteInput {
  const body: AiSiteInput = { name: form.name.trim(), host_patterns: splitLines(form.hosts) };
  const input = selectorLines(form.input);
  const send = selectorLines(form.send);
  const upload = selectorLines(form.upload);
  if (input.length) body.input_selectors = input;
  if (send.length) body.send_selectors = send;
  if (upload.length) body.upload_selectors = upload;
  if (form.serverWide) body.scope = "server";
  return body;
}

/** The ExtensionSettings entry a managed browser needs when the organisation uses runtime_blocked_hosts. */
export function runtimeAllowedHostsSnippet(extensionId: string, hosts: string[]): string {
  return JSON.stringify({ [extensionId || "<extension id>"]: { runtime_allowed_hosts: hosts } }, null, 2);
}
