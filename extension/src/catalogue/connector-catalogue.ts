// The AI connector catalogue: how the extension recognises an employee connecting a company data source (Google
// Drive, Gmail, OneDrive / SharePoint, Outlook, GitHub, Slack, Dropbox, Box, Notion, ...) to an AI assistant. The
// Hawk AI server sends it as data with the policy (connector_catalogue_version, connector_catalogue;
// apps/api/app/services/ai_connector_catalogue.py) and in the public catalogue.
//
// - providers: the identity providers' hosts and OAuth authorize paths, and which data source a consent there is for
//   (Google and Microsoft: only when the requested scope names one, so "Sign in with Google" is never touched);
// - ai_apps: the AI assistants' redirect_uri hosts and OAuth client ids, their own site hosts, and the selectors of their
//   "connect a data source" UI (a second, weaker signal).
//
// Data only. Every field is checked; an invalid provider or app falls back to the built-in one of the same id
// (connector-catalogue.default.json) or is dropped, and a catalogue that is missing or malformed as a whole leaves the
// built-in one in use.

import builtinCatalogue from "./connector-catalogue.default.json";

/** The data sources the policy names (fixed, the same list as the server's DATA_SOURCES). */
export const DATA_SOURCES: Record<string, string> = {
  google_drive: "Google Drive",
  gmail: "Gmail",
  onedrive_sharepoint: "OneDrive / SharePoint",
  outlook: "Outlook",
  github: "GitHub",
  slack: "Slack",
  dropbox: "Dropbox",
  box: "Box",
  notion: "Notion",
  other: "Other data sources",
};

export type ScopeSource = { source: string; markers: string[] };

export type ConnectorProvider = {
  id: string;
  name: string;
  /** Host names; a leading "*." also matches every subdomain. */
  hosts: string[];
  // Path prefixes; "*" stands for one path segment, as in "/{tenant}/oauth2/v2.0/authorize" written with a star.
  authorize_paths: string[];
  /** The one data source of every consent here, or ... */
  source?: string;
  /** ... the data source named by the scope (a consent asking for none of them is not a connector). */
  scope_sources?: ScopeSource[];
};

export type ConnectorAiApp = {
  id: string;
  name: string;
  redirect_hosts: string[];
  client_ids: string[];
  site_hosts: string[];
  connector_ui_selectors: string[];
};

export type ConnectorCatalogue = {
  version: string;
  source: "server" | "builtin";
  providers: ConnectorProvider[];
  ai_apps: ConnectorAiApp[];
  /** Providers or apps whose synced entry was invalid and replaced by the built-in one (or dropped). */
  fallbacks: string[];
};

const VERSION = /^[A-Za-z0-9._-]{1,40}$/;
const ID = /^[a-z0-9][a-z0-9_]{1,39}$/;
const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
const PATH = /^\/[A-Za-z0-9._~*/-]{1,100}$/;
const MARKER = /^[a-z0-9][a-z0-9._/-]{2,59}$/;
const CLIENT_ID = /^[A-Za-z0-9._-]{4,200}$/;
const SELECTOR_FORBIDDEN = /[{};<\n\r\x00]/;
const MAX_PROVIDERS = 30;
const MAX_AI_APPS = 30;
const MAX_HOSTS = 10;
const MAX_PATHS = 10;
const MAX_MARKERS = 20;
const MAX_CLIENT_IDS = 50;
const MAX_SELECTORS = 20;
const MAX_SELECTOR_LENGTH = 300;

function stringList(value: unknown, pattern: RegExp, max: number, allowEmpty = false): string[] | null {
  if (!Array.isArray(value) || value.length > max || (!allowEmpty && !value.length)) return null;
  for (const item of value) {
    if (typeof item !== "string" || !pattern.test(item)) return null;
  }
  return [...value] as string[];
}

function selectorList(value: unknown): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_SELECTORS) return null;
  for (const item of value) {
    if (typeof item !== "string" || !item || item !== item.trim() || item.length > MAX_SELECTOR_LENGTH || SELECTOR_FORBIDDEN.test(item)) return null;
  }
  return [...value] as string[];
}

function validName(value: unknown): value is string {
  return typeof value === "string" && Boolean(value.trim()) && value.length <= 60;
}

export function validProvider(value: unknown): ConnectorProvider | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as Record<string, unknown>;
  if (typeof raw.id !== "string" || !ID.test(raw.id) || !validName(raw.name)) return null;
  const hosts = stringList(raw.hosts, HOST, MAX_HOSTS);
  const paths = stringList(raw.authorize_paths, PATH, MAX_PATHS);
  if (!hosts || !paths) return null;
  const hasSource = "source" in raw;
  const hasScopes = "scope_sources" in raw;
  if (hasSource === hasScopes) return null;
  if (hasSource) {
    if (typeof raw.source !== "string" || !(raw.source in DATA_SOURCES)) return null;
    return { id: raw.id, name: raw.name, hosts, authorize_paths: paths, source: raw.source };
  }
  const scopes = raw.scope_sources;
  if (!Array.isArray(scopes) || !scopes.length || scopes.length > Object.keys(DATA_SOURCES).length) return null;
  const scopeSources: ScopeSource[] = [];
  for (const item of scopes) {
    if (!item || typeof item !== "object") return null;
    const { source, markers } = item as Record<string, unknown>;
    const list = stringList(markers, MARKER, MAX_MARKERS);
    if (typeof source !== "string" || !(source in DATA_SOURCES) || !list) return null;
    scopeSources.push({ source, markers: list });
  }
  return { id: raw.id, name: raw.name, hosts, authorize_paths: paths, scope_sources: scopeSources };
}

export function validAiApp(value: unknown): ConnectorAiApp | null {
  if (!value || typeof value !== "object") return null;
  const raw = value as Record<string, unknown>;
  if (typeof raw.id !== "string" || !ID.test(raw.id) || !validName(raw.name)) return null;
  const redirectHosts = stringList(raw.redirect_hosts ?? [], HOST, MAX_HOSTS, true);
  const clientIds = stringList(raw.client_ids ?? [], CLIENT_ID, MAX_CLIENT_IDS, true);
  const siteHosts = stringList(raw.site_hosts ?? [], HOST, MAX_HOSTS, true);
  const selectors = selectorList(raw.connector_ui_selectors);
  if (!redirectHosts || !clientIds || !siteHosts || !selectors) return null;
  if (!redirectHosts.length && !clientIds.length) return null;
  return {
    id: raw.id,
    name: raw.name,
    redirect_hosts: redirectHosts,
    client_ids: clientIds,
    site_hosts: siteHosts,
    connector_ui_selectors: selectors,
  };
}

function entries<T extends { id: string }>(
  synced: unknown,
  builtin: T[],
  validate: (value: unknown) => T | null,
  max: number,
  label: string,
  fallbacks: string[],
): T[] {
  const byId = new Map(builtin.map((item) => [item.id, item]));
  const out: T[] = [];
  for (const item of (synced as unknown[]).slice(0, max)) {
    const valid = validate(item);
    if (valid) {
      if (!out.some((existing) => existing.id === valid.id)) out.push(valid);
      continue;
    }
    const id = item && typeof item === "object" ? String((item as Record<string, unknown>).id || "") : "";
    fallbacks.push(`${label}:${id.slice(0, 40) || "?"}`);
    const fallback = byId.get(id);
    if (fallback && !out.some((existing) => existing.id === id)) out.push(fallback);
  }
  return out;
}

function builtin(): ConnectorCatalogue {
  const raw = builtinCatalogue as unknown as Record<string, unknown>;
  return {
    version: String(raw.version),
    source: "builtin",
    providers: ((raw.providers as unknown[]) || []).map(validProvider).filter((item): item is ConnectorProvider => Boolean(item)),
    ai_apps: ((raw.ai_apps as unknown[]) || []).map(validAiApp).filter((item): item is ConnectorAiApp => Boolean(item)),
    fallbacks: [],
  };
}

export const BUILTIN_CONNECTOR_CATALOGUE: ConnectorCatalogue = builtin();

/** The catalogue to use: the synced one (checked entry by entry), else the built-in one. */
export function resolveConnectorCatalogue(cached: unknown): ConnectorCatalogue {
  const fallback = BUILTIN_CONNECTOR_CATALOGUE;
  if (!cached || typeof cached !== "object") return fallback;
  const raw = cached as Record<string, unknown>;
  const version = raw.connector_catalogue_version;
  const data = raw.connector_catalogue;
  if (typeof version !== "string" || !VERSION.test(version) || !data || typeof data !== "object") return fallback;
  const { providers, ai_apps: aiApps } = data as Record<string, unknown>;
  if (!Array.isArray(providers) || !providers.length || !Array.isArray(aiApps) || !aiApps.length) return fallback;
  const fallbacks: string[] = [];
  const resolvedProviders = entries(providers, fallback.providers, validProvider, MAX_PROVIDERS, "provider", fallbacks);
  const resolvedApps = entries(aiApps, fallback.ai_apps, validAiApp, MAX_AI_APPS, "ai_app", fallbacks);
  if (!resolvedProviders.length || !resolvedApps.length) return fallback;
  return { version, source: "server", providers: resolvedProviders, ai_apps: resolvedApps, fallbacks };
}

export function dataSourceLabel(source: string): string {
  return DATA_SOURCES[source] || DATA_SOURCES.other;
}
