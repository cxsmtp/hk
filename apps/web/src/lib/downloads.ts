/**
 * Downloads, open to everyone (the sign-in page's Downloads, /downloads): what the API offers at GET /downloads and the
 * browser policy for a managed install at GET /downloads/chrome-policy (apps/api/app/api/routers/downloads.py).
 * The list is generic: each entry has files and, for the browser extension, a managed install; more kinds of
 * downloads can be added on the API without changing this page. The MCP proxy for Claude Desktop / Cursor ("mcp-proxy")
 * also has a configuration generator (GET /downloads/mcp-config): its output never holds a key, only placeholders.
 */

export type DownloadFile = {
  id: string;
  label: string;
  name: string;
  /** The API path, e.g. /downloads/browser-extension.zip (the console adds its API address in front). */
  path: string;
  url: string;
  size: number | null;
  sha256?: string | null;
  contentType: string;
};

export type DownloadItem = {
  id: string;
  kind: string;
  name: string;
  description?: string;
  browsers?: string[];
  /** The MCP proxy: the clients it is for, and its configuration generator (API path and URL). */
  clients?: string[];
  configPath?: string;
  configUrl?: string;
  available: boolean;
  version: string | null;
  signed?: boolean;
  extensionId?: string | null;
  files: DownloadFile[];
  managedInstall?: { label: string; path: string; url: string; updateUrl: string } | null;
  steps?: { unpacked?: string[]; managed?: string[]; install?: string[] };
  message?: string;
};

export type DownloadsList = { downloads: DownloadItem[] };

export type McpClient = "claude-desktop" | "cursor";
export type McpPlatform = "macos" | "windows";

export type McpConfigParams = {
  client?: McpClient;
  os?: McpPlatform;
  server?: string;
  directory?: string;
  proxyPath?: string;
  agentId?: string;
};

export type McpConfigEntry = {
  client: McpClient;
  clientName: string;
  os: McpPlatform;
  /** Where the client reads its configuration, e.g. ~/Library/Application Support/Claude/claude_desktop_config.json. */
  location: string;
  config: { mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }> };
  steps: string[];
};

export type McpConfig = {
  server: string;
  gateway: string;
  serverPackage: string;
  proxyUrl: string;
  configs: McpConfigEntry[];
  notes: string[];
};

export const MCP_CLIENT_LABELS: Record<McpClient, string> = { "claude-desktop": "Claude Desktop", cursor: "Cursor" };
export const MCP_PLATFORM_LABELS: Record<McpPlatform, string> = { macos: "macOS", windows: "Windows" };

/** "?server=…&client=…&os=…" for GET /downloads/mcp-config; empty values are left out (the API's defaults apply). */
export function mcpConfigQuery(params: McpConfigParams): string {
  const query = new URLSearchParams();
  const pairs: [string, string | undefined][] = [
    ["server", params.server || "filesystem"],
    ["client", params.client],
    ["os", params.os],
    ["directory", params.directory?.trim()],
    ["proxy_path", params.proxyPath?.trim()],
    ["agent_id", params.agentId?.trim()],
  ];
  for (const [name, value] of pairs) {
    if (value) query.set(name, value);
  }
  return `?${query.toString()}`;
}

/** The JSON to paste into the client's configuration file. */
export function mcpConfigText(entry: McpConfigEntry): string {
  return `${JSON.stringify(entry.config, null, 2)}\n`;
}

/** The computer the console is opened on, as a starting choice (macOS unless it looks like Windows). */
export function guessPlatform(userAgent: string | undefined): McpPlatform {
  return /windows/i.test(String(userAgent || "")) ? "windows" : "macos";
}

export type ChromePolicy = {
  extensionId: string;
  version: string;
  updateUrl: string;
  crxUrl: string;
  backendUrl: string;
  extensionInstallForcelist: string;
  extensionSettings: Record<string, unknown>;
  managedStorage: Record<string, unknown>;
  browsers: Record<string, { name: string; windowsRegistry: string; macosDomain: string; linuxFile: string }>;
  snippets: {
    windowsReg: Record<string, string>;
    macosMobileconfig: string;
    macosDefaults: string;
    linuxJson: string;
    googleAdmin: { steps: string[]; policyForExtensions: Record<string, unknown> };
  };
  notes: string[];
};

export type PolicySnippet = {
  id: string;
  group: "Windows" | "macOS" | "Linux" | "Google Admin console" | "Values";
  title: string;
  /** A file to save, when the snippet is one (.reg, .mobileconfig, .json). */
  fileName?: string;
  contentType?: string;
  text: string;
  hint?: string;
};

const BROWSER_ORDER = ["chrome", "edge", "brave"];

/** 1.2 MB, 340 KB, 12 bytes. */
export function formatBytes(size: number | null | undefined): string {
  if (size === null || size === undefined || !Number.isFinite(size) || size < 0) return "";
  if (size < 1024) return `${size} bytes`;
  if (size < 1024 * 1024) return `${Math.round(size / 1024)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

/** The link to a download: the console's API address (e.g. /api) and the file's API path. */
export function downloadHref(apiBase: string, path: string): string {
  const base = String(apiBase || "").replace(/\/+$/, "");
  const clean = `/${String(path || "").replace(/^\/+/, "")}`;
  return `${base}${clean}`;
}

/** The policy's ready-to-paste snippets, in the order an administrator reads them. */
export function policySnippets(policy: ChromePolicy): PolicySnippet[] {
  const out: PolicySnippet[] = [
    {
      id: "forcelist",
      group: "Values",
      title: "ExtensionInstallForcelist entry",
      text: policy.extensionInstallForcelist,
      hint: "The extension ID and this server's update feed.",
    },
    {
      id: "extension-settings",
      group: "Values",
      title: "ExtensionSettings (keeps it updating from this server)",
      text: JSON.stringify(policy.extensionSettings, null, 2),
    },
    {
      id: "managed-storage",
      group: "Values",
      title: "The extension's own policy (managed storage)",
      text: JSON.stringify(policy.managedStorage, null, 2),
      hint: "Which Hawk AI server it uses, locked.",
    },
  ];
  const browsers = Object.keys(policy.snippets.windowsReg || {}).sort(
    (a, b) => (BROWSER_ORDER.indexOf(a) + 1 || 99) - (BROWSER_ORDER.indexOf(b) + 1 || 99),
  );
  for (const browser of browsers) {
    out.push({
      id: `reg-${browser}`,
      group: "Windows",
      title: `Registry file for ${policy.browsers?.[browser]?.name || browser}`,
      fileName: `hawk-ai-extension-${browser}.reg`,
      contentType: "text/plain",
      text: policy.snippets.windowsReg[browser],
      hint: "Import with Group Policy Preferences, Intune or regedit (as an administrator).",
    });
  }
  out.push(
    {
      id: "mobileconfig",
      group: "macOS",
      title: "Configuration profile (Chrome, Edge and Brave)",
      fileName: "hawk-ai-extension.mobileconfig",
      contentType: "application/x-apple-aspen-config",
      text: policy.snippets.macosMobileconfig,
      hint: "Deploy with your MDM (Jamf, Intune, Kandji…).",
    },
    {
      id: "defaults",
      group: "macOS",
      title: "Commands for a test Mac",
      text: policy.snippets.macosDefaults,
    },
    {
      id: "linux",
      group: "Linux",
      title: "Policy file",
      fileName: "hawk-ai.json",
      contentType: "application/json",
      text: policy.snippets.linuxJson,
      hint: BROWSER_ORDER.map((b) => policy.browsers?.[b]?.linuxFile).filter(Boolean).join(", "),
    },
    {
      id: "google-admin",
      group: "Google Admin console",
      title: "Policy for extensions (JSON)",
      text: JSON.stringify(policy.snippets.googleAdmin.policyForExtensions, null, 2),
    },
  );
  return out;
}
