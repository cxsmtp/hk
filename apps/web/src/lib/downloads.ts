/**
 * Downloads, open to everyone (the sign-in page's Downloads, /downloads): what the API offers at GET /downloads and the
 * browser policy for a managed install at GET /downloads/chrome-policy (apps/api/app/api/routers/downloads.py).
 * The list is generic: each entry has files and, for the browser extension, a managed install; more kinds of
 * downloads can be added on the API without changing this page.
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
  available: boolean;
  version: string | null;
  signed?: boolean;
  extensionId?: string | null;
  files: DownloadFile[];
  managedInstall?: { label: string; path: string; url: string; updateUrl: string } | null;
  steps?: { unpacked?: string[]; managed?: string[] };
  message?: string;
};

export type DownloadsList = { downloads: DownloadItem[] };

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
