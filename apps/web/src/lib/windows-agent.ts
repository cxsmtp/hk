/**
 * The Windows endpoint agent (user mode): what the server says about the MSI (GET /downloads/windows-endpoint-agent,
 * apps/api/app/services/endpoint_agent_downloads.py) and the one-time enrolment token an administrator makes
 * (POST /endpoint-agent/msi-enrollment-tokens). Pure helpers, tested in tests/windows-agent.test.mjs; the pages are
 * app/deploy/windows-agent and the Downloads card.
 */

export type WindowsAgentCommands = {
  install: string;
  uninstall: string;
  logInstall: string;
  intune: { steps: string[]; install: string; uninstall: string };
  configMgr: { steps: string[]; install: string; uninstall: string };
  gpo: { steps: string[]; install: string; uninstall: string };
  notes: string[];
};

export type WindowsAgentFile = {
  id: string;
  label: string;
  name: string;
  path: string | null;
  url: string;
  size: number | null;
  sha256: string;
};

export type WindowsAgentInfo = {
  id: "windows-endpoint-agent";
  kind: "windows-endpoint-agent";
  name: string;
  description: string;
  available: boolean;
  version: string | null;
  signed: boolean;
  signing: string;
  signer: string;
  productCode: string;
  files: WindowsAgentFile[];
  serverUrl: string;
  commands: WindowsAgentCommands;
  steps: { install: string[] };
  notes: string[];
  /** Unsigned MSI and a plain-HTTP server: nothing proves the package that reaches the device. */
  evaluationOnly?: boolean;
  message?: string;
};

export type MsiTokenRequest = {
  ai_system_id: string;
  endpoint_id?: string | null;
  expires_in_minutes: number;
};

export type MsiToken = {
  token: string;
  authorization_id: string;
  expires_at: string;
  endpoint_id: string | null;
  ai_system_id: string;
  ai_system_name: string;
  server_url: string;
  signed: boolean;
  commands: WindowsAgentCommands;
};

/** The lifetimes the API accepts (MSI_TOKEN_LIFETIMES in apps/api/app/api/routers/endpoint_agent.py). */
export const TOKEN_LIFETIMES: { minutes: number; label: string }[] = [
  { minutes: 15, label: "15 minutes" },
  { minutes: 60, label: "1 hour (default)" },
  { minutes: 240, label: "4 hours (staged rollout)" },
  { minutes: 1440, label: "24 hours (staged rollout)" },
];

/** The lifetime the form starts on. */
export const DEFAULT_TOKEN_MINUTES = 60;

/** Shown next to the lifetime: the install command (and the token in it) is kept by Intune and Configuration Manager. */
export const TOKEN_LIFETIME_ADVICE =
  "Intune and Configuration Manager keep the install command, token included, in their app definitions and logs. " +
  "Make one token per device with a device name and 15 minutes or 1 hour; keep 4 or 24 hours for a staged rollout " +
  "you watch.";

/** The warning for a lifetime longer than an hour, or "" for the short ones. */
export function lifetimeWarning(minutes: number): string {
  return minutes > DEFAULT_TOKEN_MINUTES
    ? "Long-lived: anyone who can read the deployment tool's logs can use this token until a device has used it."
    : "";
}

const ENDPOINT_ID = /^[A-Za-z0-9_.:-]{1,128}$/;

/** What is wrong with the form, or "" when the token can be made. */
export function tokenRequestProblem(request: { aiSystemId: string; endpointId: string; minutes: number }): string {
  if (!request.aiSystemId.trim()) return "Choose the AI system the endpoint reports to.";
  const endpoint = request.endpointId.trim();
  if (endpoint && !ENDPOINT_ID.test(endpoint)) return "The device name may use letters, digits and . _ : - only (up to 128).";
  if (!TOKEN_LIFETIMES.some((option) => option.minutes === request.minutes)) return "Choose how long the token is valid.";
  return "";
}

export function tokenRequestBody(request: { aiSystemId: string; endpointId: string; minutes: number }): MsiTokenRequest {
  const endpoint = request.endpointId.trim();
  return { ai_system_id: request.aiSystemId.trim(), endpoint_id: endpoint || null, expires_in_minutes: request.minutes };
}

/** "Signed by CN=…" or the unsigned warning shown on the card. */
export function signedLabel(info: Pick<WindowsAgentInfo, "signed" | "signer" | "available">): { text: string; tone: "ok" | "warn" | "muted" } {
  if (!info.available) return { text: "No package on this server yet", tone: "muted" };
  if (info.signed) return { text: info.signer ? `Signed: ${info.signer}` : "Signed", tone: "ok" };
  return { text: "Not signed: SmartScreen warns, and it installs with SECURITY_PROFILE=development only", tone: "warn" };
}

export type CommandBlock = { id: string; title: string; steps: string[]; install: string; uninstall: string };

/** The install / uninstall commands per tool, for the copy blocks. */
export function commandBlocks(commands: WindowsAgentCommands): CommandBlock[] {
  return [
    { id: "msiexec", title: "Any tool that runs as SYSTEM (msiexec)", steps: [], install: commands.install, uninstall: commands.uninstall },
    { id: "intune", title: "Microsoft Intune (Win32 app)", ...commands.intune },
    { id: "configmgr", title: "Configuration Manager", ...commands.configMgr },
    { id: "gpo", title: "Group Policy (startup script)", ...commands.gpo },
  ];
}

/** Minutes left on a token, for "valid for …" next to it; 0 once expired. */
export function minutesLeft(expiresAt: string, now: number = Date.now()): number {
  const at = Date.parse(expiresAt);
  if (!Number.isFinite(at)) return 0;
  return Math.max(0, Math.ceil((at - now) / 60000));
}
