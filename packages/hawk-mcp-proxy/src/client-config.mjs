// The Claude Desktop / Cursor configuration that runs an MCP server behind the Hawk MCP proxy
// (`hawk-mcp-proxy config ...`), and the credentials file the proxy can read its keys from.
//
// The same snippet is served by Hawk's API at GET /downloads/mcp-config (apps/api/app/services/mcp_proxy_downloads.py):
// keep the two in step. Generated output never carries a real key: the key fields are placeholders the user replaces,
// or the proxy reads the keys from a credentials file that only the user can read.
import { readFileSync, statSync } from "node:fs";
import process from "node:process";

export const FILESYSTEM_SERVER_PACKAGE = "@modelcontextprotocol/server-filesystem@2.4.0";
export const APP_KEY_PLACEHOLDER = "REPLACE_WITH_HAWK_APP_KEY";
export const CAPABILITY_TOKEN_PLACEHOLDER = "REPLACE_WITH_CAPABILITY_TOKEN";
export const AGENT_ID_PLACEHOLDER = "REPLACE_WITH_AGENT_ID";
export const DEFAULT_RESULT_INSPECTION_MODES = "secret_or_credential=redact,injected_or_override_instruction=block";
export const CLIENTS = Object.freeze(["claude-desktop", "cursor"]);
export const PLATFORMS = Object.freeze(["macos", "windows"]);
export const SERVERS = Object.freeze(["filesystem"]);

const CONFIG_LOCATIONS = Object.freeze({
  "claude-desktop": {
    macos: "~/Library/Application Support/Claude/claude_desktop_config.json",
    windows: "%APPDATA%\\Claude\\claude_desktop_config.json",
  },
  cursor: {
    macos: "~/.cursor/mcp.json",
    windows: "%USERPROFILE%\\.cursor\\mcp.json",
  },
});
const EXAMPLE_PATHS = Object.freeze({
  macos: {
    proxy: "/Users/YOUR_NAME/hawk/hawk-mcp-proxy.mjs",
    directory: "/Users/YOUR_NAME/hawk-demo/acme-files",
  },
  windows: {
    proxy: "C:\\Users\\YOUR_NAME\\hawk\\hawk-mcp-proxy.mjs",
    directory: "C:\\Users\\YOUR_NAME\\hawk-demo\\acme-files",
  },
});
const ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;

function choose(value, allowed, name) {
  const normalized = String(value || "").trim().toLowerCase();
  if (!allowed.includes(normalized)) {
    throw new Error(`${name} must be one of: ${allowed.join(", ")}`);
  }
  return normalized;
}

function normalizePlatform(value) {
  const text = String(value || "").trim().toLowerCase();
  if (["mac", "macos", "darwin", "osx"].includes(text)) return "macos";
  if (["win", "windows", "win32"].includes(text)) return "windows";
  return choose(text, PLATFORMS, "--os");
}

function cleanText(value, name, { required = false, max = 1024 } = {}) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) {
    if (required) throw new Error(`${name} is required`);
    return "";
  }
  if (text.length > max || /[\u0000-\u001f]/.test(text)) {
    throw new Error(`${name} is not valid`);
  }
  return text;
}

/** Where the client keeps its MCP configuration on that platform. */
export function configFileLocation(client, platform) {
  return CONFIG_LOCATIONS[choose(client, CLIENTS, "--client")][normalizePlatform(platform)];
}

/**
 * The client's MCP configuration: one server entry that starts the Hawk MCP proxy, which starts the MCP server.
 *
 * Keys: with `credentialsFile` the proxy reads them from that file (nothing secret in the client's configuration);
 * otherwise `env` holds placeholders to replace with the app key and the capability token.
 */
export function buildClientConfig({
  client = "claude-desktop",
  platform = "macos",
  server = "filesystem",
  gateway,
  directory = "",
  proxyPath = "",
  nodePath = "node",
  npxPath = "",
  agentId = "",
  credentialsFile = "",
  serverName = "",
  resultInspectionModes = DEFAULT_RESULT_INSPECTION_MODES,
} = {}) {
  const clientName = choose(client, CLIENTS, "--client");
  const os = normalizePlatform(platform);
  const serverId = choose(server, SERVERS, "--server");
  const gatewayUrl = cleanText(gateway, "--gateway", { required: true });
  if (!/^https?:\/\/[^\s/]+/i.test(gatewayUrl)) {
    throw new Error("--gateway must be an http(s) URL, e.g. https://hawk.example.com/api");
  }
  const examples = EXAMPLE_PATHS[os];
  const proxy = cleanText(proxyPath, "--proxy-path") || examples.proxy;
  const folder = cleanText(directory, "--directory") || examples.directory;
  const node = cleanText(nodePath, "--node") || "node";
  const npx = cleanText(npxPath, "--npx") || "npx";
  const credentials = cleanText(credentialsFile, "--credentials-file");
  const agent = cleanText(agentId, "--agent-id", { max: 128 });
  if (agent && !ID_PATTERN.test(agent)) throw new Error("--agent-id is not valid");
  const modes = cleanText(resultInspectionModes, "--result-inspection-modes", { max: 512 });
  const name = cleanText(serverName, "--name", { max: 64 }) || `hawk-${serverId}`;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) throw new Error("--name may use letters, digits, - and _");

  const args = [proxy, "--gateway", gatewayUrl.replace(/\/+$/, "")];
  if (credentials) {
    args.push("--credentials-file", credentials);
  } else {
    args.push("--agent-id", agent || AGENT_ID_PLACEHOLDER);
  }
  if (credentials && agent) args.push("--agent-id", agent);
  args.push("--server-id", serverId, "--client-app", clientName);
  if (modes) args.push("--result-inspection-modes", modes);
  args.push("--");
  // Windows: npx is a .cmd script, which Node starts only through the command interpreter.
  if (os === "windows" && npx === "npx") {
    args.push("cmd", "/c", "npx");
  } else {
    args.push(npx);
  }
  args.push("-y", FILESYSTEM_SERVER_PACKAGE, folder);

  const entry = { command: node, args };
  if (!credentials) {
    entry.env = {
      HAWK_APP_KEY: APP_KEY_PLACEHOLDER,
      HAWK_CAPABILITY_TOKEN: CAPABILITY_TOKEN_PLACEHOLDER,
    };
  }
  return { mcpServers: { [name]: entry } };
}

/** Steps, in plain words, for the configuration above. */
export function setupSteps({ client = "claude-desktop", platform = "macos", credentialsFile = "" } = {}) {
  const clientName = choose(client, CLIENTS, "--client");
  const os = normalizePlatform(platform);
  const app = clientName === "cursor" ? "Cursor" : "Claude Desktop";
  return [
    `Install Node.js 22 or later${os === "windows" ? " (node and npx on PATH)" : ""}, and save hawk-mcp-proxy.mjs where the configuration's first argument says.`,
    credentialsFile
      ? "Keep the credentials file readable by you only: it holds the app key and the capability token."
      : "Replace REPLACE_WITH_HAWK_APP_KEY, REPLACE_WITH_CAPABILITY_TOKEN and REPLACE_WITH_AGENT_ID with the values your Hawk administrator gave you.",
    `Merge the "mcpServers" entry into ${configFileLocation(clientName, os)} (create the file if it is missing).`,
    `Quit ${app} completely and start it again; the server appears as ${clientName === "cursor" ? "an MCP server in Cursor's settings" : "a tool in the chat's tools menu"}.`,
    "Every tool call is now decided by Hawk: allowed calls run, blocked calls return \"MCP tool call blocked by Hawk policy\", and secrets in results are redacted.",
  ];
}

/**
 * The keys and ids in a credentials file (JSON: gateway, app_key, capability_token, agent_id, ai_system_id,
 * tenant_id, access_token). On macOS and Linux the file must not be readable by others (as an SSH key).
 */
export function readCredentialsFile(path, { platform = process.platform } = {}) {
  const file = cleanText(path, "--credentials-file", { required: true });
  let stats;
  try {
    stats = statSync(file);
  } catch {
    throw new Error("The credentials file could not be read");
  }
  if (!stats.isFile()) throw new Error("The credentials file is not a file");
  if (platform !== "win32" && (stats.mode & 0o077) !== 0) {
    throw new Error("The credentials file must be readable by its owner only (chmod 600)");
  }
  if (stats.size > 64 * 1024) throw new Error("The credentials file is too large");
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    throw new Error("The credentials file is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("The credentials file must hold a JSON object");
  }
  const out = {};
  for (const key of ["gateway", "app_key", "capability_token", "agent_id", "ai_system_id", "tenant_id", "access_token", "actor_id"]) {
    if (typeof parsed[key] === "string" && parsed[key].trim()) out[key] = parsed[key].trim();
  }
  return out;
}
