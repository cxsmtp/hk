// `hawk-mcp-proxy install`: set up Claude Desktop and/or Cursor on this computer for one Hawk AI connection, with no
// hand editing. The console's "Connect an MCP client" (apps/web/src/lib/mcp-connect-installer.ts) makes a one-file
// installer that downloads this proxy, checks its SHA-256 and runs it with the connection on standard input (JSON):
//
//   { gateway, app_key, capability_token, agent_id, ai_system_id, tenant_id,
//     clients: ["claude-desktop", "cursor"], directory, extra_ca_file? }
//
// It then
// - writes the credentials file (~/.hawk/mcp-credentials.json, the format readCredentialsFile reads) readable by this
//   user only (chmod 600; on Windows the file's access list is set to this user with icacls);
// - makes the folder the filesystem server may use, if it is missing;
// - merges one "mcpServers" entry (credentials-file mode, as buildClientConfig makes it) into each chosen client's
//   configuration file, where that client is installed: the file is made if missing, the old file is backed up first,
//   other servers and settings are kept, and running it again changes nothing when nothing changed.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { buildClientConfig } from "./client-config.mjs";

export const CREDENTIALS_FILE_NAME = "mcp-credentials.json";
export const SERVER_NAME = "hawk-filesystem";
export const INSTALL_CLIENTS = Object.freeze(["claude-desktop", "cursor"]);
const CLIENT_NAMES = Object.freeze({ "claude-desktop": "Claude Desktop", cursor: "Cursor" });

const PATTERNS = Object.freeze({
  app_key: /^hk_app_[0-9a-f]{12}_[A-Za-z0-9_-]{16,200}$/,
  capability_token: /^[A-Za-z0-9_-]{16,256}$/,
  agent_id: /^[A-Za-z0-9_.:-]{1,128}$/,
  ai_system_id: /^[A-Za-z0-9_.:-]{1,128}$/,
  tenant_id: /^[A-Za-z0-9_.:-]{1,128}$/,
});

/** The connection from standard input, checked field by field. Throws with a plain message. */
export function validateInstallPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("The connection details are missing");
  }
  const out = {};
  for (const [field, pattern] of Object.entries(PATTERNS)) {
    const value = typeof payload[field] === "string" ? payload[field].trim() : "";
    if (!pattern.test(value)) throw new Error(`The connection's ${field.replace(/_/g, " ")} is not valid`);
    out[field] = value;
  }
  const gateway = typeof payload.gateway === "string" ? payload.gateway.trim().replace(/\/+$/, "") : "";
  if (!/^https?:\/\/[A-Za-z0-9.\-[\]:]+(\/[A-Za-z0-9._~\/-]*)?$/.test(gateway) || gateway.length > 512) {
    throw new Error("The connection's server address is not valid");
  }
  out.gateway = gateway;
  const clients = Array.isArray(payload.clients) ? [...new Set(payload.clients.map((c) => String(c).trim().toLowerCase()))] : [...INSTALL_CLIENTS];
  if (!clients.length || clients.some((client) => !INSTALL_CLIENTS.includes(client))) {
    throw new Error("Clients must be claude-desktop and/or cursor");
  }
  out.clients = clients;
  const directory = typeof payload.directory === "string" ? payload.directory.trim() : "";
  if (!directory || directory.length > 512 || /[\u0000-\u001f\u007f]/.test(directory)) {
    throw new Error("The folder for the files server is not valid");
  }
  out.directory = directory;
  const ca = typeof payload.extra_ca_file === "string" ? payload.extra_ca_file.trim() : "";
  if (ca && (ca.length > 1024 || /[\u0000-\u001f\u007f]/.test(ca))) throw new Error("The certificate file path is not valid");
  out.extra_ca_file = ca;
  return out;
}

/** "~/x", "~\\x" and "%USERPROFILE%\\x" under the home folder; a relative path is taken from the home folder too. */
export function expandHome(value, { home, platform = process.platform } = {}) {
  const text = String(value || "").trim();
  const pathApi = platform === "win32" ? path.win32 : path.posix;
  let rest = null;
  if (text === "~") rest = "";
  else if (text.startsWith("~/") || text.startsWith("~\\")) rest = text.slice(2);
  else if (/^%USERPROFILE%[\\/]/i.test(text)) rest = text.slice("%USERPROFILE%".length + 1);
  if (rest !== null) return pathApi.join(home, ...rest.split(/[\\/]+/).filter(Boolean));
  if (pathApi.isAbsolute(text)) return pathApi.normalize(text);
  return pathApi.join(home, text);
}

/** Where each client keeps its MCP servers, and whether the client looks installed. */
export function clientLocations({ home, platform = process.platform, env = process.env } = {}) {
  const pathApi = platform === "win32" ? path.win32 : path.posix;
  if (platform === "win32") {
    const appData = env.APPDATA || pathApi.join(home, "AppData", "Roaming");
    const localAppData = env.LOCALAPPDATA || pathApi.join(home, "AppData", "Local");
    return {
      "claude-desktop": {
        config: pathApi.join(appData, "Claude", "claude_desktop_config.json"),
        markers: [pathApi.join(appData, "Claude"), pathApi.join(localAppData, "AnthropicClaude"), pathApi.join(localAppData, "Programs", "Claude")],
      },
      cursor: {
        config: pathApi.join(home, ".cursor", "mcp.json"),
        markers: [pathApi.join(home, ".cursor"), pathApi.join(localAppData, "Programs", "cursor"), pathApi.join(appData, "Cursor")],
      },
    };
  }
  if (platform === "darwin") {
    return {
      "claude-desktop": {
        config: pathApi.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
        markers: ["/Applications/Claude.app", pathApi.join(home, "Applications", "Claude.app"), pathApi.join(home, "Library", "Application Support", "Claude")],
      },
      cursor: {
        config: pathApi.join(home, ".cursor", "mcp.json"),
        markers: ["/Applications/Cursor.app", pathApi.join(home, "Applications", "Cursor.app"), pathApi.join(home, ".cursor")],
      },
    };
  }
  const configHome = env.XDG_CONFIG_HOME || pathApi.join(home, ".config");
  return {
    "claude-desktop": {
      config: pathApi.join(configHome, "Claude", "claude_desktop_config.json"),
      markers: [pathApi.join(configHome, "Claude")],
    },
    cursor: {
      config: pathApi.join(home, ".cursor", "mcp.json"),
      markers: [pathApi.join(home, ".cursor"), pathApi.join(configHome, "Cursor")],
    },
  };
}

/**
 * The client configuration with `entry` as mcpServers[serverName], everything else kept. `existingText` is the file as
 * it is (null when there is none). Throws when it is not a JSON object, so a file the person broke is never replaced.
 */
export function mergeMcpServers(existingText, serverName, entry) {
  let existing = {};
  if (existingText !== null && existingText !== undefined && String(existingText).trim()) {
    try {
      existing = JSON.parse(String(existingText).replace(/^﻿/, ""));
    } catch {
      throw new Error("it is not valid JSON");
    }
    if (!existing || typeof existing !== "object" || Array.isArray(existing)) throw new Error("it does not hold a JSON object");
  }
  const servers = existing.mcpServers;
  if (servers !== undefined && (!servers || typeof servers !== "object" || Array.isArray(servers))) {
    throw new Error('its "mcpServers" is not a JSON object');
  }
  const merged = { ...existing, mcpServers: { ...(servers || {}), [serverName]: entry } };
  const text = `${JSON.stringify(merged, null, 2)}\n`;
  const changed = existingText === null || existingText === undefined
    || JSON.stringify(servers?.[serverName] ?? null) !== JSON.stringify(entry);
  return { config: merged, text, changed };
}

function timestamp(now) {
  return now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

function writeAtomic(file, text, mode) {
  const tmp = `${file}.hawk-tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, { encoding: "utf8", mode });
  if (mode !== undefined) fs.chmodSync(tmp, mode);
  fs.renameSync(tmp, file);
}

/** Merge the entry into one configuration file (backup first). Returns what happened, for the summary. */
export function writeClientConfig(file, serverName, entry, { now = new Date() } = {}) {
  let existingText = null;
  try {
    existingText = fs.readFileSync(file, "utf8");
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
  const merged = mergeMcpServers(existingText, serverName, entry);
  if (!merged.changed) return { file, changed: false, backup: null, created: false };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  let backup = null;
  if (existingText !== null) {
    backup = `${file}.hawk-backup-${timestamp(now)}`;
    fs.copyFileSync(file, backup);
  }
  writeAtomic(file, merged.text);
  return { file, changed: true, backup, created: existingText === null };
}

/** Readable by this user only: chmod 600, or on Windows an access list with only this user (icacls). */
export function restrictToUser(file, { platform = process.platform, run = execFileSync, username = os.userInfo().username } = {}) {
  if (platform !== "win32") {
    fs.chmodSync(file, 0o600);
    return;
  }
  run("icacls", [file, "/inheritance:r", "/grant:r", `${username}:F`], { stdio: "ignore", windowsHide: true });
}

/** The credentials file readCredentialsFile reads. */
export function writeCredentialsFile(file, connection, options = {}) {
  const body = {
    gateway: connection.gateway,
    app_key: connection.app_key,
    capability_token: connection.capability_token,
    agent_id: connection.agent_id,
    ai_system_id: connection.ai_system_id,
    tenant_id: connection.tenant_id,
  };
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  writeAtomic(file, `${JSON.stringify(body, null, 2)}\n`, 0o600);
  try {
    restrictToUser(file, options);
  } catch (error) {
    // macOS/Linux: chmod failing is fatal (the proxy refuses a file others can read). Windows: the file stays in the
    // user's own profile folder, whose access list is the user's; the summary says so.
    if ((options.platform || process.platform) !== "win32") throw error;
    return { file, restricted: false };
  }
  return { file, restricted: true };
}

/** The mcpServers entry for this computer (credentials-file mode), from buildClientConfig. */
export function buildInstallEntry(connection, client, { proxyPath, credentialsFile, directory, nodePath, platform = process.platform, exists = fs.existsSync }) {
  const windows = platform === "win32";
  const nodeDir = (windows ? path.win32 : path.posix).dirname(nodePath);
  const npxCandidate = (windows ? path.win32 : path.posix).join(nodeDir, "npx");
  const config = buildClientConfig({
    client,
    platform: windows ? "windows" : "macos",
    server: "filesystem",
    gateway: connection.gateway,
    directory,
    proxyPath,
    nodePath,
    // Windows keeps "cmd /c npx" (npx is a .cmd script); elsewhere the npx next to this node.
    npxPath: !windows && exists(npxCandidate) ? npxCandidate : "",
    agentId: connection.agent_id,
    credentialsFile,
    serverName: SERVER_NAME,
  });
  const entry = config.mcpServers[SERVER_NAME];
  const env = {};
  // Claude Desktop and Cursor start servers without the shell's PATH: npx and the server it starts need this node.
  if (!windows) env.PATH = [nodeDir, "/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin"].filter((v, i, a) => a.indexOf(v) === i).join(":");
  if (connection.extra_ca_file) env.NODE_EXTRA_CA_CERTS = connection.extra_ca_file;
  if (Object.keys(env).length) entry.env = env;
  return entry;
}

/**
 * Set this computer up. `options`: home, platform, env, nodePath (this node), proxyPath (the saved proxy), exists,
 * now, run (for icacls), log. Returns { credentialsFile, directory, results: [{client, status, ...}] }.
 */
export function installConnection(payload, options = {}) {
  const connection = validateInstallPayload(payload);
  const platform = options.platform || process.platform;
  const home = options.home || os.homedir();
  const env = options.env || process.env;
  const exists = options.exists || fs.existsSync;
  const log = options.log || (() => {});
  const pathApi = platform === "win32" ? path.win32 : path.posix;
  const hawkDir = pathApi.join(home, ".hawk");
  const proxyPath = options.proxyPath || pathApi.join(hawkDir, "hawk-mcp-proxy.mjs");
  const nodePath = options.nodePath || process.execPath;

  fs.mkdirSync(hawkDir, { recursive: true, mode: 0o700 });
  const saved = writeCredentialsFile(pathApi.join(hawkDir, CREDENTIALS_FILE_NAME), connection, { platform, run: options.run, username: options.username });
  const credentialsFile = saved.file;
  log(saved.restricted
    ? `Saved the keys in ${credentialsFile} (readable by you only).`
    : `Saved the keys in ${credentialsFile}. Its access could not be limited to you (icacls failed); it is in your own profile folder.`);

  const directory = expandHome(connection.directory, { home, platform });
  fs.mkdirSync(directory, { recursive: true });
  log(`The files server may use this folder: ${directory}`);

  const locations = clientLocations({ home, platform, env });
  const results = [];
  for (const client of connection.clients) {
    const name = CLIENT_NAMES[client];
    const where = locations[client];
    if (!where.markers.some((marker) => exists(marker)) && !exists(where.config)) {
      results.push({ client, status: "not_installed", file: where.config });
      log(`${name} was not found on this computer: skipped. Install it, then run this file again.`);
      continue;
    }
    try {
      const entry = buildInstallEntry(connection, client, { proxyPath, credentialsFile, directory, nodePath, platform, exists });
      const written = writeClientConfig(where.config, SERVER_NAME, entry, { now: options.now });
      results.push({ client, status: written.changed ? "configured" : "unchanged", ...written });
      if (!written.changed) log(`${name}: already set up (${where.config}), nothing changed.`);
      else log(`${name}: ${written.created ? "made" : "updated"} ${where.config}${written.backup ? ` (the old file is saved as ${written.backup})` : ""}.`);
    } catch (error) {
      results.push({ client, status: "failed", file: where.config, error: error instanceof Error ? error.message : String(error) });
      log(`${name}: could not change ${where.config}: ${error instanceof Error ? error.message : String(error)}. Nothing was changed in it.`);
    }
  }
  return { credentialsFile, directory, results };
}
