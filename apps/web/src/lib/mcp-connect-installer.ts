/**
 * Governance → Model & keys → "Connect an MCP client": the one file an administrator downloads and runs on the
 * computer with Claude Desktop or Cursor (API: POST /ai-systems/{id}/mcp-connections,
 * app/services/mcp_connection_service.py).
 *
 * The file is made here, in the browser, from the connection's one-time answer: the application key and the capability
 * token are only ever in this browser and in that file. It is a short shell (macOS/Linux) or command (Windows) header
 * that finds Node.js and runs the JavaScript after it with that Node.js. The JavaScript
 *   - checks Node.js is 22 or later;
 *   - downloads hawk-mcp-proxy.mjs from this server's downloads and checks its SHA-256 against the one embedded here;
 *   - saves it in ~/.hawk (Windows: %USERPROFILE%\.hawk);
 *   - runs `node hawk-mcp-proxy.mjs install` with the connection on standard input, which writes the credentials file
 *     (chmod 600; Windows: icacls) and merges the "mcpServers" entry into Claude Desktop's and Cursor's configuration
 *     where they are installed (packages/hawk-mcp-proxy/src/client-install.mjs).
 *
 * Every value is checked against its expected characters before it is embedded, and the whole connection is embedded
 * as base64 inside the JavaScript, so nothing in it is ever read by the shell or the command interpreter.
 * A self-signed server certificate is trusted only when the administrator ticks that option: then exactly the
 * certificate the server reported (or, if it reported none, the one it presents on first use) is trusted.
 */

export type InstallerOs = "macos" | "windows" | "linux";
export type McpClient = "claude-desktop" | "cursor";

export const INSTALLER_OS_LABELS: Record<InstallerOs, string> = { macos: "macOS", windows: "Windows", linux: "Linux" };
export const MCP_CLIENT_LABELS: Record<McpClient, string> = { "claude-desktop": "Claude Desktop", cursor: "Cursor" };
export const DEFAULT_FOLDER: Record<InstallerOs, string> = {
  macos: "~/hawk-demo",
  linux: "~/hawk-demo",
  windows: "%USERPROFILE%\\hawk-demo",
};
export const NODE_MARKER = "//HAWK-NODE-BEGIN";
export const MIN_NODE_MAJOR = 22;

/** The one-time answer of POST /ai-systems/{id}/mcp-connections. */
export type McpConnection = {
  ai_system_id: string;
  ai_system_name: string;
  tenant_id: string;
  agent_id: string;
  agent_created: boolean;
  name: string;
  access: "read" | "read_write";
  clients: McpClient[];
  app_key: string;
  capability_token: string;
  app_key_prefix: string;
  token_expires_at: string | null;
  app_key_expires_at: string | null;
  owner_attestation_expires_at: string | null;
  approval_request_id: string | null;
  gateway: string | null;
  proxy: { url: string; sha256: string; version: string; size: number } | null;
  server_certificate_self_signed: boolean;
  server_certificate_pem: string | null;
};

export type McpConnectionItem = {
  agent_id: string;
  name: string;
  status: string;
  access: "read" | "read_write";
  owner_attestation_expires_at: string | null;
  owner_attestation_valid: boolean;
  token_expires_at: string | null;
  live_tokens: number;
  app_key_prefixes: string[];
  created_at: string | null;
};

export type McpConnectionList = {
  ai_system_id: string;
  ai_system_active: boolean;
  jit_approval_required: boolean;
  items: McpConnectionItem[];
  limits: {
    token_days: { default: number; min: number; max: number };
    attestation_minutes: { default: number; min: number; max: number };
  };
  server_certificate_self_signed: boolean;
};

/** A tool description Hawk AI has seen (GET /gateway/mcp/tools/fingerprints): a person approves it before it runs. */
export type McpToolFingerprint = {
  id: string;
  mcp_server_id: string;
  tool_name: string;
  manifest_hash: string;
  trust_status: "unknown" | "approved" | "changed" | "blocked" | "under_review" | string;
  risk_factors: string[];
  last_scanned_at: string | null;
};

export type InstallerInput = {
  os: InstallerOs;
  clients: McpClient[];
  directory: string;
  trustServerCertificate: boolean;
  connection: Pick<McpConnection, "app_key" | "capability_token" | "agent_id" | "ai_system_id" | "tenant_id" | "gateway" | "proxy" | "server_certificate_pem">;
};

export type InstallerFile = { fileName: string; text: string; mimeType: string };

const PATTERNS = {
  app_key: /^hk_app_[0-9a-f]{12}_[A-Za-z0-9_-]{16,200}$/,
  capability_token: /^[A-Za-z0-9_-]{16,256}$/,
  id: /^[A-Za-z0-9_.:-]{1,128}$/,
  sha256: /^[0-9a-f]{64}$/,
  url: /^https?:\/\/[A-Za-z0-9.\-[\]:]+(\/[A-Za-z0-9._~\/-]*)?$/,
  pem: /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?$/,
};

export class InstallerRefused extends Error {}

function check(value: unknown, pattern: RegExp, what: string, max = 2048): string {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text || text.length > max || !pattern.test(text)) {
    throw new InstallerRefused(`The ${what} does not look right, so no installer was made.`);
  }
  return text;
}

export function installerFileName(os: InstallerOs): string {
  if (os === "windows") return "hawk-mcp-connect.cmd";
  if (os === "linux") return "hawk-mcp-connect.sh";
  return "hawk-mcp-connect.command";
}

/** How to run the file, in plain words. */
export function runInstructions(os: InstallerOs): string[] {
  const file = installerFileName(os);
  if (os === "windows") {
    return [
      `Copy ${file} to the computer with Claude Desktop or Cursor and double-click it.`,
      'If Windows says it protected your PC, choose "More info", then "Run anyway" (the file is not signed).',
      "Then quit Claude Desktop or Cursor completely and start it again.",
    ];
  }
  return [
    `Copy ${file} to the computer with Claude Desktop or Cursor.`,
    `Open Terminal and run: bash ~/Downloads/${file}  (or wherever you saved it).`,
    "Then quit Claude Desktop or Cursor completely and start it again.",
  ];
}

/** The folder, checked: no control characters, at most 512 characters. Empty: the default for that OS. */
export function cleanFolder(value: string, os: InstallerOs): string {
  const text = String(value || "").trim() || DEFAULT_FOLDER[os];
  if (text.length > 512 || /[\u0000-\u001f\u007f]/.test(text)) {
    throw new InstallerRefused("The folder for the files server is not valid.");
  }
  return text;
}

/** The gateway: the answer's, or this server's address taken from the proxy's download address. */
export function gatewayOf(connection: InstallerInput["connection"]): string {
  const direct = String(connection.gateway || "").trim().replace(/\/+$/, "");
  if (direct) return direct;
  const url = String(connection.proxy?.url || "");
  return url.replace(/\/downloads\/hawk-mcp-proxy\.mjs$/, "");
}

/** Everything the installer embeds, checked. Throws InstallerRefused. */
export function installerSetup(input: InstallerInput): Record<string, unknown> {
  const { connection } = input;
  if (!connection.proxy) {
    throw new InstallerRefused("This server has no MCP proxy package to download, so no installer can be made. Use the values below by hand.");
  }
  const clients = [...new Set(input.clients)];
  if (!clients.length || clients.some((client) => !(client in MCP_CLIENT_LABELS))) {
    throw new InstallerRefused("Choose Claude Desktop, Cursor or both.");
  }
  if (!(input.os in INSTALLER_OS_LABELS)) throw new InstallerRefused("Choose macOS, Windows or Linux.");
  const proxyUrl = check(connection.proxy.url, PATTERNS.url, "MCP proxy's download address", 1024);
  const gateway = check(gatewayOf(connection), PATTERNS.url, "server address", 512);
  if (new URL(proxyUrl).origin !== new URL(gateway).origin) {
    throw new InstallerRefused("The MCP proxy's download address is not on this server, so no installer was made.");
  }
  const pem = input.trustServerCertificate && connection.server_certificate_pem
    ? `${check(connection.server_certificate_pem, PATTERNS.pem, "server certificate", 16384)}\n`
    : "";
  return {
    connection: {
      gateway,
      app_key: check(connection.app_key, PATTERNS.app_key, "application key", 256),
      capability_token: check(connection.capability_token, PATTERNS.capability_token, "capability token", 256),
      agent_id: check(connection.agent_id, PATTERNS.id, "agent ID", 128),
      ai_system_id: check(connection.ai_system_id, PATTERNS.id, "AI system ID", 128),
      tenant_id: check(connection.tenant_id, PATTERNS.id, "organisation ID", 128),
    },
    clients,
    directory: cleanFolder(input.directory, input.os),
    proxy_url: proxyUrl,
    proxy_sha256: check(connection.proxy.sha256, PATTERNS.sha256, "MCP proxy's SHA-256", 64),
    trust_server_certificate: Boolean(input.trustServerCertificate),
    server_certificate_pem: pem,
    min_node_major: MIN_NODE_MAJOR,
  };
}

function base64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

// Runs the JavaScript after NODE_MARKER in this very file, with any Node.js (the version is checked inside). It uses
// backticks for its strings and none of " ' % ^ & | < >, so it is the same text in a bash single-quoted string and in a
// cmd double-quoted argument.
const LOADER = [
  "const f=process.argv[1],t=require(`fs`).readFileSync(f,`utf8`),m=`//HAWK`+`-NODE-BEGIN`,i=t.lastIndexOf(m);",
  "if(i===-1){console.error(`This installer file is damaged: download it again.`);process.exit(1)}",
  "require(`vm`).runInThisContext(`(function(require,process){`+t.slice(i)+`\\n})`,{filename:f})(require,process)",
].join("");

const SHELL_HEADER = [
  "#!/bin/bash",
  "# Hawk AI: connect Claude Desktop and/or Cursor on this computer to Hawk AI's MCP proxy.",
  "# Made by the Hawk AI console (Governance > Model & keys > Connect an MCP client). It holds this connection's keys:",
  "# keep it private and delete it once it has run. Run it with: bash hawk-mcp-connect.command",
  'PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.volta/bin:$HOME/.local/bin"',
  'NODE="$(command -v node 2>/dev/null || true)"',
  'if [ -z "$NODE" ] && [ -s "$HOME/.nvm/nvm.sh" ]; then . "$HOME/.nvm/nvm.sh" >/dev/null 2>&1; NODE="$(command -v node 2>/dev/null || true)"; fi',
  'if [ -z "$NODE" ]; then',
  `  echo "Node.js ${MIN_NODE_MAJOR} or later is needed. Install the current Node.js LTS from https://nodejs.org, then run this file again."`,
  "  status=1",
  "else",
  `  "$NODE" -e '${LOADER}' "$0"`,
  "  status=$?",
  "fi",
  'if [ -t 0 ]; then echo; read -r -p "Press Return to close. " _; fi',
  'exit "$status"',
];

const CMD_HEADER = [
  "@echo off",
  "rem Hawk AI: connect Claude Desktop and/or Cursor on this computer to Hawk AI's MCP proxy.",
  "rem Made by the Hawk AI console. It holds this connection's keys: keep it private and delete it once it has run.",
  "setlocal",
  "where node >nul 2>nul",
  "if errorlevel 1 goto nonode",
  `node -e "${LOADER}" "%~f0"`,
  "set HAWK_STATUS=%ERRORLEVEL%",
  "echo.",
  "pause",
  "exit /b %HAWK_STATUS%",
  ":nonode",
  `echo Node.js ${MIN_NODE_MAJOR} or later is needed. Install the current Node.js LTS from https://nodejs.org, then run this file again.`,
  "pause",
  "exit /b 1",
];

/** The installer's JavaScript (runs inside a function: `return` ends it). */
export const NODE_BODY = String.raw`"use strict";
var fs = require("fs"), os = require("os"), path = require("path"), crypto = require("crypto"), net = require("net");
var http = require("http"), https = require("https"), tls = require("tls"), childProcess = require("child_process");
var setup = JSON.parse(Buffer.from(HAWK_SETUP_B64, "base64").toString("utf8"));
function say(line) { process.stdout.write(line + "\n"); }
function stop(line) { process.stderr.write("\nHawk AI setup stopped: " + line + "\n"); process.exitCode = 1; }
var major = parseInt(String(process.versions.node).split(".")[0], 10);
if (!(major >= setup.min_node_major)) {
  stop("Node.js " + setup.min_node_major + " or later is needed (this computer has " + process.versions.node + "). Install the current Node.js LTS from https://nodejs.org, then run this file again.");
  return;
}
main().then(function (code) { process.exitCode = code; }, function (error) { stop(error && error.message ? error.message : String(error)); });

async function main() {
  var names = setup.clients.map(function (c) { return c === "cursor" ? "Cursor" : "Claude Desktop"; }).join(" and ");
  say("Hawk AI: setting up " + names + " on this computer for " + setup.connection.gateway);
  var hawkDir = path.join(os.homedir(), ".hawk");
  fs.mkdirSync(hawkDir, { recursive: true, mode: 448 });
  var url = new URL(setup.proxy_url);
  var ca = null, caFile = "";
  if (setup.trust_server_certificate && url.protocol === "https:") {
    var pem = setup.server_certificate_pem;
    if (pem) {
      say("Trusting this server's self-signed certificate, as the console reported it (you chose this in the console).");
    } else {
      pem = await serverCertificate(url);
      say("Trusting the certificate this server presents now (you chose this in the console; the server did not report one).");
    }
    caFile = path.join(hawkDir, "hawk-server-ca.pem");
    fs.writeFileSync(caFile, pem, { mode: 420 });
    ca = tls.rootCertificates.concat([pem]);
    say("Saved it in " + caFile + "; only Hawk AI's MCP proxy uses it.");
  }
  var body = await download(url, ca, 0);
  var digest = crypto.createHash("sha256").update(body).digest("hex");
  if (digest !== setup.proxy_sha256) {
    throw new Error("the downloaded MCP proxy's SHA-256 (" + digest + ") is not the one the console expected (" + setup.proxy_sha256 + "). Nothing was installed. If the server was updated, make a new installer in the console.");
  }
  var proxyPath = path.join(hawkDir, "hawk-mcp-proxy.mjs");
  fs.writeFileSync(proxyPath + ".download", body, { mode: 420 });
  fs.renameSync(proxyPath + ".download", proxyPath);
  say("Downloaded the Hawk MCP proxy and checked its SHA-256: " + proxyPath);
  var input = JSON.stringify(Object.assign({}, setup.connection, { clients: setup.clients, directory: setup.directory, extra_ca_file: caFile }));
  var ran = childProcess.spawnSync(process.execPath, [proxyPath, "install", "--proxy-path", proxyPath], { input: input, stdio: ["pipe", "inherit", "inherit"], windowsHide: true });
  if (ran.error) throw ran.error;
  return ran.status === null ? 1 : ran.status;
}

function explain(error, url) {
  var code = (error && error.code) || "";
  if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS|HOSTNAME|ALTNAME/.test(code)) {
    return new Error("this computer does not trust " + url.host + "'s HTTPS certificate (" + code + "). If the server uses a self-signed certificate, make a new installer in the console with that option ticked.");
  }
  if (/ENOTFOUND|ECONNREFUSED|EHOSTUNREACH|ETIMEDOUT|ECONNRESET|EAI_AGAIN/.test(code)) {
    return new Error("could not reach " + url.host + " (" + code + "). Check that this computer can open the Hawk AI console.");
  }
  return error;
}

function download(url, ca, redirects) {
  return new Promise(function (resolve, reject) {
    var options = { headers: { "User-Agent": "hawk-mcp-connect" }, timeout: 60000 };
    if (ca) options.ca = ca;
    var req = (url.protocol === "https:" ? https : http).get(url, options, function (res) {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects < 3) {
        res.resume();
        var next = new URL(res.headers.location, url);
        if (next.origin !== url.origin) { reject(new Error("the server sent the download to " + next.origin + "; stopped.")); return; }
        resolve(download(next, ca, redirects + 1));
        return;
      }
      if (res.statusCode !== 200) { res.resume(); reject(new Error("the server answered HTTP " + res.statusCode + " for " + url.href + ".")); return; }
      var chunks = [], size = 0;
      res.on("data", function (chunk) {
        size += chunk.length;
        if (size > 8388608) { req.destroy(new Error("the MCP proxy download is too large.")); return; }
        chunks.push(chunk);
      });
      res.on("end", function () { resolve(Buffer.concat(chunks)); });
      res.on("error", function (error) { reject(explain(error, url)); });
    });
    req.on("timeout", function () { req.destroy(new Error("the server did not answer in time.")); });
    req.on("error", function (error) { reject(explain(error, url)); });
  });
}

function serverCertificate(url) {
  return new Promise(function (resolve, reject) {
    var host = url.hostname.replace(/^\[|\]$/g, "");
    var socket = tls.connect({ host: host, port: Number(url.port || 443), servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false }, function () {
      var cert = socket.getPeerCertificate(true);
      socket.end();
      if (!cert || !cert.raw) { reject(new Error("the server sent no certificate.")); return; }
      var seen = {};
      while (cert.issuerCertificate && cert.issuerCertificate.raw && cert.issuerCertificate !== cert && !seen[cert.fingerprint256]) {
        seen[cert.fingerprint256] = true;
        cert = cert.issuerCertificate;
      }
      resolve("-----BEGIN CERTIFICATE-----\n" + cert.raw.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n");
    });
    socket.setTimeout(30000, function () { socket.destroy(new Error("the server did not answer in time.")); });
    socket.on("error", function (error) { reject(explain(error, url)); });
  });
}
`;

/** The installer for one OS. Throws InstallerRefused when a value is not as expected (nothing is made then). */
export function buildInstaller(input: InstallerInput): InstallerFile {
  const setup = installerSetup(input);
  const javascript = `${NODE_MARKER}\nvar HAWK_SETUP_B64 = "${base64Utf8(JSON.stringify(setup))}";\n${NODE_BODY}`;
  if (input.os === "windows") {
    // cmd reads its part line by line and stops at "exit /b"; it needs CRLF line ends.
    const text = [...CMD_HEADER, javascript].join("\n").replace(/\r?\n/g, "\r\n");
    return { fileName: installerFileName("windows"), text, mimeType: "application/octet-stream" };
  }
  const header = SHELL_HEADER.map((line) => line.replace("hawk-mcp-connect.command", installerFileName(input.os)));
  return { fileName: installerFileName(input.os), text: `${[...header, javascript].join("\n")}`, mimeType: "application/octet-stream" };
}

/** The refusal in an API error (the client throws the answer's text): its code, message and any approval to wait for. */
export function connectionRefusal(error: unknown): { code: string; message: string; approvalRequestId: string; agentId: string } {
  // An ApiError (lib/api-error.ts) keeps the API's answer in body; its message is the readable sentence.
  const body = (error as { body?: unknown } | null)?.body;
  const text = typeof body === "string" && body ? body : error instanceof Error ? error.message : String(error || "");
  try {
    const parsed = JSON.parse(text) as { detail?: unknown };
    const detail = parsed && typeof parsed.detail === "object" && parsed.detail ? (parsed.detail as Record<string, unknown>) : {};
    const message = typeof parsed.detail === "string" ? parsed.detail : String(detail.message || "");
    return {
      code: String(detail.code || ""),
      message: message || "The connection could not be made.",
      approvalRequestId: String(detail.approval_request_id || ""),
      agentId: String(detail.agent_id || ""),
    };
  } catch {
    return { code: "", message: text || "The connection could not be made.", approvalRequestId: "", agentId: "" };
  }
}

/** Plain words for when the attestation runs out. */
export function attestationNote(expiresAt: string | null, now: Date = new Date()): string {
  if (!expiresAt) return "No owner attestation.";
  const expiry = new Date(expiresAt);
  if (Number.isNaN(expiry.getTime())) return "No owner attestation.";
  const minutes = Math.round((expiry.getTime() - now.getTime()) / 60000);
  if (minutes <= 0)
    return "Owner attestation has run out and was not renewed automatically (the administrator who connected it is no longer one, or its keys or AI system stopped): tool calls are refused until you renew it.";
  if (minutes < 120) return `Owner attestation renews automatically; the current one lasts ${minutes} more minute${minutes === 1 ? "" : "s"}.`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `Owner attestation runs out in ${hours} hours.`;
  return `Owner attestation runs out in ${Math.round(hours / 24)} days.`;
}
