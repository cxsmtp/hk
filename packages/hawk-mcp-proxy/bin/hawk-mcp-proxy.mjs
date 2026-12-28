#!/usr/bin/env node
import { readFileSync } from "node:fs";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { installConnection } from "../src/client-install.mjs";
import {
  buildClientConfig,
  configFileLocation,
  readCredentialsFile,
  setupSteps,
} from "../src/client-config.mjs";
import { HawkEndpointClient } from "../src/endpoint-client.mjs";
import { normalizeMcpStdioFraming } from "../src/framing.mjs";
import { HawkGatewayClient } from "../src/hawk-client.mjs";
import { HawkMcpProxy } from "../src/proxy.mjs";

// The release bundle (scripts/build-bundle.mjs) replaces __HAWK_MCP_PROXY_VERSION__; from the repository, package.json.
const VERSION = typeof __HAWK_MCP_PROXY_VERSION__ === "string" ? __HAWK_MCP_PROXY_VERSION__ : packageVersion();

const argv = process.argv.slice(2);
if (argv[0] === "install") {
  // The console's one-file installer runs this with the connection as JSON on standard input (src/client-install.mjs).
  const code = await runInstall(parseArgs(argv.slice(1)).options);
  await flushStdout();
  process.exit(code);
}
if (argv[0] === "config") {
  const code = printClientConfig(parseArgs(argv.slice(1)).options);
  await flushStdout();
  process.exit(code);
}
const parsed = parseArgs(argv);
if (parsed.options.version) {
  console.log(VERSION);
  await flushStdout();
  process.exit(0);
}

if (parsed.options.help || !parsed.childCommand) {
  console.error([
    `hawk-mcp-proxy ${VERSION}`,
    "Usage: hawk-mcp-proxy [--endpoint-socket PATH --endpoint-device-thumbprint SHA256 | --gateway URL (--app-key hk_app_... | --tenant ID --token TOKEN) | --credentials-file PATH] [--agent-id ID --capability-token TOKEN] [--ai-system-id ID] [--actor-id USER] [--session-id ID] [--server-id ID] [--server-url HTTP(S)-URL] [--repository-scope github.com/owner/repository] [--client-app NAME] [--stdio-framing ndjson|content-length] [--allowed-tools comma,separated,names] [--result-inspection-mode(s) ...] [--pass-env NAME[,NAME]] -- <mcp command> [args...]",
    "       hawk-mcp-proxy config --gateway URL [--client claude-desktop|cursor] [--os macos|windows] [--directory DIR] [--proxy-path PATH] [--agent-id ID] [--credentials-file PATH] [--node PATH] [--npx PATH]",
    "       hawk-mcp-proxy install [--proxy-path PATH] < connection.json   (set up Claude Desktop / Cursor on this computer)",
    "Keys: --app-key or HAWK_APP_KEY (an application key with the \"mcp\" scope; the tenant and AI system are the key's), or",
    "--token/HAWK_ACCESS_TOKEN with --tenant/HAWK_TENANT_ID, or a credentials file (JSON, chmod 600) with app_key,",
    "capability_token, agent_id. With --agent-id and no --session-id the proxy opens its own MCP session.",
  ].join("\n"));
  if (parsed.options.help) {
    process.exit(0);
  }
  process.exit(2);
}

let credentials = {};
const credentialsFile = parsed.options["credentials-file"] || process.env.HAWK_MCP_CREDENTIALS_FILE;
if (credentialsFile) {
  try {
    credentials = readCredentialsFile(credentialsFile);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(2);
  }
}
const appKey = parsed.options["app-key"] || process.env.HAWK_APP_KEY || credentials.app_key || "";
const agentId = parsed.options["agent-id"] || process.env.HAWK_AGENT_ID || credentials.agent_id || null;

let stdioFraming;
try {
  stdioFraming = normalizeMcpStdioFraming(
    parsed.options["stdio-framing"] || process.env.HAWK_MCP_STDIO_FRAMING || "ndjson",
  );
} catch {
  console.error("Invalid MCP stdio framing mode; use ndjson or content-length");
  process.exit(2);
}

const endpointSocket = parsed.options["endpoint-socket"] || process.env.HAWK_ENDPOINT_SOCKET;
const endpointDeviceThumbprint = String(
  parsed.options["endpoint-device-thumbprint"]
  || process.env.HAWK_ENDPOINT_DEVICE_THUMBPRINT
  || "",
).trim().toLowerCase();
if (endpointSocket && !/^[0-9a-f]{64}$/.test(endpointDeviceThumbprint)) {
  console.error("A managed endpoint device-key thumbprint is required in endpoint mode");
  process.exit(2);
}
const hawkClient = endpointSocket
  ? new HawkEndpointClient({
      socketPath: endpointSocket,
      trustedDeviceThumbprint: endpointDeviceThumbprint,
      timeoutMs: process.env.HAWK_ENDPOINT_TIMEOUT_MS,
      maxRequestBytes: process.env.HAWK_ENDPOINT_MAX_REQUEST_BYTES,
      maxResponseBytes: process.env.HAWK_ENDPOINT_MAX_RESPONSE_BYTES,
    })
  : null;
let proxy;
try {
  const client = hawkClient || new HawkGatewayClient({
    apiUrl: parsed.options.gateway || process.env.HAWK_API_URL || credentials.gateway,
    tenantId: parsed.options.tenant || process.env.HAWK_TENANT_ID || credentials.tenant_id,
    accessToken: parsed.options.token || process.env.HAWK_ACCESS_TOKEN || credentials.access_token,
    appKey,
  });
  proxy = new HawkMcpProxy({
    childCommand: parsed.childCommand,
    childArgs: parsed.childArgs,
    hawkClient: client,
    // With an application key the AI system is the key's: an empty id is filled in by Hawk.
    aiSystemId: parsed.options["ai-system-id"] || process.env.HAWK_AI_SYSTEM_ID || credentials.ai_system_id
      || (client.usesAppKey ? "" : undefined),
    // Hawk checks that the actor is the agent the capability token was issued to.
    actorId: parsed.options["actor-id"]
      || process.env.HAWK_ACTOR_ID
      || credentials.actor_id
      || agentId
      || (endpointSocket ? undefined : "unknown"),
    capabilityToken: parsed.options["capability-token"] || process.env.HAWK_CAPABILITY_TOKEN || credentials.capability_token || "mcp-client",
    agentId,
    sessionExpiresMinutes: parsed.options["session-expires-minutes"] || process.env.HAWK_MCP_SESSION_EXPIRES_MINUTES,
    mcpServerId: parsed.options["server-id"] || process.env.HAWK_MCP_SERVER_ID || "unknown-mcp-server",
    repositoryScope: parsed.options["repository-scope"] || process.env.HAWK_GITHUB_REPOSITORY_SCOPE || null,
    chainId: parsed.options["chain-id"] || process.env.HAWK_CHAIN_ID || null,
    sessionId: parsed.options["session-id"] || process.env.HAWK_SESSION_ID || null,
    clientApp: parsed.options["client-app"] || process.env.HAWK_MCP_CLIENT_APP || null,
    mcpServerUrl: parsed.options["server-url"] || process.env.HAWK_MCP_SERVER_URL || null,
    stdioFraming,
    scanDeadlineMs: process.env.HAWK_MCP_SCAN_DEADLINE_MS,
    allowedTools: parsed.options["allowed-tools"] || process.env.HAWK_MCP_ALLOWED_TOOLS || null,
    resultInspectionEnabled: process.env.HAWK_MCP_RESULT_INSPECTION_ENABLED === "true",
    resultInspectionMaxBytes: process.env.HAWK_MCP_RESULT_INSPECTION_MAX_BYTES,
    // off | annotate (default) | redact | block, for every label, and per label as label=mode pairs, e.g.
    // HAWK_MCP_RESULT_INSPECTION_MODES="secret_or_credential=redact,injected_or_override_instruction=block".
    resultInspectionMode: parsed.options["result-inspection-mode"] || process.env.HAWK_MCP_RESULT_INSPECTION_MODE || null,
    resultInspectionModes: parsed.options["result-inspection-modes"] || process.env.HAWK_MCP_RESULT_INSPECTION_MODES || null,
    // The MCP server gets only a minimal environment (src/proxy.mjs CHILD_ENVIRONMENT_ALLOWLIST) and the variables
    // named here, such as the API key it needs. Hawk's own tokens can never be named.
    passEnv: [parsed.options["pass-env"], process.env.HAWK_MCP_PASS_ENV].filter(Boolean).join(","),
    // Hawk AI Deceive: the decoy tools Hawk sends are added unless turned off here.
    decoysEnabled: String(process.env.HAWK_MCP_DECOYS || "").toLowerCase() !== "off",
  });
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(2);
}

proxy.start();

function packageVersion() {
  try {
    return JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version || "0.0.0";
  } catch {
    return "0.0.0";
  }
}

// process.exit() does not wait for a piped stdout: let what was printed get out first.
function flushStdout() {
  return new Promise((resolve) => process.stdout.write("", () => resolve()));
}

function printClientConfig(options) {
  if (options.help) {
    console.error("Usage: hawk-mcp-proxy config --gateway URL [--client claude-desktop|cursor] [--os macos|windows] [--server filesystem] [--directory DIR] [--proxy-path PATH] [--agent-id ID] [--credentials-file PATH] [--node PATH] [--npx PATH] [--name NAME]");
    return 0;
  }
  const platform = options.os || (process.platform === "win32" ? "windows" : "macos");
  try {
    const config = buildClientConfig({
      client: options.client || "claude-desktop",
      platform,
      server: options.server || "filesystem",
      gateway: options.gateway || process.env.HAWK_API_URL,
      directory: options.directory,
      proxyPath: options["proxy-path"],
      nodePath: options.node,
      npxPath: options.npx,
      agentId: options["agent-id"],
      credentialsFile: options["credentials-file"],
      serverName: options.name,
    });
    const client = options.client || "claude-desktop";
    console.log(JSON.stringify(config, null, 2));
    console.error(`# ${configFileLocation(client, platform)}`);
    setupSteps({ client, platform, credentialsFile: options["credentials-file"] })
      .forEach((step, index) => console.error(`# ${index + 1}. ${step}`));
    return 0;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 2;
  }
}

async function runInstall(options) {
  if (options.help) {
    console.error("Usage: hawk-mcp-proxy install < connection.json   (the console's \"Connect an MCP client\" installer runs this)");
    return 0;
  }
  let payload;
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of process.stdin) {
      size += chunk.length;
      if (size > 64 * 1024) throw new Error("too large");
      chunks.push(chunk);
    }
    payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    console.error("hawk-mcp-proxy install reads the connection as JSON on standard input; none was given.");
    return 2;
  }
  try {
    const { results } = installConnection(payload, {
      proxyPath: options["proxy-path"] || fileURLToPath(import.meta.url),
      log: (line) => console.log(line),
    });
    const configured = results.filter((item) => item.status === "configured" || item.status === "unchanged");
    if (!configured.length) {
      console.log("No client was set up: neither Claude Desktop nor Cursor was found, or its file could not be changed.");
      return 1;
    }
    const names = configured.map((item) => (item.client === "cursor" ? "Cursor" : "Claude Desktop")).join(" and ");
    console.log(`Done. Quit ${names} completely and start ${configured.length > 1 ? "them" : "it"} again: the files server appears as "hawk-filesystem", and Hawk AI decides each of its tool calls.`);
    return results.some((item) => item.status === "failed") ? 1 : 0;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 2;
  }
}

function parseArgs(args) {
  const options = {};
  const separator = args.indexOf("--");
  const optionArgs = separator === -1 ? args : args.slice(0, separator);
  const childArgs = separator === -1 ? [] : args.slice(separator + 1);

  for (let i = 0; i < optionArgs.length; i += 1) {
    const arg = optionArgs[i];
    if (!arg.startsWith("--")) {
      continue;
    }
    const key = arg.slice(2);
    const next = optionArgs[i + 1];
    if (next && !next.startsWith("--")) {
      options[key] = next;
      i += 1;
    } else {
      options[key] = "true";
    }
  }

  return {
    options,
    childCommand: childArgs[0],
    childArgs: childArgs.slice(1),
  };
}
