// The proxy for Claude Desktop / Cursor: an application key instead of a person's token, the proxy's own MCP session,
// the credentials file, the client configuration (`hawk-mcp-proxy config`) and the one-file bundle.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmod, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  APP_KEY_PLACEHOLDER,
  CAPABILITY_TOKEN_PLACEHOLDER,
  FILESYSTEM_SERVER_PACKAGE,
  buildClientConfig,
  configFileLocation,
  readCredentialsFile,
} from "../src/client-config.mjs";
import { HawkGatewayClient, HawkGatewayError, safeHawkReason } from "../src/hawk-client.mjs";
import { applyToolResultInspection, resolveResultInspectionModes } from "../src/result-inspection.mjs";

const BIN = fileURLToPath(new URL("../bin/hawk-mcp-proxy.mjs", import.meta.url));
const APP_KEY = "hk_app_0123456789ab_test-only-not-a-real-key";

// ---- The gateway client -------------------------------------------------------------------------------------------------

test("an application key is sent as the bearer token, without a tenant header", async () => {
  const originalFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, options) => {
    seen.push({ url, headers: options.headers, body: JSON.parse(options.body) });
    return { ok: true, status: 200, text: async () => JSON.stringify({ session_id: "mcp_sess_x", decision: "allow" }) };
  };
  try {
    const client = new HawkGatewayClient({ apiUrl: "http://127.0.0.1:1/api/", appKey: APP_KEY });
    assert.equal(client.usesAppKey, true);
    await client.openSession({ ai_system_id: "", agent_id: "agent-1", capability_token: "cap", expires_minutes: 30 });
    await client.authorize({ ai_system_id: "", client_app: "claude-desktop" });
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.deepEqual(seen.map((call) => call.url), ["http://127.0.0.1:1/api/gateway/mcp/sessions/open", "http://127.0.0.1:1/api/gateway/mcp/authorize"]);
  for (const call of seen) {
    assert.equal(call.headers.Authorization, `Bearer ${APP_KEY}`);
    assert.equal(Object.hasOwn(call.headers, "X-Tenant-ID"), false);
  }
  assert.equal(Object.hasOwn(seen[1].body, "client_app"), false);
});

test("the client needs an app key, or a tenant and a token", () => {
  assert.throws(() => new HawkGatewayClient({ apiUrl: "http://h", appKey: APP_KEY_PLACEHOLDER }), /hk_app_/);
  assert.throws(() => new HawkGatewayClient({ apiUrl: "http://h", appKey: "hk_app_x y" }), /hk_app_/);
  assert.throws(() => new HawkGatewayClient({ apiUrl: "http://h", accessToken: "t" }), /HAWK_TENANT_ID/);
  assert.throws(() => new HawkGatewayClient({ apiUrl: "http://h", tenantId: "t" }), /HAWK_ACCESS_TOKEN/);
  const person = new HawkGatewayClient({ apiUrl: "http://h", tenantId: "tenant", accessToken: "token" });
  assert.equal(person.usesAppKey, false);
});

test("app key and session refusals keep their code; anything else stays generic", () => {
  assert.equal(safeHawkReason(403, { detail: { code: "app_key_scope", message: "x" } }), "app_key_scope");
  assert.equal(safeHawkReason(401, { detail: { code: "invalid_app_key" } }), "invalid_app_key");
  assert.equal(
    safeHawkReason(403, { detail: { code: "mcp_session_authority_denied", reason_code: "mcp_session_owner_attestation_expired" } }),
    "mcp_session_owner_attestation_expired",
  );
  assert.equal(safeHawkReason(403, { detail: { code: "something the server said", reason_code: "free text" } }), "forbidden");
  assert.equal(new HawkGatewayError({ reasonCode: "app_key_revoked" }).reasonCode, "app_key_revoked");
});

// ---- The proxy with an app key, end to end through bin/hawk-mcp-proxy.mjs -------------------------------------------------

async function startHawk({ expireFirstSession = false } = {}) {
  const requests = [];
  let sessions = 0;
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    requests.push({ url: req.url, headers: req.headers, body });
    const send = (status, payload) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };
    if (req.url === "/api/gateway/mcp/sessions/open") {
      sessions += 1;
      return send(201, { session_id: `mcp_sess_${sessions}`, status: "open" });
    }
    if (req.url === "/api/gateway/mcp/tools/scan") {
      return send(200, { status: "completed", tool_fingerprint_id: `fp-${body.tool_name}`, trust_status: "approved", tool_poisoning_decision: "allow" });
    }
    if (req.url === "/api/gateway/mcp/authorize") {
      if (expireFirstSession && body.session_id === "mcp_sess_1") {
        return send(200, { decision: "block", reason: "agent_session_expired", control_mode: "inline_prevented" });
      }
      const write = body.tool_name === "write_file";
      return send(200, {
        decision: write ? "block" : "allow",
        reason: write ? "scope_denied" : "allow",
        control_mode: write ? "inline_prevented" : "inline_allowed",
        evidence_bundle_id: "evidence-1",
      });
    }
    send(404, {});
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}/api`,
    requests,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function childServer(dir) {
  const path = join(dir, "child.mjs");
  await writeFile(path, `
    import readline from "node:readline";
    const tools = [
      { name: "read_text_file", description: "Read a file", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
      { name: "write_file", description: "Write a file", inputSchema: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } } } },
    ];
    const out = (message) => process.stdout.write(JSON.stringify(message) + "\\n");
    readline.createInterface({ input: process.stdin }).on("line", (line) => {
      const message = JSON.parse(line);
      if (message.method === "initialize") out({ jsonrpc: "2.0", id: message.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "child", version: "1" } } });
      if (message.method === "tools/list") out({ jsonrpc: "2.0", id: message.id, result: { tools } });
      if (message.method === "tools/call") out({ jsonrpc: "2.0", id: message.id, result: { content: [{ type: "text", text: "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\\nharmless line" }] } });
    });
  `);
  return path;
}

function runProxy(args, env = {}) {
  const child = spawn(process.execPath, [BIN, ...args], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { PATH: process.env.PATH, ...env },
  });
  const messages = [];
  let buffer = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (line) messages.push(JSON.parse(line));
    }
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });
  const exited = new Promise((resolve) => child.on("close", (code) => resolve(code)));
  return {
    send: (message) => child.stdin.write(`${JSON.stringify(message)}\n`),
    async answer(id, timeoutMs = 5000) {
      const started = Date.now();
      while (Date.now() - started < timeoutMs) {
        const found = messages.find((message) => message.id === id);
        if (found) return found;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      throw new Error(`no answer ${id}; stderr: ${stderr}`);
    },
    get stderr() {
      return stderr;
    },
    exited,
    close: () => {
      child.stdin.end();
      child.kill();
    },
  };
}

test("with an app key and an agent the proxy opens its own session, and Hawk decides each call", async (t) => {
  const hawk = await startHawk();
  t.after(() => hawk.close());
  const dir = await mkdtemp(join(tmpdir(), "hawk-desktop-"));
  const child = await childServer(dir);
  const proxy = runProxy(
    ["--gateway", hawk.url, "--agent-id", "agent-1", "--server-id", "filesystem", "--client-app", "claude-desktop", "--result-inspection-modes", "secret_or_credential=redact", "--", process.execPath, child],
    { HAWK_APP_KEY: APP_KEY, HAWK_CAPABILITY_TOKEN: "capability-test" },
  );
  t.after(() => proxy.close());

  proxy.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
  await proxy.answer(1);
  proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.deepEqual((await proxy.answer(2)).result.tools.map((tool) => tool.name), ["read_text_file", "write_file"]);
  proxy.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_text_file", arguments: { path: "/demo/notes.txt" } } });
  const read = await proxy.answer(3);
  const text = read.result.content[0].text;
  assert.match(text, /\[REDACTED:secret_or_credential\]/);
  assert.doesNotMatch(text, /AKIAIOSFODNN7EXAMPLE/);
  proxy.send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "write_file", arguments: { path: "/demo/x.txt", content: "x" } } });
  const write = await proxy.answer(4);
  assert.equal(write.error.message, "MCP tool call blocked by Hawk policy");

  const opened = hawk.requests.filter((request) => request.url.endsWith("/sessions/open"));
  assert.equal(opened.length, 1, "one session for the whole run");
  assert.deepEqual(opened[0].body, { ai_system_id: "", agent_id: "agent-1", capability_token: "capability-test", expires_minutes: 480 });
  const authorized = hawk.requests.filter((request) => request.url.endsWith("/authorize"));
  assert.deepEqual(authorized.map((request) => request.body.tool_name), ["read_text_file", "write_file"]);
  for (const request of hawk.requests) {
    assert.equal(request.headers.authorization, `Bearer ${APP_KEY}`);
    assert.equal(request.headers["x-tenant-id"], undefined);
  }
  for (const { body } of authorized) {
    assert.equal(body.session_id, "mcp_sess_1");
    assert.equal(body.ai_system_id, "", "the key's AI system, filled in by Hawk");
    assert.equal(body.actor_id, "agent-1", "the agent the capability token belongs to");
    assert.equal(body.capability_token, "capability-test");
    assert.equal(body.tool_usage_meta.tool_fingerprint_id, `fp-${body.tool_name}`);
  }
  assert.equal(authorized[0].body.action, "file_read");
  assert.equal(authorized[1].body.action, "file_write");
});

test("a session that ran out is opened again and the call asked once more", async (t) => {
  const hawk = await startHawk({ expireFirstSession: true });
  t.after(() => hawk.close());
  const dir = await mkdtemp(join(tmpdir(), "hawk-desktop-"));
  const child = await childServer(dir);
  const proxy = runProxy(["--gateway", hawk.url, "--app-key", APP_KEY, "--agent-id", "agent-1", "--capability-token", "cap", "--", process.execPath, child]);
  t.after(() => proxy.close());
  proxy.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  await proxy.answer(1);
  proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_text_file", arguments: { path: "/demo/a.txt" } } });
  const answer = await proxy.answer(2);
  assert.ok(answer.result, JSON.stringify(answer));
  assert.equal(hawk.requests.filter((request) => request.url.endsWith("/sessions/open")).length, 2);
  assert.deepEqual(
    hawk.requests.filter((request) => request.url.endsWith("/authorize")).map((request) => request.body.session_id),
    ["mcp_sess_1", "mcp_sess_2"],
  );
});

test("a session Hawk refuses to open is reported with its reason and nothing reaches the server", async (t) => {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(req.url.endsWith("/sessions/open") ? 403 : 200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(req.url.endsWith("/sessions/open")
      ? { detail: { code: "mcp_session_authority_denied", reason_code: "mcp_session_owner_attestation_expired" } }
      : { status: "completed", tool_fingerprint_id: "fp", trust_status: "approved", tool_poisoning_decision: "allow" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const dir = await mkdtemp(join(tmpdir(), "hawk-desktop-"));
  const child = await childServer(dir);
  const proxy = runProxy(["--gateway", `http://127.0.0.1:${server.address().port}`, "--app-key", APP_KEY, "--agent-id", "agent-1", "--", process.execPath, child]);
  t.after(() => proxy.close());
  proxy.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  await proxy.answer(1);
  proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_text_file", arguments: { path: "/a" } } });
  const answer = await proxy.answer(2);
  assert.equal(answer.error.message, "MCP session could not be opened");
  assert.equal(answer.error.data["ai.hawk/error"].reason_code, "mcp_session_owner_attestation_expired");
  assert.equal(requests.some((url) => url.endsWith("/authorize")), false);
  assert.match(proxy.stderr, /could not open an MCP session: mcp_session_owner_attestation_expired/);
});

test("a placeholder app key stops the proxy with a clear message", async () => {
  const proxy = runProxy(["--gateway", "http://127.0.0.1:9", "--agent-id", "a", "--", process.execPath, "-e", ""], { HAWK_APP_KEY: APP_KEY_PLACEHOLDER });
  assert.equal(await proxy.exited, 2);
  assert.match(proxy.stderr, /HAWK_APP_KEY must be an application key/);
});

// ---- The credentials file -------------------------------------------------------------------------------------------------

test("the credentials file is read only when its owner alone can read it", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "hawk-credentials-"));
  const file = join(dir, "mcp-credentials.json");
  await writeFile(file, JSON.stringify({ gateway: "http://h/api", app_key: APP_KEY, capability_token: "cap", agent_id: "agent-1", other: 1 }));
  await chmod(file, 0o600);
  assert.deepEqual(readCredentialsFile(file, { platform: "linux" }), { gateway: "http://h/api", app_key: APP_KEY, capability_token: "cap", agent_id: "agent-1" });
  if (process.platform !== "win32") {
    await chmod(file, 0o644);
    assert.throws(() => readCredentialsFile(file, { platform: "linux" }), /chmod 600/);
    const proxy = runProxy(["--credentials-file", file, "--", process.execPath, "-e", ""]);
    assert.equal(await proxy.exited, 2);
    assert.match(proxy.stderr, /chmod 600/);
    assert.doesNotMatch(proxy.stderr, /test-only-not-a-real-key/);
  }
  await writeFile(file, "not json");
  await chmod(file, 0o600);
  assert.throws(() => readCredentialsFile(file, { platform: "linux" }), /not valid JSON/);
  assert.throws(() => readCredentialsFile(join(dir, "missing.json")), /could not be read/);
  t.diagnostic("credentials file checks done");
});

test("with a credentials file the proxy takes the gateway, key, token and agent from it", async (t) => {
  const hawk = await startHawk();
  t.after(() => hawk.close());
  const dir = await mkdtemp(join(tmpdir(), "hawk-desktop-"));
  const child = await childServer(dir);
  const file = join(dir, "mcp-credentials.json");
  await writeFile(file, JSON.stringify({ gateway: hawk.url, app_key: APP_KEY, capability_token: "cap-file", agent_id: "agent-file", ai_system_id: "system-1" }));
  await chmod(file, 0o600);
  const proxy = runProxy(["--credentials-file", file, "--", process.execPath, child]);
  t.after(() => proxy.close());
  proxy.send({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  await proxy.answer(1);
  proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_text_file", arguments: { path: "/a" } } });
  await proxy.answer(2);
  const authorize = hawk.requests.find((request) => request.url.endsWith("/authorize"));
  assert.equal(authorize.headers.authorization, `Bearer ${APP_KEY}`);
  assert.equal(authorize.body.capability_token, "cap-file");
  assert.equal(authorize.body.actor_id, "agent-file");
  assert.equal(authorize.body.ai_system_id, "system-1");
});

// ---- The client configuration ---------------------------------------------------------------------------------------------

test("the Claude Desktop config for macOS wraps the pinned filesystem server, with placeholders for the keys", () => {
  const config = buildClientConfig({ gateway: "https://hawk.example.com/api/", directory: "/Users/ana/acme" });
  const entry = config.mcpServers["hawk-filesystem"];
  assert.equal(entry.command, "node");
  assert.deepEqual(entry.args, [
    "/Users/YOUR_NAME/hawk/hawk-mcp-proxy.mjs",
    "--gateway", "https://hawk.example.com/api",
    "--agent-id", "REPLACE_WITH_AGENT_ID",
    "--server-id", "filesystem",
    "--client-app", "claude-desktop",
    "--result-inspection-modes", "secret_or_credential=redact,injected_or_override_instruction=block",
    "--", "npx", "-y", FILESYSTEM_SERVER_PACKAGE, "/Users/ana/acme",
  ]);
  assert.deepEqual(entry.env, { HAWK_APP_KEY: APP_KEY_PLACEHOLDER, HAWK_CAPABILITY_TOKEN: CAPABILITY_TOKEN_PLACEHOLDER });
  assert.equal(configFileLocation("claude-desktop", "macos"), "~/Library/Application Support/Claude/claude_desktop_config.json");
  assert.equal(configFileLocation("claude-desktop", "windows"), "%APPDATA%\\Claude\\claude_desktop_config.json");
  assert.equal(configFileLocation("cursor", "macos"), "~/.cursor/mcp.json");
});

test("Windows starts npx through cmd, and a credentials file keeps every key out of the config", () => {
  const config = buildClientConfig({
    client: "cursor",
    platform: "windows",
    gateway: "https://hawk.example.com/api",
    credentialsFile: "C:\\Users\\ana\\.hawk-demo\\mcp-credentials.json",
  });
  const entry = config.mcpServers["hawk-filesystem"];
  const separator = entry.args.indexOf("--");
  assert.deepEqual(entry.args.slice(separator + 1, separator + 4), ["cmd", "/c", "npx"]);
  assert.equal(entry.args.at(-1), "C:\\Users\\YOUR_NAME\\hawk-demo\\acme-files");
  assert.ok(entry.args.includes("--credentials-file"));
  assert.equal(entry.args.includes("--agent-id"), false);
  assert.equal(entry.env, undefined);
  assert.equal(entry.args[entry.args.indexOf("--client-app") + 1], "cursor");
});

test("the config refuses what it cannot use", () => {
  assert.throws(() => buildClientConfig({}), /--gateway is required/);
  assert.throws(() => buildClientConfig({ gateway: "ftp://x" }), /http\(s\)/);
  assert.throws(() => buildClientConfig({ gateway: "http://x", client: "vscode" }), /--client/);
  assert.throws(() => buildClientConfig({ gateway: "http://x", platform: "linux" }), /--os/);
  assert.throws(() => buildClientConfig({ gateway: "http://x", agentId: "a b" }), /--agent-id/);
  assert.throws(() => buildClientConfig({ gateway: "http://x", directory: "a\nb" }), /--directory/);
});

test("hawk-mcp-proxy config prints the JSON to paste, and where it goes", async () => {
  let stdout = "";
  const child = spawn(process.execPath, [BIN, "config", "--gateway", "https://hawk.example.com/api", "--os", "windows", "--agent-id", "agent-1"]);
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  assert.equal(await new Promise((resolve) => child.on("close", resolve)), 0);
  const parsed = JSON.parse(stdout);
  assert.deepEqual(parsed, buildClientConfig({ gateway: "https://hawk.example.com/api", platform: "windows", agentId: "agent-1" }));
  assert.match(stderr, /%APPDATA%\\Claude\\claude_desktop_config\.json/);
});

// ---- Result inspection: AWS keys ------------------------------------------------------------------------------------------

test("AWS access keys and secret access keys are redacted from tool results", () => {
  const message = {
    jsonrpc: "2.0",
    id: 1,
    result: { content: [{ type: "text", text: "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nkeep me" }] },
  };
  const inspected = applyToolResultInspection(message, {
    enabled: true,
    maxBytes: 65536,
    modes: resolveResultInspectionModes({ modes: "secret_or_credential=redact" }),
  });
  const text = inspected.result.content[0].text;
  assert.doesNotMatch(text, /AKIAIOSFODNN7EXAMPLE|wJalrXUtnFEMI/);
  assert.match(text, /keep me/);
  assert.match(text, /\[REDACTED:secret_or_credential\]/);
});

// ---- The one-file bundle --------------------------------------------------------------------------------------------------

test("the bundle is one file that runs without the repository", async (t) => {
  let esbuild;
  try {
    esbuild = await import("esbuild");
  } catch {
    t.skip("esbuild is not installed (npm ci)");
    return;
  }
  const { buildBundle, BUNDLE_NAME } = await import("../scripts/build-bundle.mjs");
  const out = await mkdtemp(join(tmpdir(), "hawk-bundle-"));
  const release = await buildBundle({ out, esbuild });
  const body = await readFile(join(out, BUNDLE_NAME));
  assert.equal(release.size, body.length);
  assert.match(release.sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(JSON.parse(await readFile(join(out, "release.json"), "utf8")), release);
  const source = body.toString("utf8");
  assert.ok(source.startsWith("#!/usr/bin/env node"));
  assert.doesNotMatch(source, /from "\.\.?\//, "no relative imports left");
  // Only Node's own modules are imported.
  for (const match of source.matchAll(/^import .* from "([^"]+)";$/gm)) {
    assert.match(match[1], /^node:/, match[1]);
  }
  const version = spawn(process.execPath, [join(out, BUNDLE_NAME), "--version"]);
  let printed = "";
  version.stdout.on("data", (chunk) => {
    printed += chunk;
  });
  assert.equal(await new Promise((resolve) => version.on("close", resolve)), 0);
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(printed.trim(), pkg.version);
});
