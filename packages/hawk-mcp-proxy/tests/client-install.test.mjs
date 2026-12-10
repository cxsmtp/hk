// `hawk-mcp-proxy install` (src/client-install.mjs): the credentials file, the merge into Claude Desktop's and Cursor's
// configuration (backup, other servers kept, idempotent), and the command itself in a temporary home folder.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { readCredentialsFile } from "../src/client-config.mjs";
import {
  SERVER_NAME,
  clientLocations,
  expandHome,
  installConnection,
  mergeMcpServers,
  restrictToUser,
  validateInstallPayload,
} from "../src/client-install.mjs";

const BIN = fileURLToPath(new URL("../bin/hawk-mcp-proxy.mjs", import.meta.url));
const CONNECTION = Object.freeze({
  gateway: "https://hawk.example.com/api/",
  app_key: "hk_app_0123456789ab_AbCdEfGhIjKlMnOpQrStUv-_wx",
  capability_token: "tok_AbCdEfGhIjKlMnOpQrStUvWxYz0123",
  agent_id: "3f1b2c4d-0000-4000-8000-000000000001",
  ai_system_id: "9a8b7c6d-0000-4000-8000-000000000002",
  tenant_id: "1a2b3c4d-0000-4000-8000-000000000003",
  clients: ["claude-desktop", "cursor"],
  directory: "~/hawk-demo",
});

function home() {
  return fs.mkdtempSync(path.join(tmpdir(), "hawk-install-"));
}

test("the connection is checked field by field before anything is written", () => {
  const ok = validateInstallPayload(CONNECTION);
  assert.equal(ok.gateway, "https://hawk.example.com/api");
  for (const [field, value] of [
    ["app_key", "sk-not-a-hawk-key"],
    ["capability_token", "has space in it and more"],
    ["agent_id", "a;rm -rf"],
    ["gateway", "file:///etc/passwd"],
    ["gateway", "https://h.example/api\"; echo"],
    ["clients", ["vscode"]],
    ["directory", "a\nb"],
  ]) {
    assert.throws(() => validateInstallPayload({ ...CONNECTION, [field]: value }), Error, field);
  }
});

test("the merge keeps other servers and settings, and is a no-op the second time", () => {
  const entry = { command: "/usr/local/bin/node", args: ["a"] };
  const existing = JSON.stringify({ globalShortcut: "Cmd+K", mcpServers: { github: { command: "gh" }, [SERVER_NAME]: { command: "old" } } });
  const first = mergeMcpServers(existing, SERVER_NAME, entry);
  assert.equal(first.changed, true);
  assert.deepEqual(first.config, { globalShortcut: "Cmd+K", mcpServers: { github: { command: "gh" }, [SERVER_NAME]: entry } });
  assert.equal(mergeMcpServers(first.text, SERVER_NAME, entry).changed, false);
  assert.equal(mergeMcpServers(null, SERVER_NAME, entry).changed, true);
  assert.deepEqual(mergeMcpServers("", SERVER_NAME, entry).config, { mcpServers: { [SERVER_NAME]: entry } });
  assert.deepEqual(mergeMcpServers("\uFEFF{}", SERVER_NAME, entry).config, { mcpServers: { [SERVER_NAME]: entry } });
  assert.throws(() => mergeMcpServers("{ not json", SERVER_NAME, entry), /not valid JSON/);
  assert.throws(() => mergeMcpServers("[]", SERVER_NAME, entry), /JSON object/);
  assert.throws(() => mergeMcpServers('{"mcpServers": []}', SERVER_NAME, entry), /mcpServers/);
});

test("folders under the home folder, on each platform", () => {
  assert.equal(expandHome("~/hawk-demo", { home: "/Users/ana", platform: "darwin" }), "/Users/ana/hawk-demo");
  assert.equal(expandHome("hawk-demo", { home: "/home/ana", platform: "linux" }), "/home/ana/hawk-demo");
  assert.equal(expandHome("/srv/files", { home: "/home/ana", platform: "linux" }), "/srv/files");
  assert.equal(expandHome("%USERPROFILE%\\hawk-demo", { home: "C:\\Users\\ana", platform: "win32" }), "C:\\Users\\ana\\hawk-demo");
  assert.equal(expandHome("~\\hawk-demo\\acme", { home: "C:\\Users\\ana", platform: "win32" }), "C:\\Users\\ana\\hawk-demo\\acme");
  const windows = clientLocations({ home: "C:\\Users\\ana", platform: "win32", env: { APPDATA: "C:\\Users\\ana\\AppData\\Roaming" } });
  assert.equal(windows["claude-desktop"].config, "C:\\Users\\ana\\AppData\\Roaming\\Claude\\claude_desktop_config.json");
  assert.equal(windows.cursor.config, "C:\\Users\\ana\\.cursor\\mcp.json");
  const mac = clientLocations({ home: "/Users/ana", platform: "darwin", env: {} });
  assert.equal(mac["claude-desktop"].config, "/Users/ana/Library/Application Support/Claude/claude_desktop_config.json");
});

test("on Windows the credentials file's access list is set to the user with icacls", () => {
  const dir = home();
  const file = path.join(dir, "c.json");
  fs.writeFileSync(file, "{}");
  const calls = [];
  restrictToUser(file, { platform: "win32", username: "ana", run: (cmd, args) => calls.push([cmd, ...args]) });
  assert.deepEqual(calls, [["icacls", file, "/inheritance:r", "/grant:r", "ana:F"]]);
});

test("install writes a 600 credentials file the proxy reads, and configures only the installed clients", { skip: process.platform === "win32" }, () => {
  const dir = home();
  // Claude Desktop is installed (its folder exists, with another server); Cursor is not.
  const claude = clientLocations({ home: dir, platform: "darwin", env: {} })["claude-desktop"].config;
  fs.mkdirSync(path.dirname(claude), { recursive: true });
  fs.writeFileSync(claude, JSON.stringify({ mcpServers: { github: { command: "gh" } }, theme: "dark" }));
  const lines = [];
  const run = () => installConnection(CONNECTION, {
    home: dir, platform: "darwin", env: {}, nodePath: "/opt/homebrew/bin/node", proxyPath: path.join(dir, ".hawk", "hawk-mcp-proxy.mjs"),
    exists: (p) => p.startsWith(dir) && fs.existsSync(p), log: (line) => lines.push(line), now: new Date("2026-12-10T12:00:00Z"),
  });
  const first = run();
  const credentials = path.join(dir, ".hawk", "mcp-credentials.json");
  assert.equal(first.credentialsFile, credentials);
  assert.equal(fs.statSync(credentials).mode & 0o777, 0o600);
  assert.deepEqual(readCredentialsFile(credentials, { platform: "darwin" }), {
    gateway: "https://hawk.example.com/api",
    app_key: CONNECTION.app_key,
    capability_token: CONNECTION.capability_token,
    agent_id: CONNECTION.agent_id,
    ai_system_id: CONNECTION.ai_system_id,
    tenant_id: CONNECTION.tenant_id,
  });
  assert.ok(fs.statSync(path.join(dir, "hawk-demo")).isDirectory());
  assert.deepEqual(first.results.map((item) => [item.client, item.status]), [["claude-desktop", "configured"], ["cursor", "not_installed"]]);
  assert.ok(first.results[0].backup && fs.existsSync(first.results[0].backup));
  assert.deepEqual(JSON.parse(fs.readFileSync(first.results[0].backup, "utf8")).mcpServers, { github: { command: "gh" } });
  const config = JSON.parse(fs.readFileSync(claude, "utf8"));
  assert.equal(config.theme, "dark");
  assert.deepEqual(config.mcpServers.github, { command: "gh" });
  const entry = config.mcpServers[SERVER_NAME];
  assert.equal(entry.command, "/opt/homebrew/bin/node");
  assert.equal(entry.args[entry.args.indexOf("--credentials-file") + 1], credentials);
  assert.equal(entry.args[entry.args.indexOf("--agent-id") + 1], CONNECTION.agent_id);
  assert.equal(entry.args.at(-1), path.join(dir, "hawk-demo"));
  assert.match(entry.env.PATH, /^\/opt\/homebrew\/bin:/);
  // No secret in the client's configuration.
  const text = fs.readFileSync(claude, "utf8");
  assert.ok(!text.includes(CONNECTION.app_key) && !text.includes(CONNECTION.capability_token));
  assert.ok(lines.some((line) => line.includes("Cursor was not found")));

  // Again: nothing changes, no new backup.
  const second = run();
  assert.equal(second.results[0].status, "unchanged");
  assert.equal(fs.readdirSync(path.dirname(claude)).filter((name) => name.includes("hawk-backup")).length, 1);
});

test("a configuration file that is not JSON is left as it is", { skip: process.platform === "win32" }, () => {
  const dir = home();
  const cursor = path.join(dir, ".cursor", "mcp.json");
  fs.mkdirSync(path.dirname(cursor), { recursive: true });
  fs.writeFileSync(cursor, "{ broken");
  const result = installConnection({ ...CONNECTION, clients: ["cursor"] }, { home: dir, platform: "linux", env: {}, nodePath: "/usr/bin/node", exists: (p) => p.startsWith(dir) && fs.existsSync(p) });
  assert.equal(result.results[0].status, "failed");
  assert.equal(fs.readFileSync(cursor, "utf8"), "{ broken");
});

test("`hawk-mcp-proxy install` reads the connection on standard input", { skip: process.platform === "win32" }, () => {
  const dir = home();
  fs.mkdirSync(path.join(dir, ".cursor"));
  const env = { ...process.env, HOME: dir, USERPROFILE: dir, XDG_CONFIG_HOME: path.join(dir, ".config") };
  const ran = spawnSync(process.execPath, [BIN, "install", "--proxy-path", path.join(dir, ".hawk", "hawk-mcp-proxy.mjs")], {
    input: JSON.stringify({ ...CONNECTION, clients: ["cursor"] }), env, encoding: "utf8",
  });
  assert.equal(ran.status, 0, ran.stderr + ran.stdout);
  assert.match(ran.stdout, /Cursor: made/);
  assert.match(ran.stdout, /Quit Cursor completely/);
  assert.ok(!ran.stdout.includes(CONNECTION.app_key) && !ran.stdout.includes(CONNECTION.capability_token));
  const entry = JSON.parse(fs.readFileSync(path.join(dir, ".cursor", "mcp.json"), "utf8")).mcpServers[SERVER_NAME];
  assert.equal(entry.args[entry.args.indexOf("--client-app") + 1], "cursor");
  const missing = spawnSync(process.execPath, [BIN, "install"], { input: "", env, encoding: "utf8" });
  assert.equal(missing.status, 2);
  const nothing = spawnSync(process.execPath, [BIN, "install"], { input: JSON.stringify({ ...CONNECTION, clients: ["claude-desktop"] }), env, encoding: "utf8" });
  assert.equal(nothing.status, 1);
  assert.match(nothing.stdout, /No client was set up/);
});
