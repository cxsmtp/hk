import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import ts from "typescript";

// Governance → Model & keys → Connect an MCP client: src/lib/mcp-connect-installer.ts (the one-file installer), the
// panel and the API client, against POST /ai-systems/{id}/mcp-connections (app/services/mcp_connection_service.py)
// and `hawk-mcp-proxy install` (packages/hawk-mcp-proxy/src/client-install.mjs).
const source = (file) => fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8");

async function loadLib() {
  const result = ts.transpileModule(source("lib/mcp-connect-installer.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const SHA = "a".repeat(64);
const CONNECTION = {
  app_key: "hk_app_0123456789ab_AbCdEfGhIjKlMnOpQrStUv-_wx",
  capability_token: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_ab",
  agent_id: "3f1b2c4d-0000-4000-8000-000000000001",
  ai_system_id: "9a8b7c6d-0000-4000-8000-000000000002",
  tenant_id: "1a2b3c4d-0000-4000-8000-000000000003",
  gateway: "https://hawk.example.com/api",
  proxy: { url: "https://hawk.example.com/api/downloads/hawk-mcp-proxy.mjs", sha256: SHA, version: "0.1.0", size: 10 },
  server_certificate_pem: null,
};
const INPUT = { os: "macos", clients: ["claude-desktop", "cursor"], directory: "", trustServerCertificate: false, connection: CONNECTION };

function embedded(lib, text) {
  const match = text.match(/var HAWK_SETUP_B64 = "([A-Za-z0-9+/=]+)";/);
  assert.ok(match, "the setup is embedded as base64");
  return JSON.parse(Buffer.from(match[1], "base64").toString("utf8"));
}

test("the installer embeds the credentials, the proxy's SHA-256 and runs `install`", async () => {
  const lib = await loadLib();
  const mac = lib.buildInstaller(INPUT);
  assert.equal(mac.fileName, "hawk-mcp-connect.command");
  assert.ok(mac.text.startsWith("#!/bin/bash\n"));
  const setup = embedded(lib, mac.text);
  assert.deepEqual(setup.connection, {
    gateway: "https://hawk.example.com/api",
    app_key: CONNECTION.app_key,
    capability_token: CONNECTION.capability_token,
    agent_id: CONNECTION.agent_id,
    ai_system_id: CONNECTION.ai_system_id,
    tenant_id: CONNECTION.tenant_id,
  });
  assert.equal(setup.proxy_sha256, SHA);
  assert.equal(setup.proxy_url, CONNECTION.proxy.url);
  assert.equal(setup.directory, "~/hawk-demo");
  assert.deepEqual(setup.clients, ["claude-desktop", "cursor"]);
  assert.equal(setup.trust_server_certificate, false);
  assert.equal(setup.min_node_major, 22);
  // The secrets are only inside the base64 setup: the shell never reads them.
  assert.ok(!mac.text.includes(CONNECTION.app_key) && !mac.text.includes(CONNECTION.capability_token));
  assert.match(mac.text, /\[proxyPath, "install", "--proxy-path", proxyPath\]/);
  assert.match(mac.text, /createHash\("sha256"\)/);

  const windows = lib.buildInstaller({ ...INPUT, os: "windows" });
  assert.equal(windows.fileName, "hawk-mcp-connect.cmd");
  assert.ok(windows.text.startsWith("@echo off\r\n"));
  assert.ok(!/[^\r]\n/.test(windows.text), "CRLF line ends throughout");
  assert.equal(embedded(lib, windows.text).directory, "%USERPROFILE%\\hawk-demo");
  const nodeLine = windows.text.split("\r\n").find((line) => line.startsWith("node -e "));
  assert.ok(nodeLine.endsWith(' "%~f0"'));
  // Nothing in the command line that cmd would read as an operator or a variable.
  const loader = nodeLine.slice('node -e "'.length, nodeLine.length - ' "%~f0"'.length - 1);
  assert.doesNotMatch(loader, /["%^&|<>!]/);
  assert.equal(lib.buildInstaller({ ...INPUT, os: "linux" }).fileName, "hawk-mcp-connect.sh");
});

test("values that are not as expected are refused, and nothing is made", async () => {
  const lib = await loadLib();
  const bad = [
    { app_key: "hk_app_0123456789ab_x'; rm -rf ~; echo '" },
    { capability_token: "abc\"$(id)\"defghijklmnop" },
    { agent_id: "a b" },
    { tenant_id: "" },
    { gateway: "https://hawk.example.com/api\"; echo" },
    { proxy: { ...CONNECTION.proxy, sha256: "ABC" } },
    { proxy: { ...CONNECTION.proxy, url: "https://evil.example.com/api/downloads/hawk-mcp-proxy.mjs" } },
    { proxy: null },
  ];
  for (const change of bad) {
    assert.throws(() => lib.buildInstaller({ ...INPUT, connection: { ...CONNECTION, ...change } }), lib.InstallerRefused, JSON.stringify(change));
  }
  assert.throws(() => lib.buildInstaller({ ...INPUT, clients: [] }), lib.InstallerRefused);
  assert.throws(() => lib.buildInstaller({ ...INPUT, directory: "a\nb" }), lib.InstallerRefused);
  // The gateway can come from the proxy's address.
  assert.equal(lib.gatewayOf({ ...CONNECTION, gateway: null }), "https://hawk.example.com/api");
});

test("a self-signed certificate is trusted only when ticked", async () => {
  const lib = await loadLib();
  const pem = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n";
  const withPem = { ...CONNECTION, server_certificate_pem: pem };
  assert.equal(embedded(lib, lib.buildInstaller({ ...INPUT, connection: withPem }).text).server_certificate_pem, "");
  const ticked = embedded(lib, lib.buildInstaller({ ...INPUT, trustServerCertificate: true, connection: withPem }).text);
  assert.equal(ticked.trust_server_certificate, true);
  assert.equal(ticked.server_certificate_pem, pem);
  assert.throws(() => lib.buildInstaller({ ...INPUT, trustServerCertificate: true, connection: { ...CONNECTION, server_certificate_pem: "not a pem" } }), lib.InstallerRefused);
});

test("plain words for running it and for the attestation", async () => {
  const lib = await loadLib();
  assert.match(lib.runInstructions("macos").join(" "), /bash ~\/Downloads\/hawk-mcp-connect\.command/);
  assert.match(lib.runInstructions("windows").join(" "), /Run anyway/);
  const now = new Date("2026-12-10T12:00:00Z");
  assert.equal(lib.attestationNote("2026-12-10T12:45:00Z", now), "Owner attestation renews automatically; the current one lasts 45 more minutes.");
  assert.match(lib.attestationNote("2026-12-10T11:00:00Z", now), /run out/);
});

test("the bash installer downloads, checks and runs the proxy's install with the connection", { skip: spawnSync("bash", ["--version"]).status !== 0 }, async () => {
  const lib = await loadLib();
  const work = fs.mkdtempSync(path.join(tmpdir(), "hawk-connect-"));
  const home = path.join(work, "home");
  fs.mkdirSync(home);
  // A stand-in for hawk-mcp-proxy.mjs: it records its arguments and the connection it is given.
  const stub = `import fs from "node:fs";\nconst input = fs.readFileSync(0, "utf8");\nfs.writeFileSync(${JSON.stringify(path.join(work, "ran.json"))}, JSON.stringify({ argv: process.argv.slice(2), input: JSON.parse(input) }));\nconsole.log("stub install ran");\n`;
  const body = Buffer.from(stub);
  const server = createServer((req, res) => {
    if (req.url === "/api/downloads/hawk-mcp-proxy.mjs") {
      res.writeHead(200, { "content-type": "text/javascript" });
      res.end(body);
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}/api`;
  try {
    const run = (sha) => {
      const file = lib.buildInstaller({
        ...INPUT,
        clients: ["cursor"],
        connection: { ...CONNECTION, gateway: base, proxy: { url: `${base}/downloads/hawk-mcp-proxy.mjs`, sha256: sha, version: "x", size: body.length } },
      });
      const target = path.join(work, file.fileName);
      fs.writeFileSync(target, file.text);
      // bash runs the header and stops at "exit"; it never reads the JavaScript after it, so only the header is bash.
      const header = path.join(work, "header.sh");
      fs.writeFileSync(header, file.text.slice(0, file.text.indexOf(lib.NODE_MARKER)));
      const syntax = spawnSync("bash", ["-n", header], { encoding: "utf8" });
      assert.equal(syntax.status, 0, syntax.stderr);
      return new Promise((resolve) => {
        const child = spawnSyncAsync("bash", [target], { env: { PATH: process.env.PATH, HOME: home }, cwd: work });
        child.then(resolve);
      });
    };
    if (Number(process.versions.node.split(".")[0]) < lib.MIN_NODE_MAJOR) {
      // This Node.js is older than the proxy needs: the installer stops at once, says why, and installs nothing.
      const old = await run("b".repeat(64));
      assert.equal(old.status, 1, old.stdout + old.stderr);
      assert.match(old.stderr, new RegExp(`Node\\.js ${lib.MIN_NODE_MAJOR} or later is needed \\(this computer has ${process.versions.node.replaceAll(".", "\\.")}\\)`));
      assert.ok(!fs.existsSync(path.join(home, ".hawk")));
      return;
    }
    const wrong = await run("b".repeat(64));
    assert.equal(wrong.status, 1, wrong.stdout + wrong.stderr);
    assert.match(wrong.stderr, /SHA-256/);
    assert.ok(!fs.existsSync(path.join(home, ".hawk", "hawk-mcp-proxy.mjs")));

    const ok = await run(createHash("sha256").update(body).digest("hex"));
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.match(ok.stdout, /checked its SHA-256/);
    const saved = path.join(home, ".hawk", "hawk-mcp-proxy.mjs");
    assert.equal(fs.readFileSync(saved, "utf8"), stub);
    const ran = JSON.parse(fs.readFileSync(path.join(work, "ran.json"), "utf8"));
    assert.deepEqual(ran.argv, ["install", "--proxy-path", saved]);
    assert.equal(ran.input.app_key, CONNECTION.app_key);
    assert.equal(ran.input.capability_token, CONNECTION.capability_token);
    assert.equal(ran.input.gateway, base);
    assert.deepEqual(ran.input.clients, ["cursor"]);
    assert.equal(ran.input.extra_ca_file, "");
  } finally {
    server.close();
  }
});

function spawnSyncAsync(command, args, options) {
  // spawnSync would block the stub server in this same process.
  return import("node:child_process").then(({ spawn }) => new Promise((resolve) => {
    const child = spawn(command, args, { ...options, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  }));
}

test("the panel offers Connect an MCP client and shows the values once", () => {
  const panel = source("components/governance/ai-system-connectivity-panel.tsx");
  const api = source("lib/api.ts");
  assert.match(panel, /Connect an MCP client/);
  assert.match(panel, /buildInstaller/);
  assert.match(panel, /shown only once/);
  assert.match(panel, /self-signed/);
  assert.match(api, /\/mcp-connections`, \{ method: "POST"/);
  assert.match(api, /\/renew`, \{ method: "POST"/);
});

test("AI IAM: a new agent is attested by its creator, and a scoped token is minted as the API expects", () => {
  const page = source("app/ai-iam/page.tsx");
  assert.doesNotMatch(page, /ttl_minutes/);
  assert.match(page, /ai_system_id: tokenAiSystemId/);
  assert.match(page, /expires_minutes:/);
  assert.match(page, /capability_token/);
  assert.match(page, /refreshOwnerAttestation/);
  assert.match(page, /shown only once/);
});
