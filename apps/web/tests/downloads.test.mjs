import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

const POLICY = {
  extensionId: "a".repeat(32),
  version: "0.1.9",
  updateUrl: "https://hawk.example.com/api/downloads/extension-updates.xml",
  crxUrl: "https://hawk.example.com/api/downloads/browser-extension.crx",
  backendUrl: "https://hawk.example.com/api",
  extensionInstallForcelist: `${"a".repeat(32)};https://hawk.example.com/api/downloads/extension-updates.xml`,
  extensionSettings: { ["a".repeat(32)]: { installation_mode: "force_installed" } },
  managedStorage: { api_base_url: "https://hawk.example.com/api", enterprise_managed: true, policy_locked: true },
  browsers: {
    chrome: { name: "Google Chrome", windowsRegistry: "", macosDomain: "com.google.Chrome", linuxFile: "/etc/opt/chrome/policies/managed/hawk-ai.json" },
    edge: { name: "Microsoft Edge", windowsRegistry: "", macosDomain: "com.microsoft.Edge", linuxFile: "/etc/opt/edge/policies/managed/hawk-ai.json" },
    brave: { name: "Brave", windowsRegistry: "", macosDomain: "com.brave.Browser", linuxFile: "/etc/brave/policies/managed/hawk-ai.json" },
  },
  snippets: {
    windowsReg: { edge: "edge reg", brave: "brave reg", chrome: "chrome reg" },
    macosMobileconfig: "<plist/>",
    macosDefaults: "sudo defaults write …",
    linuxJson: "{}\n",
    googleAdmin: { steps: ["one"], policyForExtensions: { api_base_url: { Value: "https://hawk.example.com/api" } } },
  },
  notes: [],
};

test("sizes and links of downloads", async () => {
  const { downloadHref, formatBytes } = await load("lib/downloads.ts");
  assert.equal(formatBytes(12), "12 bytes");
  assert.equal(formatBytes(340 * 1024), "340 KB");
  assert.equal(formatBytes(1.25 * 1024 * 1024), "1.3 MB");
  assert.equal(formatBytes(null), "");
  assert.equal(downloadHref("/api", "/downloads/browser-extension.zip"), "/api/downloads/browser-extension.zip");
  assert.equal(downloadHref("/api/", "downloads/browser-extension.zip"), "/api/downloads/browser-extension.zip");
  assert.equal(downloadHref("http://127.0.0.1:8000", "/downloads"), "http://127.0.0.1:8000/downloads");
});

test("the managed install's snippets: the values, a .reg per browser (Chrome first), macOS, Linux, Google Admin", async () => {
  const { policySnippets } = await load("lib/downloads.ts");
  const snippets = policySnippets(POLICY);
  assert.deepEqual(snippets.map((s) => s.id), ["forcelist", "extension-settings", "managed-storage", "reg-chrome", "reg-edge", "reg-brave", "mobileconfig", "defaults", "linux", "google-admin"]);
  assert.equal(snippets[0].text, POLICY.extensionInstallForcelist);
  assert.deepEqual(JSON.parse(snippets[2].text), POLICY.managedStorage);
  const reg = snippets.find((s) => s.id === "reg-chrome");
  assert.equal(reg.fileName, "hawk-ai-extension-chrome.reg");
  assert.equal(reg.text, "chrome reg");
  assert.equal(snippets.find((s) => s.id === "mobileconfig").fileName, "hawk-ai-extension.mobileconfig");
  assert.deepEqual(JSON.parse(snippets.find((s) => s.id === "google-admin").text), POLICY.snippets.googleAdmin.policyForExtensions);
});

test("the sign-in page links to the public downloads page, which needs no session", () => {
  const login = source("app/login/page.tsx");
  assert.match(login, /href="\/downloads"/);
  const page = source("app/downloads/page.tsx");
  // Not inside the console's shell (which sends anyone without a session to the sign-in page).
  assert.doesNotMatch(page, /AppShell/);
  assert.match(page, /api\s*\.downloads\(\)/);
  const client = source("lib/api.ts");
  assert.match(client, /downloads: \(\) => request<DownloadsList>\("\/downloads", undefined, false\)/);
  assert.match(client, /chromePolicy: \(\) => request<ChromePolicy>\("\/downloads\/chrome-policy", undefined, false\)/);
});

test("the MCP proxy's configuration request, its text and the starting computer", async () => {
  const { mcpConfigQuery, mcpConfigText, guessPlatform } = await load("lib/downloads.ts");
  assert.equal(mcpConfigQuery({}), "?server=filesystem");
  assert.equal(
    mcpConfigQuery({ client: "cursor", os: "windows", directory: " C:\\Users\\ana\\acme ", proxyPath: "", agentId: "agent-1" }),
    "?server=filesystem&client=cursor&os=windows&directory=C%3A%5CUsers%5Cana%5Cacme&agent_id=agent-1",
  );
  const entry = {
    client: "claude-desktop",
    clientName: "Claude Desktop",
    os: "macos",
    location: "~/Library/Application Support/Claude/claude_desktop_config.json",
    config: { mcpServers: { "hawk-filesystem": { command: "node", args: ["/p.mjs"], env: { HAWK_APP_KEY: "REPLACE_WITH_HAWK_APP_KEY" } } } },
    steps: [],
  };
  const text = mcpConfigText(entry);
  assert.ok(text.endsWith("}\n"));
  assert.deepEqual(JSON.parse(text), entry.config);
  assert.equal(guessPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"), "windows");
  assert.equal(guessPlatform("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)"), "macos");
  assert.equal(guessPlatform(undefined), "macos");
});

test("the downloads page shows the MCP proxy with its SHA-256 and the configuration generator", () => {
  const page = source("app/downloads/page.tsx");
  assert.match(page, /item\.kind === "mcp-proxy" \? \(?\s*<McpProxyCard/);
  assert.match(page, /data-ui="mcp-proxy-sha256"/);
  assert.match(page, /api\.mcpConfig\(\{ client, os: platform, directory, proxyPath \}\)/);
  // The page never asks for, or holds, a key.
  assert.doesNotMatch(page, /hk_app_|app_key|appKey|capability_token/i);
  const client = source("lib/api.ts");
  assert.match(client, /mcpConfig: \(params: McpConfigParams\) => request<McpConfig>\(`\/downloads\/mcp-config\$\{mcpConfigQuery\(params\)\}`, undefined, false\)/);
});

test("a new application key starts without the MCP scope, which is offered by name", async () => {
  const result = ts.transpileModule(source("lib/ai-system-connectivity.ts"), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  const { DEFAULT_APP_KEY_SCOPES, SCOPE_LABELS } = await import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
  assert.deepEqual(DEFAULT_APP_KEY_SCOPES, ["chat_completions", "llm_gateway", "output_guardrails"]);
  assert.match(SCOPE_LABELS.mcp, /Claude Desktop/);
  assert.match(source("components/governance/ai-system-connectivity-panel.tsx"), /useState<AppKeyScope\[\]>\(\[\.\.\.DEFAULT_APP_KEY_SCOPES\]\)/);
});
