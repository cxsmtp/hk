"use client";

import Link from "@/components/link";
import { useEffect, useMemo, useState } from "react";

import { SignInFrame } from "@/components/sign-in-frame";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { getSession } from "@/lib/auth";
import { defaultRouteForRole } from "@/lib/navigation";
import { API_BASE_URL } from "@/lib/api-url";
import {
  MCP_CLIENT_LABELS,
  MCP_PLATFORM_LABELS,
  downloadHref,
  formatBytes,
  guessPlatform,
  mcpConfigText,
  policySnippets,
} from "@/lib/downloads";
import type { ChromePolicy, DownloadItem, McpClient, McpConfig, McpPlatform, PolicySnippet } from "@/lib/downloads";
import { signedLabel, type WindowsAgentInfo } from "@/lib/windows-agent";

/**
 * Downloads (no sign-in needed; linked from the sign-in page): what this server offers at GET /api/downloads, today the
 * browser extension for Chrome, Edge and Brave. The .zip for "Load unpacked" is set up for this server; when the
 * release was signed, "Managed install (IT)" shows the browser policy that installs it on every managed browser and
 * keeps it up to date from this server (GET /api/downloads/chrome-policy). The MCP proxy for Claude Desktop / Cursor
 * comes with its SHA-256 and a configuration generator (GET /api/downloads/mcp-config) whose output holds placeholders,
 * never a key: the keys are pasted on the user's own computer.
 */
export default function DownloadsPage() {
  const [items, setItems] = useState<DownloadItem[] | null>(null);
  const [error, setError] = useState("");
  // Someone signed in (from the console's Downloads link) goes back to the console, not to the sign-in page.
  const [back, setBack] = useState({ href: "/login", text: "Back to sign in" });
  useEffect(() => {
    const session = getSession();
    if (session?.tenantId) setBack({ href: defaultRouteForRole(session.userRole), text: "Back to Hawk AI" });
  }, []);

  useEffect(() => {
    let active = true;
    api
      .downloads()
      .then((list) => {
        if (active) setItems(Array.isArray(list?.downloads) ? list.downloads : []);
      })
      .catch(() => {
        if (active) setError("The downloads could not be listed. Reload the page to try again.");
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <SignInFrame wide>
      <div className="w-full space-y-4" data-ui="downloads">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h1 className="text-xl font-semibold text-white">Downloads</h1>
          <Link href={back.href} className="text-sm text-sky-300 hover:underline" data-ui="downloads-back">
            {back.text}
          </Link>
        </div>
        {error ? (
          <p role="alert" className="text-sm text-red-400">{error}</p>
        ) : items === null ? (
          <p className="text-sm text-slate-400">Loading…</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400">Nothing to download from this server.</p>
        ) : (
          items.map((item) =>
            item.kind === "mcp-proxy" ? (
              <McpProxyCard key={item.id} item={item} />
            ) : item.kind === "windows-endpoint-agent" ? (
              <WindowsAgentCard key={item.id} item={item as unknown as WindowsAgentInfo} />
            ) : (
              <DownloadCard key={item.id} item={item} />
            ),
          )
        )}
      </div>
    </SignInFrame>
  );
}

function DownloadCard({ item }: { item: DownloadItem }) {
  const [managedOpen, setManagedOpen] = useState(false);
  const zip = item.files.find((file) => file.id === "zip");
  const others = item.files.filter((file) => file.id !== "zip");
  return (
    <Card data-ui={`download-${item.id}`}>
      <CardHeader>
        <CardTitle>{item.name}</CardTitle>
        <CardDescription>
          {item.description ? `${item.description} ` : ""}
          {item.browsers?.length ? `For ${item.browsers.join(", ")}.` : ""}
        </CardDescription>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
          {item.version ? (
            <>
              <dt className="text-slate-400">Version</dt>
              <dd data-ui="download-version">{item.version}</dd>
            </>
          ) : null}
          {item.extensionId ? (
            <>
              <dt className="text-slate-400">Extension ID</dt>
              <dd className="break-all font-mono text-xs leading-5">{item.extensionId}</dd>
            </>
          ) : null}
        </dl>
      </CardHeader>
      <CardContent className="space-y-4">
        {!item.available ? (
          <p className="text-sm text-slate-400" data-ui="download-unavailable">{item.message || "Not available on this server."}</p>
        ) : (
          <>
            <div className="flex flex-wrap gap-2">
              {zip ? (
                <Button asChild>
                  <a href={downloadHref(API_BASE_URL, zip.path)} download={zip.name} data-ui="download-zip">
                    {zip.label}
                    {zip.size ? <span className="ml-2 text-xs opacity-75">{formatBytes(zip.size)}</span> : null}
                  </a>
                </Button>
              ) : null}
              {item.managedInstall ? (
                <Button type="button" variant="outline" aria-expanded={managedOpen} onClick={() => setManagedOpen(!managedOpen)} data-ui="download-managed">
                  {item.managedInstall.label}
                </Button>
              ) : null}
            </div>
            {item.message ? <p className="text-xs text-slate-400">{item.message}</p> : null}
            {item.steps?.unpacked?.length && zip ? (
              <Steps title="Load unpacked (one computer)" steps={item.steps.unpacked} />
            ) : null}
            {item.managedInstall && item.steps?.managed?.length ? (
              <Steps title="Managed install (every managed browser, updates itself)" steps={item.steps.managed} />
            ) : null}
            {others.length ? (
              <ul className="space-y-1 text-xs text-slate-400">
                {others.map((file) => (
                  <li key={file.id}>
                    <a className="text-sky-300 hover:underline" href={downloadHref(API_BASE_URL, file.path)} download={file.name}>
                      {file.label}
                    </a>
                    {file.size ? ` · ${formatBytes(file.size)}` : ""}
                    {file.sha256 ? <span className="block break-all font-mono">SHA-256 {file.sha256}</span> : null}
                  </li>
                ))}
              </ul>
            ) : null}
            {managedOpen && item.managedInstall ? <ManagedInstall /> : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}

function McpProxyCard({ item }: { item: DownloadItem }) {
  const bundle = item.files[0];
  return (
    <Card data-ui={`download-${item.id}`}>
      <CardHeader>
        <CardTitle>{item.name}</CardTitle>
        <CardDescription>
          {item.description ? `${item.description} ` : ""}
          {item.clients?.length ? `For ${item.clients.join(" and ")}, on macOS and Windows.` : ""}
        </CardDescription>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
          {item.version ? (
            <>
              <dt className="text-slate-400">Version</dt>
              <dd data-ui="download-version">{item.version}</dd>
            </>
          ) : null}
          {bundle?.sha256 ? (
            <>
              <dt className="text-slate-400">SHA-256</dt>
              <dd className="break-all font-mono text-xs leading-5" data-ui="mcp-proxy-sha256">{bundle.sha256}</dd>
            </>
          ) : null}
        </dl>
      </CardHeader>
      <CardContent className="space-y-4">
        {!item.available || !bundle ? (
          <p className="text-sm text-slate-400" data-ui="download-unavailable">{item.message || "Not available on this server."}</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            <Button asChild>
              <a href={downloadHref(API_BASE_URL, bundle.path)} download={bundle.name} data-ui="download-mcp-proxy">
                {bundle.label}
                {bundle.size ? <span className="ml-2 text-xs opacity-75">{formatBytes(bundle.size)}</span> : null}
              </a>
            </Button>
          </div>
        )}
        {item.steps?.install?.length ? <Steps title="Install" steps={item.steps.install} /> : null}
        <McpConfigGenerator />
      </CardContent>
    </Card>
  );
}

function WindowsAgentCard({ item }: { item: WindowsAgentInfo }) {
  const msi = item.files[0];
  const signed = signedLabel(item);
  return (
    <Card data-ui="download-windows-endpoint-agent">
      <CardHeader>
        <CardTitle>{item.name}</CardTitle>
        <CardDescription>{item.description}</CardDescription>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
          {item.version ? (
            <>
              <dt className="text-slate-400">Version</dt>
              <dd data-ui="download-version">{item.version}</dd>
            </>
          ) : null}
          {msi?.sha256 ? (
            <>
              <dt className="text-slate-400">SHA-256</dt>
              <dd className="break-all font-mono text-xs leading-5" data-ui="windows-agent-sha256">{msi.sha256}</dd>
            </>
          ) : null}
          <dt className="text-slate-400">Signature</dt>
          <dd className={signed.tone === "warn" ? "text-amber-200" : signed.tone === "ok" ? "text-emerald-200" : "text-slate-300"} data-ui="windows-agent-signed">
            {signed.text}
          </dd>
        </dl>
      </CardHeader>
      <CardContent className="space-y-4">
        {!item.available || !msi ? (
          <p className="text-sm text-slate-400" data-ui="download-unavailable">{item.message || "Not available on this server."}</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            <Button asChild>
              <a href={msi.path ? downloadHref(API_BASE_URL, msi.path) : msi.url} download={msi.name} data-ui="download-windows-msi">
                {msi.label}
                {msi.size ? <span className="ml-2 text-xs opacity-75">{formatBytes(msi.size)}</span> : null}
              </a>
            </Button>
          </div>
        )}
        {item.steps?.install?.length ? <Steps title="Install" steps={item.steps.install} /> : null}
        <Snippet
          snippet={{
            id: "windows-agent-install",
            group: "Windows",
            title: "Silent install (as SYSTEM)",
            text: item.commands.install,
            hint: "Administrators make the one-time token in Deployments → Windows endpoint agent, which fills it in.",
          }}
        />
        <p className="text-xs text-slate-400">
          <Link href="/deploy/windows-agent" className="text-sky-300 hover:underline">Deployments → Windows endpoint agent</Link>{" "}
          has the token, and the Intune, Configuration Manager and Group Policy commands.
        </p>
      </CardContent>
    </Card>
  );
}

const MCP_SELECT =
  "h-9 w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-2 text-sm text-slate-100 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-sky-400";

function McpConfigGenerator() {
  const [client, setClient] = useState<McpClient>("claude-desktop");
  const [platform, setPlatform] = useState<McpPlatform>(() => guessPlatform(typeof navigator === "undefined" ? "" : navigator.userAgent));
  const [directory, setDirectory] = useState("");
  const [proxyPath, setProxyPath] = useState("");
  const [answer, setAnswer] = useState<McpConfig | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function make() {
    setBusy(true);
    setError("");
    try {
      setAnswer(await api.mcpConfig({ client, os: platform, directory, proxyPath }));
    } catch (failure) {
      setAnswer(null);
      setError(failure instanceof Error && failure.message ? failure.message : "The configuration could not be made.");
    } finally {
      setBusy(false);
    }
  }

  const entry = answer?.configs[0];
  return (
    <div className="space-y-3 border-t border-white/[0.08] pt-4" data-ui="mcp-config">
      <div>
        <p className="text-sm font-medium">Configuration for your client</p>
        <p className="text-xs text-slate-400">
          It runs the reference filesystem MCP server behind the proxy, pointed at this server. It holds no key: replace
          the placeholders on your own computer.
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="grid gap-1 text-sm text-slate-300">
          Client
          <select className={MCP_SELECT} value={client} onChange={(event) => setClient(event.target.value as McpClient)} data-ui="mcp-config-client">
            {(Object.keys(MCP_CLIENT_LABELS) as McpClient[]).map((value) => (
              <option key={value} value={value}>{MCP_CLIENT_LABELS[value]}</option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-sm text-slate-300">
          Computer
          <select className={MCP_SELECT} value={platform} onChange={(event) => setPlatform(event.target.value as McpPlatform)} data-ui="mcp-config-os">
            {(Object.keys(MCP_PLATFORM_LABELS) as McpPlatform[]).map((value) => (
              <option key={value} value={value}>{MCP_PLATFORM_LABELS[value]}</option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-sm text-slate-300">
          Folder the server may read (optional)
          <input className={MCP_SELECT} value={directory} onChange={(event) => setDirectory(event.target.value)} placeholder={platform === "windows" ? "C:\\Users\\you\\hawk-demo\\acme-files" : "/Users/you/hawk-demo/acme-files"} data-ui="mcp-config-directory" />
        </label>
        <label className="grid gap-1 text-sm text-slate-300">
          Where you saved hawk-mcp-proxy.mjs (optional)
          <input className={MCP_SELECT} value={proxyPath} onChange={(event) => setProxyPath(event.target.value)} placeholder={platform === "windows" ? "C:\\Users\\you\\hawk\\hawk-mcp-proxy.mjs" : "/Users/you/hawk/hawk-mcp-proxy.mjs"} data-ui="mcp-config-proxy-path" />
        </label>
      </div>
      <Button type="button" variant="outline" disabled={busy} onClick={() => void make()} data-ui="mcp-config-make">
        {busy ? "Making…" : "Make the configuration"}
      </Button>
      {error ? <p role="alert" className="text-sm text-red-400">{error}</p> : null}
      {answer && entry ? (
        <div className="space-y-3" data-ui="mcp-config-result">
          <Snippet
            snippet={{
              id: "mcp-config",
              group: "Values",
              title: `${entry.clientName} on ${MCP_PLATFORM_LABELS[entry.os]}: ${entry.location}`,
              text: mcpConfigText(entry),
              hint: "Merge the \"mcpServers\" entry into that file (create it if it is missing).",
            }}
          />
          <Steps title="Then" steps={entry.steps} />
          <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
            {answer.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function Steps({ title, steps }: { title: string; steps: string[] }) {
  return (
    <div>
      <p className="mb-1 text-sm font-medium">{title}</p>
      <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-300">
        {steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
    </div>
  );
}

function ManagedInstall() {
  const [policy, setPolicy] = useState<ChromePolicy | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    api
      .chromePolicy()
      .then((answer) => {
        if (active) setPolicy(answer);
      })
      .catch(() => {
        if (active) setError("The browser policy could not be loaded.");
      });
    return () => {
      active = false;
    };
  }, []);

  const snippets = useMemo(() => (policy ? policySnippets(policy) : []), [policy]);
  if (error) return <p role="alert" className="text-sm text-red-400">{error}</p>;
  if (!policy) return <p className="text-sm text-slate-400">Loading the browser policy…</p>;
  const groups = Array.from(new Set(snippets.map((snippet) => snippet.group)));
  return (
    <div className="space-y-4 border-t border-white/[0.08] pt-4" data-ui="managed-install">
      <p className="text-sm text-slate-300">
        For IT: the policy below installs the extension on every managed Chrome, Edge and Brave, gives it this
        server&apos;s address, and keeps it up to date from <span className="break-all font-mono text-xs">{policy.updateUrl}</span>.
      </p>
      <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
        {policy.notes.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
      {groups.map((group) => (
        <section key={group} className="space-y-3">
          <h2 className="text-sm font-semibold text-white">{group}</h2>
          {group === "Google Admin console" ? <Steps title="Steps" steps={policy.snippets.googleAdmin.steps} /> : null}
          {snippets
            .filter((snippet) => snippet.group === group)
            .map((snippet) => (
              <Snippet key={snippet.id} snippet={snippet} />
            ))}
        </section>
      ))}
    </div>
  );
}

function Snippet({ snippet }: { snippet: PolicySnippet }) {
  const [copied, setCopied] = useState(false);

  function copy() {
    void navigator.clipboard?.writeText(snippet.text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }).catch(() => undefined);
  }

  function save() {
    if (!snippet.fileName) return;
    const url = URL.createObjectURL(new Blob([snippet.text], { type: snippet.contentType || "text/plain" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = snippet.fileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="space-y-1" data-ui={`snippet-${snippet.id}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium">{snippet.title}</p>
        <div className="flex gap-2">
          <Button type="button" size="sm" variant="outline" onClick={copy}>
            {copied ? "Copied" : "Copy"}
          </Button>
          {snippet.fileName ? (
            <Button type="button" size="sm" variant="outline" onClick={save}>
              Save {snippet.fileName}
            </Button>
          ) : null}
        </div>
      </div>
      {snippet.hint ? <p className="text-xs text-slate-400">{snippet.hint}</p> : null}
      <pre className="max-h-64 overflow-auto rounded-lg border border-white/[0.08] bg-[#07090d] p-3 text-xs leading-5 text-slate-200">
        <code>{snippet.text}</code>
      </pre>
    </div>
  );
}
