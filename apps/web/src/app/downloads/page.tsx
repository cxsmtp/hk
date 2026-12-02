"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

import { SignInFrame } from "@/components/sign-in-frame";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { API_BASE_URL } from "@/lib/api-url";
import { downloadHref, formatBytes, policySnippets } from "@/lib/downloads";
import type { ChromePolicy, DownloadItem, PolicySnippet } from "@/lib/downloads";

/**
 * Downloads (no sign-in needed; linked from the sign-in page): what this server offers at GET /api/downloads, today the
 * browser extension for Chrome, Edge and Brave. The .zip for "Load unpacked" is set up for this server; when the
 * release was signed, "Managed install (IT)" shows the browser policy that installs it on every managed browser and
 * keeps it up to date from this server (GET /api/downloads/chrome-policy).
 */
export default function DownloadsPage() {
  const [items, setItems] = useState<DownloadItem[] | null>(null);
  const [error, setError] = useState("");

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
          <Link href="/login" className="text-sm text-sky-300 hover:underline" data-ui="downloads-back">
            Back to sign in
          </Link>
        </div>
        {error ? (
          <p role="alert" className="text-sm text-red-400">{error}</p>
        ) : items === null ? (
          <p className="text-sm text-slate-400">Loading…</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400">Nothing to download from this server.</p>
        ) : (
          items.map((item) => <DownloadCard key={item.id} item={item} />)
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
