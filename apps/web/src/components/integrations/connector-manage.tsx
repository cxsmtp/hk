"use client";

import { Pencil, Power, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { MICROSOFT_GRAPH_PROVIDERS, MICROSOFT_GUID, connectorEditPayload, repairSetupValues, savedText, setupFieldProblems, visibleSetupFields } from "@/lib/connector-setup-prefill";
import type { Connector, ConnectorProviderCatalogItem, ConnectorSetupField, ConnectorUpdatePayload } from "@/lib/types";

/** The Graph connector's own settings. The sign-in reads the tenant and client from the secrets first (the bootstrap
 * saves them in both), so an edit writes them to both. */
const MICROSOFT_EDIT_FIELDS: ConnectorSetupField[] = [
  { key: "tenant_id", label: "Directory (tenant) ID", kind: "text", target: "config", required: true, pattern: MICROSOFT_GUID.source, pattern_message: "a GUID from the app registration's Overview page" },
  { key: "client_id", label: "Application (client) ID", kind: "text", target: "config", required: true, pattern: MICROSOFT_GUID.source, pattern_message: "a GUID from the app registration's Overview page" },
  { key: "client_secret", label: "Client secret value", kind: "secret", target: "secrets", required: false, help: "Certificates & secrets → New client secret: copy its Value, not its ID." },
  { key: "certificate_pem", label: "Certificate (PEM), instead of a client secret", kind: "secret_multiline", target: "secrets", required: false, help: "The certificate uploaded under Certificates & secrets → Certificates (-----BEGIN CERTIFICATE-----)." },
  { key: "private_key_pem", label: "Its private key (PEM, unencrypted)", kind: "secret_multiline", target: "secrets", required: false, help: "-----BEGIN PRIVATE KEY-----. Stored encrypted; Hawk AI signs a fresh assertion with it for every sign-in." },
];

export function ConnectorManage({
  connector,
  provider,
  onUpdate,
  onDelete,
}: {
  connector: Connector;
  provider: ConnectorProviderCatalogItem | null;
  onUpdate: (connectorId: string, payload: ConnectorUpdatePayload) => Promise<unknown>;
  onDelete: (connectorId: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<"idle" | "edit" | "delete">("idle");
  const [working, setWorking] = useState(false);
  const [problems, setProblems] = useState<string[]>([]);
  const [name, setName] = useState(connector.name);
  const [values, setValues] = useState<Record<string, string>>({});

  const fields = useMemo(
    () => (MICROSOFT_GRAPH_PROVIDERS.has(connector.provider_key)
      ? [...MICROSOFT_EDIT_FIELDS, ...(provider?.setup_fields ?? []).filter((field) => field.key === "defender_cloud" || field.key === "defender_endpoint_region")]
      : provider?.setup_fields ?? []),
    [connector.provider_key, provider],
  );
  const defaults = useMemo(() => repairSetupValues(connector.provider_key, fields, connector.config), [connector.config, connector.provider_key, fields]);
  /** The form starts from what is saved: settings filled in, secrets empty ("leave empty to keep"). */
  const shownValues = useMemo(() => {
    const merged: Record<string, string> = {};
    for (const field of fields) {
      if (field.target === "config") merged[field.key] = values[field.key] ?? (field.kind === "select" ? defaults[field.key] ?? field.options?.[0]?.value ?? "" : savedText(connector.config, field.key));
      else if (values[field.key] !== undefined) merged[field.key] = values[field.key];
    }
    return merged;
  }, [connector.config, defaults, fields, values]);
  const shownFields = visibleSetupFields(fields, shownValues, defaults);

  function startEdit() {
    setName(connector.name);
    setValues({});
    setProblems([]);
    setMode("edit");
  }

  async function run(action: () => Promise<unknown>, after: () => void) {
    setWorking(true);
    setProblems([]);
    try {
      await action();
      after();
    } catch (error) {
      setProblems([error instanceof Error ? error.message : "The change was not saved"]);
    } finally {
      setWorking(false);
    }
  }

  function saveEdit() {
    const found = setupFieldProblems(shownFields, shownValues, { repairing: true, defaults });
    for (const field of shownFields) {
      if (field.target === "config" && field.required && field.kind !== "select" && !String(shownValues[field.key] ?? "").trim()) found.push(`${field.label}: required`);
    }
    if (!name.trim()) found.push("Connector name: required");
    if (found.length) {
      setProblems(found);
      return;
    }
    const payload = connectorEditPayload(connector, shownFields, name, shownValues);
    if (!Object.keys(payload).length) {
      setMode("idle");
      return;
    }
    void run(() => onUpdate(connector.id, payload), () => setMode("idle"));
  }

  return (
    <div data-ui="connector-manage" className="w-full">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onClick={startEdit} disabled={working} aria-expanded={mode === "edit"}>
          <Pencil className="mr-2 h-3.5 w-3.5" aria-hidden="true" /> Edit
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={working}
          onClick={() => void run(() => onUpdate(connector.id, { enabled: !connector.enabled }), () => setMode("idle"))}
        >
          <Power className="mr-2 h-3.5 w-3.5" aria-hidden="true" /> {connector.enabled ? "Disable" : "Enable"}
        </Button>
        <Button variant="outline" size="sm" onClick={() => { setProblems([]); setMode("delete"); }} disabled={working} className="text-rose-200 hover:border-rose-400/40 hover:bg-rose-500/10">
          <Trash2 className="mr-2 h-3.5 w-3.5" aria-hidden="true" /> Delete
        </Button>
        {!connector.enabled ? <span className="text-[11px] text-slate-500">Disabled: it does not pull until enabled again.</span> : null}
      </div>

      {mode === "edit" ? (
        <div data-ui="connector-edit-form" className="mt-3 border border-[#293348] bg-[#0e141e] p-4">
          <h3 className="text-sm font-semibold text-slate-100">Edit {connector.name}</h3>
          <p className="mt-1 text-[11px] leading-5 text-slate-500">Secrets are never shown: leave a secret empty to keep the saved one, or type a new one to replace it.</p>
          <div className="mt-3 grid gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="edit-connector-name" className="text-xs font-medium text-slate-400">Connector name</label>
              <Input id="edit-connector-name" className="mt-1" value={name} onChange={(event) => setName(event.target.value)} />
            </div>
            {shownFields.map((field) => {
              const id = `edit-${field.key}`;
              const value = shownValues[field.key] ?? "";
              const change = (next: string) => setValues((current) => ({ ...current, [field.key]: next }));
              return (
                <div key={field.key}>
                  <label htmlFor={id} className="text-xs font-medium text-slate-400">{field.label}{field.required || field.target === "secrets" ? "" : " (optional)"}</label>
                  {field.kind === "select" ? (
                    <select id={id} className="mt-1 h-10 w-full rounded-md border border-[#303a50] bg-[#0b1018] px-3 text-sm text-slate-200" value={value} onChange={(event) => change(event.target.value)}>
                      {(field.options ?? []).map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                    </select>
                  ) : field.kind === "multiline" || field.kind === "secret_multiline" ? (
                    <textarea
                      id={id}
                      className="mt-1 h-24 w-full rounded-md border border-[#1e2433] bg-[#0e1018] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500"
                      value={value}
                      onChange={(event) => change(event.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      placeholder={field.target === "secrets" ? "Saved; leave empty to keep" : field.placeholder}
                    />
                  ) : (
                    <Input
                      id={id}
                      className="mt-1"
                      value={value}
                      onChange={(event) => change(event.target.value)}
                      type={field.kind === "secret" ? "password" : "text"}
                      autoComplete={field.kind === "secret" ? "new-password" : "off"}
                      placeholder={field.target === "secrets" ? "Saved; leave empty to keep" : field.placeholder}
                    />
                  )}
                  {field.help ? <p className="mt-1 text-[10px] leading-4 text-slate-500">{field.help}</p> : null}
                </div>
              );
            })}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" onClick={saveEdit} disabled={working}>Save changes</Button>
            <Button size="sm" variant="ghost" onClick={() => setMode("idle")} disabled={working}>Cancel</Button>
          </div>
        </div>
      ) : null}

      {mode === "delete" ? (
        <div role="alertdialog" aria-labelledby="delete-connector-title" data-ui="connector-delete-confirm" className="mt-3 border border-rose-400/30 bg-rose-400/[0.06] p-4">
          <h3 id="delete-connector-title" className="text-sm font-semibold text-rose-100">Delete “{connector.name}”?</h3>
          <p className="mt-1 text-[11px] leading-5 text-rose-100/80">
            This removes the connector, its saved credentials and the {connector.last_item_count ?? 0} items it fetched. It stops pulling at once.
            The audit log keeps a record of the deletion. This cannot be undone.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" variant="destructive" disabled={working} onClick={() => void run(() => onDelete(connector.id), () => setMode("idle"))}>
              Delete connector
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setMode("idle")} disabled={working}>Cancel</Button>
          </div>
        </div>
      ) : null}

      {problems.length ? (
        <div role="alert" className="mt-3 border border-rose-400/30 bg-rose-400/[0.07] px-3 py-2 text-xs leading-5 text-rose-100">
          <ul className="list-disc pl-4">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}
