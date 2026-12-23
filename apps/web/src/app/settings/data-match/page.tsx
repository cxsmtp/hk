"use client";

import "../ftr-settings.css";

import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { csvColumns, defaultMinFields, importBody, keepColumns, ruleText, type EdmDataset, type EdmView } from "@/lib/data-match";
import { errorMessageFrom } from "@/lib/licence";
import { useMyPermissions } from "@/lib/settings-console";
import { askConfirm } from "@/components/confirm-dialog";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const num = (n: number | null | undefined) => (n ?? 0).toLocaleString("en");
const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");

const CATEGORIES = [
  { id: "custom", label: "Customer records" },
  { id: "hr_medical", label: "HR and medical" },
  { id: "financial_statements", label: "Financial" },
  { id: "legal_privilege", label: "Legal" },
];

/**
 * Settings → Exact data match (apps/api/app/api/routers/detection.py, /detection/edm/datasets): a CSV of real records
 * (customers, patients, employees) imported once; the server keeps a keyed digest of each chosen cell, never the value,
 * and a prompt or file that carries enough fields of one record is caught. The browser reads the file and sends only
 * the chosen columns. Owners and admins (policies.manage) import and delete; those who see policies see the list.
 */
export default function DataMatchSettingsPage() {
  const permissions = useMyPermissions();
  const manage = Boolean(permissions?.includes("policies.manage"));
  const [view, setView] = useState<EdmView | null>(null);
  const [loadError, setLoadError] = useState("");

  const load = useCallback(async () => {
    try {
      setView(await request<EdmView>("/detection/edm/datasets"));
      setLoadError("");
    } catch (error) {
      setLoadError(message(error));
    }
  }, []);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-data-match">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Exact data match</h1>
            <span className="crumbs">your own records, caught when they are pasted or uploaded · Owners and admins change it</span>
          </div>
        </div>
        <div id="tab">
          {loadError ? (
            <div className="panel">
              <div className="empty">
                <b>{loadError}</b>
              </div>
            </div>
          ) : null}
          {!view && !loadError ? <p className="muted">Loading…</p> : null}
          {view ? <Datasets view={view} manage={manage} reload={load} /> : null}
          {view && manage ? <ImportForm view={view} reload={load} /> : null}
          {view && !manage ? (
            <p className="muted small">Owners and admins import and delete datasets.</p>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}

function Datasets({ view, manage, reload }: { view: EdmView; manage: boolean; reload: () => Promise<void> }) {
  const [error, setError] = useState("");
  const remove = async (dataset: EdmDataset) => {
    if (!(await askConfirm(`Delete "${dataset.name}"? Its digests are removed and its records are no longer caught.`))) return;
    try {
      await request(`/detection/edm/datasets/${encodeURIComponent(dataset.id)}`, { method: "DELETE" });
      setError("");
      await reload();
    } catch (failure) {
      setError(message(failure));
    }
  };
  return (
    <div className="panel" data-ui="edm-datasets">
      <h2>
        Datasets{" "}
        <small>
          {view.datasets.length} of {view.limits.datasets} · only keyed digests are kept, never the records
        </small>
      </h2>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Columns</th>
              <th>Caught when</th>
              <th>Records</th>
              <th>Imported</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {view.datasets.map((dataset) => (
              <tr key={dataset.id}>
                <td>
                  <b>{dataset.name}</b>
                  <div className="small muted">{CATEGORIES.find((c) => c.id === dataset.category)?.label ?? dataset.category}</div>
                </td>
                <td className="small">{dataset.columns.join(", ")}</td>
                <td className="small">{ruleText(dataset.min_fields, dataset.columns.length)}</td>
                <td className="small nowrap">
                  {num(dataset.rows)}
                  {dataset.skipped_cells ? <div className="muted">{num(dataset.skipped_cells)} short cells left out</div> : null}
                </td>
                <td className="small nowrap">
                  {day(dataset.created_at)}
                  {dataset.created_by ? <div className="muted">{dataset.created_by}</div> : null}
                </td>
                <td>
                  {manage ? (
                    <button type="button" className="sm danger" onClick={() => remove(dataset)}>
                      Delete
                    </button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!view.datasets.length ? (
          <div className="empty">
            <b>No datasets yet</b>
          </div>
        ) : null}
      </div>
      <div className="err">{error}</div>
      <p className="muted small">
        A match is reported as an exact data match and is handled by the policies like any other sensitive data. The types Hawk AI finds without a dataset (national IDs, tax and health numbers by region) are listed in the{" "}
        <a href="https://docs.cyquake.com/t/data-detection" target="_blank" rel="noopener noreferrer">Knowledge Center</a>.
      </p>
    </div>
  );
}

function ImportForm({ view, reload }: { view: EdmView; reload: () => Promise<void> }) {
  const [text, setText] = useState("");
  const [fileName, setFileName] = useState("");
  const [columns, setColumns] = useState<string[]>([]);
  const [chosen, setChosen] = useState<string[]>([]);
  const [minFields, setMinFields] = useState(2);
  const [name, setName] = useState("");
  const [category, setCategory] = useState("custom");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  const pick = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    setError("");
    setDone("");
    if (!file) return;
    if (file.size > view.limits.csv_chars * 2) {
      setError(`The file is too large: at most ${num(view.limits.csv_chars)} characters.`);
      return;
    }
    const body = await file.text();
    const names = csvColumns(body).filter(Boolean);
    if (!names.length) {
      setError("The first line must name the columns.");
      return;
    }
    setText(body);
    setFileName(file.name);
    setColumns(names);
    setChosen([]);
    setMinFields(2);
    if (!name) setName(file.name.replace(/\.[^.]+$/, ""));
  };

  const toggle = (column: string) => {
    const next = chosen.includes(column) ? chosen.filter((c) => c !== column) : chosen.length < view.limits.columns ? [...chosen, column] : chosen;
    setChosen(next);
    // Two fields by default once there are two; a rule chosen by hand stays, within the number of columns.
    setMinFields((current) => (chosen.length <= 1 ? defaultMinFields(next.length) : Math.min(current, Math.max(next.length, 1))));
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!chosen.length) {
      setError("Choose at least one column.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const reduced = keepColumns(text, chosen);
      const created = await request<EdmDataset>("/detection/edm/datasets", {
        method: "POST",
        body: JSON.stringify(importBody({ name, category, csv: reduced.csv, columns: reduced.columns, minFields: Math.min(minFields, reduced.columns.length) })),
      });
      setDone(`Imported "${created.name}": ${num(created.rows)} records, ${num(created.cells)} digests.`);
      setText("");
      setFileName("");
      setColumns([]);
      setChosen([]);
      setName("");
      await reload();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel" data-ui="edm-import">
      <h2>
        Import a CSV <small>up to {num(view.limits.rows_per_dataset)} records and {view.limits.columns} columns</small>
      </h2>
      <form className="form" onSubmit={submit}>
        <label className="f">
          File (its first line names the columns)
          <input type="file" accept=".csv,.tsv,.txt,text/csv" onChange={pick} />
        </label>
        {columns.length ? (
          <>
            <fieldset data-ui="edm-columns">
              <legend>
                Columns to match <span className="muted">({chosen.length} of {columns.length} in {fileName}; only these leave this computer)</span>
              </legend>
              {columns.map((column) => (
                <label className="check" key={column}>
                  <input type="checkbox" checked={chosen.includes(column)} onChange={() => toggle(column)} />
                  <span>{column}</span>
                </label>
              ))}
            </fieldset>
            <div className="row">
              <label className="f">
                Caught when a prompt or file has
                <select value={Math.min(minFields, Math.max(chosen.length, 1))} onChange={(e) => setMinFields(Number(e.target.value))} disabled={!chosen.length}>
                  {Array.from({ length: Math.max(chosen.length, 1) }, (_, i) => i + 1).map((n) => (
                    <option key={n} value={n}>
                      {ruleText(n, chosen.length || 1)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="f">
                Name
                <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
              </label>
              <label className="f">
                Kind of records
                <select value={category} onChange={(e) => setCategory(e.target.value)}>
                  {CATEGORIES.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <p className="muted small">
              Two fields or more is the usual rule: a name alone is common, a name with its customer number is a record. Each cell is normalised (case, spaces, dashes) and kept as a keyed digest; cells shorter than {view.limits.min_cell_chars} characters are left out.
            </p>
          </>
        ) : null}
        <div className="flex">
          <button className="primary" type="submit" disabled={busy || !chosen.length}>
            {busy ? "Importing…" : "Import"}
          </button>
          <span className="small muted">{done}</span>
          <span className="err">{error}</span>
        </div>
      </form>
    </div>
  );
}
