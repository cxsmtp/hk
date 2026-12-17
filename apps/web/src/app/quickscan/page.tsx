"use client";

import "../settings/ftr-settings.css";
import "./quickscan.css";

import Link from "@/components/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";

import { AppShell } from "@/components/app-shell";
import { Dialog } from "@/components/iam/ftr-bits";
import { api } from "@/lib/api";
import { errorMessageFrom } from "@/lib/licence";
import {
  changeLine,
  checksOfPillar,
  dialDash,
  fixBody,
  fixTone,
  isRunning,
  itemLine,
  mutatingFix,
  PILLAR_ORDER,
  progressText,
  reportFileName,
  scoreBand,
  STATUS_CHIP,
  STATUS_LABELS,
} from "@/lib/quickscan";
import type { QuickScanCheck, QuickScanComparison, QuickScanFixOffer, QuickScanFixPreview, QuickScanRun } from "@/lib/quickscan";
import { errorBody } from "@/lib/api-error";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const POLL_MS = 2000;

function save(blob: Blob, name: string) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

function ScoreDial({ score, grade, coverage }: { score: number | null; grade: string | null; coverage?: number }) {
  const { dash } = dialDash(score);
  const band = scoreBand(score);
  return (
    <div className="panel qs-dial" data-ui="quickscan-dial">
      <svg viewBox="0 0 120 120" role="img" aria-label={score === null ? "No score yet" : `Score ${score} of 100`}>
        <circle className="track" cx="60" cy="60" r="52" fill="none" strokeWidth="10" />
        <circle className={`arc band-${band}`} cx="60" cy="60" r="52" fill="none" strokeWidth="10" strokeLinecap="round" strokeDasharray={dash} transform="rotate(-90 60 60)" />
        <text className="num" x="60" y="64" textAnchor="middle">{score ?? "—"}</text>
        <text className="of" x="60" y="82" textAnchor="middle">of 100</text>
      </svg>
      <b className={`band-${band}`}>{grade || "Not enough data"}</b>
      {typeof coverage === "number" ? <span className="muted small">{coverage}% of checks ran</span> : null}
    </div>
  );
}

/**
 * Console → QuickScan: the 15-minute AI Exposure QuickScan (apps/api/app/services/quickscan_service.py). An owner or
 * admin runs it; the page polls until it completes, then shows the score, each pillar's checks with their evidence
 * source, "Not checked — connect X" where a source is missing, "Fix now" (a preview, then a confirmation) and the
 * before/after against the previous run. The report downloads as HTML (print it to PDF) or JSON.
 */
export default function QuickScanPage() {
  const [run, setRun] = useState<QuickScanRun | null>(null);
  const [mayRun, setMayRun] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [comparison, setComparison] = useState<QuickScanComparison | null>(null);
  const [preview, setPreview] = useState<{ check: QuickScanCheck; offer: QuickScanFixOffer; data: QuickScanFixPreview } | null>(null);
  const [mode, setMode] = useState("block");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const show = useCallback(async (id: string) => {
    const next = await api.getQuickScan(id);
    setRun(next);
    if (typeof next.mayRun === "boolean") setMayRun(next.mayRun);
    if (next.status === "completed" && next.previousRunId) {
      api.compareQuickScan(id).then(setComparison).catch(() => setComparison(null));
    } else {
      setComparison(null);
    }
    return next;
  }, []);

  const poll = useCallback(
    (id: string) => {
      const wait = () => {
        if (timer.current) clearTimeout(timer.current);
        timer.current = setTimeout(async () => {
          try {
            const next = await show(id);
            if (isRunning(next)) wait();
            else if (next.status === "completed") toast.success("QuickScan complete.");
          } catch (error) {
            setLoadError(message(error));
          }
        }, POLL_MS);
      };
      wait();
    },
    [show],
  );

  useEffect(() => {
    api
      .listQuickScans()
      .then(async (list) => {
        setMayRun(list.mayRun);
        const latest = list.items[0];
        if (latest) {
          const next = await show(latest.id);
          if (isRunning(next)) poll(latest.id);
        }
      })
      .catch((error) => setLoadError(message(error)))
      .finally(() => setLoaded(true));
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, [show, poll]);

  async function start() {
    setBusy(true);
    try {
      const started = await api.runQuickScan();
      setRun(started);
      setComparison(null);
      if (isRunning(started)) poll(started.id);
      else await show(started.id);
    } catch (error) {
      toast.error(message(error));
    }
    setBusy(false);
  }

  async function exportReport(format: "html" | "json") {
    if (!run) return;
    try {
      save(await api.quickScanReport(run.id, format), reportFileName(run, format));
    } catch (error) {
      toast.error(message(error));
    }
  }

  async function openFix(check: QuickScanCheck, offer: QuickScanFixOffer) {
    if (!run) return;
    const wanted = offer.modes?.[0] ?? "block";
    setMode(wanted);
    try {
      const data = await api.previewQuickScanFix(run.id, fixBody(check, offer, wanted));
      setPreview({ check, offer, data });
    } catch (error) {
      toast.error(message(error));
    }
  }

  async function changeMode(next: string) {
    if (!run || !preview) return;
    setMode(next);
    try {
      const data = await api.previewQuickScanFix(run.id, fixBody(preview.check, preview.offer, next));
      setPreview({ ...preview, data });
    } catch (error) {
      toast.error(message(error));
    }
  }

  async function applyFix() {
    if (!run || !preview?.data.previewId) return;
    setBusy(true);
    try {
      // The confirmation names the dry run the person read: the server applies only that preview, once, within 15 minutes.
      await api.applyQuickScanFix(run.id, fixBody(preview.check, preview.offer, mode), preview.data.previewId);
      toast.success("Applied. Rescan to verify the finding moves to pass.");
      setPreview(null);
      await show(run.id);
    } catch (error) {
      toast.error(message(error));
    }
    setBusy(false);
  }

  const checks = run?.checks ?? [];
  const running = isRunning(run);
  const appliedKeys = new Set((run?.fixes ?? []).map((f) => `${f.checkId}|${f.action}|${f.target}`));

  function fixButton(check: QuickScanCheck, offer: QuickScanFixOffer) {
    const done = appliedKeys.has(`${check.id}|${offer.action}|${offer.target}`);
    return (
      <button
        key={`${offer.action}-${offer.target}`}
        className={`btn sm${fixTone(offer.action) ? ` ${fixTone(offer.action)}` : ""}`}
        type="button"
        disabled={busy || done || !mayRun}
        onClick={() => openFix(check, offer)}
        data-ui="quickscan-fix"
      >
        {done ? "Applied" : mutatingFix(offer.action) ? `Fix now: ${offer.label}` : offer.label}
      </button>
    );
  }

  function findingRow(check: QuickScanCheck) {
    const itemFixes = new Set(check.items.map((i) => String(i.key ?? "")));
    const checkFixes = check.fixes.filter((f) => !itemFixes.has(f.target));
    return (
      <tr key={check.id} data-ui={`quickscan-check-${check.id}`}>
        <td className="status">
          <span className={`chip ${STATUS_CHIP[check.status]}`}>{STATUS_LABELS[check.status]}</span>
          <div className="muted small">{check.severity}</div>
        </td>
        <td>
          <b>{check.title}</b>
          <div>{check.summary}</div>
          <div className="src">Evidence source: {check.source.label}</div>
          {check.status === "not_checked" && check.connect ? (
            <Link className="qs-cta" href={check.connect.href} data-ui="quickscan-connect">
              Connect: {check.connect.label} →
            </Link>
          ) : null}
          {check.items.length ? (
            <details>
              <summary>
                {check.items.length} item{check.items.length === 1 ? "" : "s"}
              </summary>
              <ul className="qs-items">
                {check.items.map((item, index) => {
                  const offers = check.fixes.filter((f) => f.target === String(item.key ?? ""));
                  return (
                    <li key={String(item.key ?? index)}>
                      <span>{itemLine(item)}</span>
                      {offers.length ? <span className="qs-actions">{offers.map((offer) => fixButton(check, offer))}</span> : null}
                    </li>
                  );
                })}
              </ul>
            </details>
          ) : null}
          {checkFixes.length ? <div className="qs-actions">{checkFixes.map((offer) => fixButton(check, offer))}</div> : null}
        </td>
        <td>
          {check.remediation.text ? <div className="small">{check.remediation.text}</div> : null}
          {check.remediation.href ? (
            <Link className="small" href={check.remediation.href}>
              {check.remediation.label || "Open"} →
            </Link>
          ) : null}
        </td>
      </tr>
    );
  }

  function findingsTable(rows: QuickScanCheck[]) {
    return (
      <table className="qs-findings" data-ui="quickscan-findings">
        <thead>
          <tr>
            <th>Status</th>
            <th>Finding and evidence</th>
            <th>Remediation</th>
          </tr>
        </thead>
        <tbody>{rows.map(findingRow)}</tbody>
      </table>
    );
  }

  const mapping = checks.find((c) => c.id === "compliance.mapping");

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="quickscan">
        <div className="head">
          <div>
            <h1 className="serif">AI Exposure QuickScan</h1>
            <p>
              A scored report of your AI exposure in minutes, built only from what Hawk AI already holds and the sources you connected: shadow AI apps and APIs, sensitive data sent to AI, browser guardrail coverage, agent and connector access, policy posture and the compliance frameworks it touches. Every finding names its evidence source; a check whose source is not connected says so instead of passing. Prompts, files and secrets are never copied into the report.
            </p>
          </div>
          <div className="flex">
            {mayRun ? (
              <button className="btn primary" type="button" disabled={busy || running} onClick={start} data-ui="quickscan-run">
                {running ? "Scanning…" : run ? "Rescan" : "Run QuickScan"}
              </button>
            ) : null}
            <button className="btn" type="button" disabled={run?.status !== "completed"} onClick={() => exportReport("html")} data-ui="quickscan-export">
              Export report
            </button>
            <button className="btn ghost" type="button" disabled={run?.status !== "completed"} onClick={() => exportReport("json")}>
              JSON
            </button>
          </div>
        </div>
        <div className="qs-progress" data-ui="quickscan-progress" aria-live="polite">
          {running ? <span className="qs-spinner" aria-hidden="true" /> : null}
          <span>{loaded ? progressText(run) : "Loading…"}</span>
        </div>
        {!mayRun && loaded && !loadError ? <p className="muted small">Owners and admins run the scan; you can read its reports.</p> : null}
        {loadError ? (
          <div className="callout bad mt">{loadError}</div>
        ) : null}

        {run?.status === "completed" ? (
          <>
            <div className="qs-top mt">
              <ScoreDial score={run.score} grade={run.grade} coverage={run.summary.coverage} />
              <div className="qs-pillars" data-ui="quickscan-pillars">
                {PILLAR_ORDER.map((id) => {
                  const pillar = run.pillars[id];
                  if (!pillar) return null;
                  const band = scoreBand(pillar.score);
                  return (
                    <div className={`qs-pillar band-${band}`} key={id}>
                      <div className="small muted">{pillar.label}</div>
                      <div className="v">{pillar.score ?? "—"}</div>
                      <div className="bar">
                        <span style={{ width: `${pillar.score ?? 0}%` }} />
                      </div>
                      <div className="small muted">
                        {pillar.checked} of {pillar.total} checks ran · weight {pillar.weight}%
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {comparison?.against ? (
              <div className="panel mt" data-ui="quickscan-compare">
                <h2>
                  Before and after{" "}
                  <small>
                    score {comparison.scoreBefore ?? "—"} → {comparison.scoreAfter ?? "—"}
                    {typeof comparison.delta === "number" ? ` (${comparison.delta >= 0 ? "+" : ""}${comparison.delta})` : ""} · {comparison.fixesBetween.length} fix(es) applied in between
                  </small>
                </h2>
                <ul className="qs-items">
                  {comparison.checks
                    .filter((row) => row.change !== "same")
                    .map((row) => {
                      const line = changeLine(row);
                      return (
                        <li key={row.id} className="qs-change">
                          <span>{row.title}</span>
                          <span className={`chip ${line.tone}`}>{line.text}</span>
                        </li>
                      );
                    })}
                  {comparison.checks.every((row) => row.change === "same") ? <li>No finding changed since the previous run.</li> : null}
                </ul>
              </div>
            ) : null}

            {PILLAR_ORDER.map((id) => {
              const rows = checksOfPillar(checks, id);
              if (!rows.length) return null;
              return (
                <div className="panel mt" key={id} data-ui={`quickscan-pillar-${id}`}>
                  <h2>{run.pillars[id]?.label ?? id}</h2>
                  {findingsTable(rows)}
                </div>
              );
            })}

            {mapping ? (
              <div className="panel mt" data-ui="quickscan-compliance">
                <h2>
                  Compliance mapping <small>not scored · packs support compliance, they do not certify it</small>
                </h2>
                {findingsTable([mapping])}
              </div>
            ) : null}
          </>
        ) : null}

        {loaded && !run && !loadError ? (
          <div className="panel mt">
            <div className="empty">
              <b>No QuickScan yet.</b>
              <p className="muted">{mayRun ? "Click Run QuickScan: it reads what Hawk AI already holds and takes seconds on a small workspace." : "Ask an owner or admin to run the first scan."}</p>
            </div>
          </div>
        ) : null}

        {preview ? (
          <Dialog
            title={preview.data.label}
            sub={`From finding "${preview.check.title}" of run ${preview.data.runId.slice(0, 8)}`}
            onClose={() => setPreview(null)}
            footer={
              <>
                <button className="btn ghost" type="button" onClick={() => setPreview(null)}>
                  {preview.data.mutates ? "Cancel" : "Close"}
                </button>
                {preview.data.link ? (
                  <Link className="btn" href={preview.data.link.href}>
                    {preview.data.link.label}
                  </Link>
                ) : null}
                {preview.data.mutates ? (
                  <button className="btn primary" type="button" disabled={busy || !preview.data.mayApply || !preview.data.previewId} onClick={applyFix} data-ui="quickscan-fix-confirm">
                    Confirm and apply
                  </button>
                ) : null}
              </>
            }
          >
            <div className="qs-preview" data-ui="quickscan-fix-preview">
              {preview.offer.modes?.length ? (
                <label>
                  Mode{" "}
                  <select value={mode} onChange={(e) => changeMode(e.target.value)}>
                    {preview.offer.modes.map((m) => (
                      <option key={m} value={m}>
                        {m === "redact" ? "Redact (mask the value, let the prompt through)" : "Block the prompt"}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
              {preview.data.changes.length ? (
                <>
                  <b>This will change:</b>
                  <ul>
                    {preview.data.changes.map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                </>
              ) : null}
              {preview.data.instructions.length ? (
                <>
                  <b>What to do:</b>
                  <ul>
                    {preview.data.instructions.filter(Boolean).map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                </>
              ) : null}
              {preview.data.affected.length ? (
                <>
                  <b>Affected ({preview.data.affected.length}):</b>
                  <ul>
                    {preview.data.affected.slice(0, 25).map((item, index) => (
                      <li key={String(item.key ?? index)}>{itemLine(item)}</li>
                    ))}
                  </ul>
                </>
              ) : null}
              {preview.data.mutates && !preview.data.mayApply ? (
                <p className="callout warn">Your role cannot make this change: ask an owner or an admin.</p>
              ) : null}
              {preview.data.mutates ? (
                <p className="muted small">
                  Nothing has changed yet. Confirm within 15 minutes to apply exactly this; it is recorded in the audit log with this run and
                  finding. Rescan afterwards to verify.
                </p>
              ) : null}
            </div>
          </Dialog>
        ) : null}
      </div>
    </AppShell>
  );
}
