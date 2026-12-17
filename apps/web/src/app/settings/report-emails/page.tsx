"use client";

import "../ftr-settings.css";

import Link from "@/components/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { errorMessageFrom } from "@/lib/licence";
import { invalidRecipients, parseRecipients, scheduleText, weekdays, type ReportSchedule, type ReportSchedulesView } from "@/lib/notifications";
import { useMyPermissions } from "@/lib/settings-console";
import { askConfirm } from "@/components/confirm-dialog";

const message = (error: unknown) => errorMessageFrom(errorBody(error), "Something went wrong.");
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "");
const FREQUENCY_LABELS: Record<string, string> = { daily: "Daily", weekly: "Weekly", monthly: "Monthly" };

/**
 * Settings → Scheduled reports (apps/api/app/api/routers/notifications.py, /settings/report-schedules): the value
 * report, the compliance packs summary or the licence usage summary, emailed as PDF or HTML daily, weekly or monthly
 * through the email server of Settings → Email (SMTP). Owners and admins who may read the report schedule it.
 */
export default function ReportEmailsPage() {
  const permissions = useMyPermissions();
  const manage = Boolean(permissions?.includes("settings.manage"));
  const [view, setView] = useState<ReportSchedulesView | null>(null);
  const [loadError, setLoadError] = useState("");

  const load = useCallback(async () => {
    try {
      setView(await request<ReportSchedulesView>("/settings/report-schedules"));
      setLoadError("");
    } catch (error) {
      setLoadError(message(error));
    }
  }, []);

  useEffect(() => {
    if (permissions && manage) load().catch(() => undefined);
  }, [load, permissions, manage]);

  return (
    <AppShell>
      <div className="ftr-settings" data-ui="settings-report-emails">
        <div className="head compact">
          <div className="ht">
            <h1 className="serif">Scheduled reports</h1>
            <span className="crumbs">existing reports by email, as PDF or HTML · Owners and admins change it</span>
          </div>
        </div>
        <div id="tab">
          {permissions && !manage ? <p className="muted">Owners and admins schedule report emails.</p> : null}
          {loadError ? (
            <div className="panel">
              <div className="empty">
                <b>{loadError}</b>
              </div>
            </div>
          ) : null}
          {manage && !view && !loadError ? <p className="muted">Loading…</p> : null}
          {view && !(view.email.configured && view.email.verified) ? (
            <div className="callout warn" data-ui="report-email-smtp">
              {view.email.configured ? "The email server is set but has not passed a test yet." : "No email server is set up yet."} Reports are sent through{" "}
              <Link href="/settings/email">Settings → Email (SMTP)</Link>: set it up and send a test email there first.
            </div>
          ) : null}
          {view ? <Schedules view={view} reload={load} /> : null}
          {view && view.schedules.length < view.limits.schedules ? <ScheduleForm view={view} done={load} /> : null}
        </div>
      </div>
    </AppShell>
  );
}

function Schedules({ view, reload }: { view: ReportSchedulesView; reload: () => Promise<void> }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [editing, setEditing] = useState<string | null>(null);

  const act = async (schedule: ReportSchedule, what: "send" | "toggle" | "delete") => {
    if (what === "delete" && !(await askConfirm(`Delete the schedule "${schedule.name}"?`))) return;
    setBusy(schedule.id + what);
    setNote("");
    setError("");
    try {
      const path = `/settings/report-schedules/${encodeURIComponent(schedule.id)}`;
      if (what === "send") setNote((await request<{ message: string }>(`${path}/send`, { method: "POST" })).message);
      else if (what === "toggle") await request(path, { method: "PATCH", body: JSON.stringify({ enabled: !schedule.enabled }) });
      else await request(path, { method: "DELETE" });
      await reload();
    } catch (failure) {
      setError(message(failure));
      await reload().catch(() => undefined);
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="panel" data-ui="report-schedules">
      <h2>
        Schedules{" "}
        <small>
          {view.schedules.length} of {view.limits.schedules} · up to {view.limits.recipients} recipients each
        </small>
      </h2>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Report</th>
              <th>When</th>
              <th>Recipients</th>
              <th>Last sent</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {view.schedules.map((schedule) => (
              <tr key={schedule.id}>
                <td>
                  <b>{schedule.name}</b> {schedule.enabled ? null : <span className="chip">Paused</span>}
                  <div className="small muted">
                    {schedule.reportLabel} · {schedule.format.toUpperCase()}
                  </div>
                </td>
                <td className="small">
                  {scheduleText(schedule)}
                  {schedule.enabled && schedule.nextRunAt ? <div className="muted">next {when(schedule.nextRunAt)}</div> : null}
                </td>
                <td className="small">{schedule.recipients.join(", ")}</td>
                <td className="small nowrap">
                  {schedule.lastStatus ? <span className={`chip ${schedule.lastStatus === "sent" ? "ok" : schedule.lastStatus === "partial" ? "warn" : "bad"}`}>{schedule.lastStatus}</span> : <span className="muted">Not yet</span>}
                  <div className="muted">{when(schedule.lastRunAt)}</div>
                  {schedule.lastError ? <div className="bad-t">{schedule.lastError}</div> : null}
                </td>
                <td className="nowrap">
                  <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(schedule, "send")}>
                    {busy === schedule.id + "send" ? "Sending…" : "Send now"}
                  </button>{" "}
                  <button type="button" className="sm" onClick={() => setEditing(editing === schedule.id ? null : schedule.id)}>
                    Edit
                  </button>{" "}
                  <button type="button" className="sm" disabled={Boolean(busy)} onClick={() => act(schedule, "toggle")}>
                    {schedule.enabled ? "Pause" : "Resume"}
                  </button>{" "}
                  <button type="button" className="sm danger" disabled={Boolean(busy)} onClick={() => act(schedule, "delete")}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!view.schedules.length ? (
          <div className="empty">
            <b>No schedules yet</b>
          </div>
        ) : null}
      </div>
      {editing ? (
        <ScheduleForm
          key={editing}
          view={view}
          schedule={view.schedules.find((s) => s.id === editing)}
          done={async () => {
            setEditing(null);
            await reload();
          }}
        />
      ) : null}
      <div className="flex">
        <span className="small ok-t">{note}</span>
        <span className="err">{error}</span>
      </div>
    </div>
  );
}

function ScheduleForm({ view, schedule, done }: { view: ReportSchedulesView; schedule?: ReportSchedule; done: () => Promise<void> }) {
  const allowed = view.reports.filter((r) => r.allowed);
  const [report, setReport] = useState(schedule?.report ?? allowed[0]?.id ?? "");
  const [name, setName] = useState(schedule?.name ?? "");
  const [format, setFormat] = useState(schedule?.format ?? "pdf");
  const [frequency, setFrequency] = useState(schedule?.frequency ?? "weekly");
  const [weekday, setWeekday] = useState(schedule?.weekday ?? 0);
  const [dayOfMonth, setDayOfMonth] = useState(schedule?.dayOfMonth ?? 1);
  const [hourUtc, setHourUtc] = useState(schedule?.hourUtc ?? 6);
  const [recipients, setRecipients] = useState((schedule?.recipients ?? []).join(", "));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const list = parseRecipients(recipients);
  const wrong = invalidRecipients(list);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!list.length) return setError("Add at least one recipient.");
    if (list.length > view.limits.recipients) return setError(`At most ${view.limits.recipients} recipients.`);
    if (wrong.length) return setError(`Not an email address: ${wrong.join(", ")}`);
    setBusy(true);
    setError("");
    const body = { name, format, frequency, weekday, dayOfMonth, hourUtc, recipients: list };
    try {
      if (schedule) await request(`/settings/report-schedules/${encodeURIComponent(schedule.id)}`, { method: "PATCH", body: JSON.stringify(body) });
      else {
        await request("/settings/report-schedules", { method: "POST", body: JSON.stringify({ ...body, report }) });
        setName("");
        setRecipients("");
      }
      await done();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  if (!schedule && !allowed.length) return <p className="muted small">Your role cannot read any of the reports that can be scheduled.</p>;
  return (
    <div className={schedule ? undefined : "panel"} data-ui={schedule ? "report-schedule-edit" : "report-schedule-add"}>
      {schedule ? <h3>Change {schedule.name}</h3> : <h2>Schedule a report</h2>}
      <form className="form" onSubmit={submit}>
        <div className="row">
          {schedule ? null : (
            <label className="f">
              Report
              <select value={report} onChange={(e) => setReport(e.target.value)}>
                {allowed.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="f">
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder={view.reports.find((r) => r.id === report)?.label} maxLength={120} />
          </label>
          <label className="f">
            Format
            <select value={format} onChange={(e) => setFormat(e.target.value)}>
              {view.formats.map((f) => (
                <option key={f} value={f}>
                  {f.toUpperCase()} {f === "pdf" ? "attachment" : "in the email"}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="row">
          <label className="f">
            How often
            <select value={frequency} onChange={(e) => setFrequency(e.target.value)}>
              {view.frequencies.map((f) => (
                <option key={f} value={f}>
                  {FREQUENCY_LABELS[f] ?? f}
                </option>
              ))}
            </select>
          </label>
          {frequency === "weekly" ? (
            <label className="f">
              Day
              <select value={weekday} onChange={(e) => setWeekday(Number(e.target.value))}>
                {weekdays().map((d, i) => (
                  <option key={d} value={i}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          {frequency === "monthly" ? (
            <label className="f">
              Day of the month
              <select value={dayOfMonth} onChange={(e) => setDayOfMonth(Number(e.target.value))}>
                {Array.from({ length: 28 }, (_, i) => i + 1).map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          <label className="f">
            Hour (UTC)
            <select value={hourUtc} onChange={(e) => setHourUtc(Number(e.target.value))}>
              {Array.from({ length: 24 }, (_, i) => i).map((h) => (
                <option key={h} value={h}>
                  {String(h).padStart(2, "0")}:00
                </option>
              ))}
            </select>
          </label>
        </div>
        <label className="f">
          Recipients (commas or new lines; up to {view.limits.recipients})
          <textarea rows={2} value={recipients} onChange={(e) => setRecipients(e.target.value)} placeholder="ciso@example.com, security-team@example.com" />
        </label>
        <p className="muted small">
          {list.length} recipient{list.length === 1 ? "" : "s"}
          {wrong.length ? <span className="bad-t"> · not an address: {wrong.join(", ")}</span> : null} · {scheduleText({ frequency, weekday, dayOfMonth, hourUtc })}
        </p>
        <div className="flex">
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Saving…" : schedule ? "Save" : "Schedule"}
          </button>
          <span className="err">{error}</span>
        </div>
      </form>
    </div>
  );
}
