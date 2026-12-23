"use client";

import "@/styles/ftr.css";

import Link from "@/components/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { JoinSettingsPanel } from "@/components/iam/join-settings-panel";
import { ServerSettingNote } from "@/components/server-setting-note";
import { api } from "@/lib/api";
import { autosave, SAVES_AS_YOU_TYPE } from "@/lib/ftr-autosave";
import { idleHours, refusalFrom, RESET_POLICY_OPTIONS } from "@/lib/sign-in";
import type { SignInPerson, SignInSettings } from "@/lib/sign-in";
import { errorBody } from "@/lib/api-error";
import { askConfirm } from "@/components/confirm-dialog";

/**
 * Settings → Sign-in, for owners and admins (https://docs.cyquake.com/t/people-and-access). The page is FTR Command Center's People → Sign-in
 * (ftr-cc-dashboard public/js/people.js `signInTab`): "Forgotten passwords" and "How people sign in", in FTR's
 * panels, wording and autosave. Two panels FTR does not have come from CxMissionZero's People & roles → Sign-in, in
 * the same look: "Two-step sign-in" (require it for everyone) and the people whose two-step sign-in or single sign-on
 * link an administrator resets; and "Email for reset links" (Hawk sends with SMTP_*; one test email marks it tested).
 */
export default function SignInSettingsPage() {
  const [view, setView] = useState<SignInSettings | null>(null);
  const [people, setPeople] = useState<SignInPerson[]>([]);
  const [loadError, setLoadError] = useState("");
  const [peopleNote, setPeopleNote] = useState("");
  const [mailNote, setMailNote] = useState<{ text: string; bad: boolean }>({ text: "", bad: false });
  const formRef = useRef<HTMLFormElement>(null);
  const statusRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    try {
      const [settings, list] = await Promise.all([api.getSignInSettings(), api.signInPeople()]);
      setView(settings);
      setPeople(list.people);
      setLoadError("");
    } catch (error) {
      setLoadError(refusalFrom(errorBody(error), "Sign-in settings are for owners and admins.").message);
    }
  }, []);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  const loaded = Boolean(view);
  // The sign-in rules are the whole server's: a workspace admin who is not one of its administrators reads them only.
  const readOnly = view?.mayChange === false;
  useEffect(() => {
    const form = formRef.current;
    if (!form || !loaded || readOnly) return;
    const saver = autosave(
      form,
      async (f) => {
        const data = new FormData(f);
        try {
          setView(
            await api.saveSignInSettings({
              passwordReset: data.get("passwordReset"),
              twoStepRequired: data.get("twoStepRequired") === "on",
              passwordRule: {
                minLength: data.get("minLength"),
                classes: data.get("classes"),
                history: data.get("history"),
                maxAgeDays: data.get("maxAgeDays"),
              },
              sessionIdleMinutes: String(data.get("sessionIdleMinutes") ?? "").trim() || null,
              banner: data.get("banner") ?? "",
            }),
          );
        } catch (error) {
          throw new Error(refusalFrom(errorBody(error)).message);
        }
      },
      { status: statusRef.current },
    );
    return () => saver.stop();
  }, [loaded, readOnly]);

  async function testEmail() {
    setMailNote({ text: "Sending…", bad: false });
    try {
      const result = await api.sendTestEmail();
      setView(result);
      setMailNote({ text: result.message, bad: false });
    } catch (error) {
      setMailNote({ text: refusalFrom(errorBody(error)).message, bad: true });
    }
  }

  async function resetTwoStep(person: SignInPerson) {
    if (!(await askConfirm(`Reset two-step sign-in for ${person.email}? They set it up again at their next sign-in.`))) return;
    try {
      setPeople((await api.resetPersonTwoStep(person.id)).people);
      setPeopleNote(`Two-step sign-in was reset for ${person.email}.`);
    } catch (error) {
      setPeopleNote(refusalFrom(errorBody(error)).message);
    }
  }

  async function resetSsoLink(person: SignInPerson) {
    if (!(await askConfirm(`Reset the single sign-on link of ${person.email}? Their next single sign-on links them again by their email address.`))) return;
    try {
      setPeople((await api.resetPersonSsoLink(person.id)).people);
      setPeopleNote(`The single sign-on link of ${person.email} was reset.`);
    } catch (error) {
      setPeopleNote(refusalFrom(errorBody(error)).message);
    }
  }

  const ready = view?.passwordResetReady;
  return (
    <AppShell>
      <div className="ftr" data-ui="settings-signin">
        <div className="head compact">
          <div className="ht">
            <h1>Sign-in</h1>
            <span className="crumbs">how people sign in to Hawk AI · for the whole installation</span>
          </div>
        </div>
        {readOnly ? <ServerSettingNote readOnly /> : <div className="saved-banner">{SAVES_AS_YOU_TYPE}</div>}
        {loadError ? <div className="callout warn">{loadError}</div> : null}
        {!view && !loadError ? <p className="muted small">Loading…</p> : null}
        {view ? (
          <>
            <JoinSettingsPanel />
            <form className="form" ref={formRef} autoComplete="off">
              <fieldset className="ro-fieldset" disabled={readOnly} data-ui="signin-rules">
              <div className="grid g2">
                <div className="panel">
                  <h2>Forgotten passwords</h2>
                  <p className="muted small">
                    &quot;Forgot your password?&quot; sends a one-time link to the account&apos;s own email. It works once, for 30 minutes, signs the account out everywhere when used, and is followed by an email saying the password was changed. The answer never says whether an address has an account.
                  </p>
                  <label className="f">
                    Who may reset a forgotten password by email
                    <select name="passwordReset" defaultValue={view.passwordReset}>
                      {RESET_POLICY_OPTIONS.map(([value, label]) => (
                        <option key={value} value={value}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </label>
                  {ready?.ready ? (
                    <div className="callout mt">&quot;Forgot your password?&quot; is working.</div>
                  ) : (
                    <div className="callout warn mt">Not available yet: {ready?.missing.join(" ")}</div>
                  )}
                  <p className="small muted mt">
                    An owner or admin who may not reset by email is given a temporary password on the server with <code>python -m app.cli.reset_admin</code>.
                  </p>
                </div>
                <div className="panel">
                  <h2>How people sign in</h2>
                  <dl className="kv">
                    <dt>Passwords</dt>
                    <dd>{view.passwordRule ? `${view.passwordRule.text.charAt(0).toUpperCase()}${view.passwordRule.text.slice(1)}` : "At least 12 characters"}; locked 15 minutes after 5 wrong ones.</dd>
                    <dt>Two-step sign-in</dt>
                    <dd>{view.twoStepRequired ? "Required for everyone who signs in with a password" : "Each person chooses (Settings → Two-step sign-in)"}</dd>
                    <dt>Single sign-on</dt>
                    <dd>
                      {view.sso.enabled ? `On (${view.sso.providers.map((p) => `"${p.label}"`).join(", ") || "no provider"})` : "Off"}
                      {view.sso.enabled && view.sso.passwordAdminsOnly ? "; passwords for Admins only" : ""}
                    </dd>
                    <dt>Idle sign-out</dt>
                    <dd>{view.sessionIdleMinutes < 60 ? `After ${view.sessionIdleMinutes} minutes.` : `After ${idleHours(view.sessionIdleMinutes)} hours.`}</dd>
                    <dt>From one address</dt>
                    <dd>At most 30 sign-in attempts in 10 minutes.</dd>
                  </dl>
                  <Link className="btn mt" href="/settings/sso">
                    Single sign-on settings
                  </Link>
                </div>
                <div className="panel wide-panel" data-ui="signin-password-rule">
                  <h2>Password rule, idle sign-out and notice</h2>
                  <p className="muted small">
                    What Dubai&apos;s Information Security Regulation (DESC ISR), the UAE IA Standard and most security policies ask of passwords and sessions; Settings → Compliance applies the recommended baseline in one step (<a href="https://docs.cyquake.com/t/compliance" target="_blank" rel="noopener noreferrer">Knowledge Center → Compliance</a>). A new rule applies to the next password someone chooses; a password older than the days allowed is changed at the next sign-in. Single sign-on accounts follow the identity provider&apos;s rules.
                  </p>
                  <div className="grid g2">
                    <label className="f">
                      Shortest password (8 to 64 characters)
                      <input name="minLength" inputMode="numeric" defaultValue={view.passwordRule?.minLength ?? 12} />
                    </label>
                    <label className="f">
                      Kinds of character to mix (lower case, upper case, digits, symbols)
                      <select name="classes" defaultValue={String(view.passwordRule?.classes ?? 0)}>
                        <option value="0">Any</option>
                        <option value="2">At least 2 of the 4</option>
                        <option value="3">At least 3 of the 4</option>
                        <option value="4">All 4</option>
                      </select>
                    </label>
                    <label className="f">
                      Earlier passwords that may not come back (0 to 24)
                      <input name="history" inputMode="numeric" defaultValue={view.passwordRule?.history ?? 0} />
                    </label>
                    <label className="f">
                      Days a password lasts (0: no limit; at most 365)
                      <input name="maxAgeDays" inputMode="numeric" defaultValue={view.passwordRule?.maxAgeDays ?? 0} />
                    </label>
                    <label className="f">
                      Sign out after this many minutes without activity (5 to 1440; empty: SESSION_IDLE_MINUTES, now {view.sessionIdleDefault ?? view.sessionIdleMinutes})
                      <input name="sessionIdleMinutes" inputMode="numeric" defaultValue={view.sessionIdleSet ?? ""} placeholder={String(view.sessionIdleDefault ?? "")} />
                    </label>
                  </div>
                  <label className="f mt">
                    Notice on the sign-in page (authorised use only, monitoring; at most 2,000 characters)
                    <textarea name="banner" rows={3} maxLength={2000} defaultValue={view.banner ?? ""} placeholder="This system is for authorised use only. Activity is monitored and recorded." />
                  </label>
                </div>
                <div className="panel wide-panel">
                  <h2>Two-step sign-in</h2>
                  <p className="muted small">
                    After the password, a six-digit code from an authenticator app on the person&apos;s phone. Each person turns it on for themselves under Settings → Two-step sign-in. It covers signing in with a password; single sign-on is not asked for a code. For the whole installation.
                  </p>
                  <label className="check">
                    <input type="checkbox" name="twoStepRequired" defaultChecked={view.twoStepRequired} />
                    <span>
                      <b>Require two-step sign-in for everyone who signs in with a password</b>
                      <small>
                        Off: each person chooses. On: a person without it sets it up at their next password sign-in, before they get in, and nobody can turn their own off. People who are signed in now carry on until they sign in again.
                      </small>
                    </span>
                  </label>
                  <p className="small muted mt">
                    Someone lost their phone and their recovery codes? Below, <b>Reset two-step</b> takes it off for them, and they set it up again. For the only owner or admin, start the API once with <code>RESET_TWO_STEP</code> set to their email address, or run <code>python -m app.cli.reset_admin</code>.
                  </p>
                </div>
              </div>
              </fieldset>
            </form>
            {readOnly ? null : (
              <div className="saved-foot" ref={statusRef}>
                All changes are saved.
              </div>
            )}
            <div className="grid g2 mt">
              <div className="panel">
                <h2>
                  Email for reset links <small>Settings → Email (SMTP)</small>
                  {view.email.tested ? (
                    <span className="chip ok">
                      <i />
                      Tested
                    </span>
                  ) : (
                    <span className="chip warn">
                      <i />
                      Not tested
                    </span>
                  )}
                </h2>
                <dl className="kv">
                  <dt>Email server</dt>
                  <dd className="mono">{view.email.host ? `${view.email.host}:${view.email.port}` : "Not set (SMTP_HOST)"}</dd>
                  <dt>From</dt>
                  <dd className="mono">{view.email.from || "Not set (SMTP_FROM)"}</dd>
                  <dt>Server address</dt>
                  <dd className="mono">{view.serverAddress || "No https address (PUBLIC_URL / WEB_ORIGIN)"}</dd>
                </dl>
                <div className="flex mt">
                  {readOnly ? null : (
                    <button type="button" onClick={testEmail} disabled={!view.email.configured}>
                      Send a test email to me
                    </button>
                  )}
                  <span role="status" aria-live="polite" className={`small ${mailNote.bad ? "err" : "muted"}`}>
                    {mailNote.text}
                  </span>
                </div>
                <p className="small muted mt">Reset links are sent only once a test email has arrived with exactly these settings; changing any of them asks for a new test.</p>
              </div>
              <div className="panel">
                <h2>
                  People <small>in this workspace</small>
                </h2>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Person</th>
                      <th>Role</th>
                      <th>Two-step</th>
                      <th>Single sign-on</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {people.map((person) => (
                      <tr key={person.id}>
                        <td>
                          {person.email}
                          {person.locked ? (
                            <span className="chip bad" style={{ marginLeft: 8 }}>
                              <i />
                              Locked
                            </span>
                          ) : null}
                        </td>
                        <td>{person.role}</td>
                        <td>{person.twoStep ? "On" : "Off"}</td>
                        <td>{person.ssoLinked ? "Linked" : "—"}</td>
                        <td>
                          <div className="flex">
                            {person.twoStep && !person.you ? (
                              <button type="button" className="sm" onClick={() => resetTwoStep(person)}>
                                Reset two-step
                              </button>
                            ) : null}
                            {person.ssoLinked ? (
                              <button type="button" className="sm ghost" onClick={() => resetSsoLink(person)}>
                                Reset single sign-on link
                              </button>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {peopleNote ? <p className="small muted mt">{peopleNote}</p> : null}
              </div>
            </div>
          </>
        ) : null}
      </div>
    </AppShell>
  );
}
