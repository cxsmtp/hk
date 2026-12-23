"use client";

import "@/styles/ftr.css";

import Link from "@/components/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { refusalFrom } from "@/lib/sign-in";
import { when, type GroupMapping, type ScimTokenRow, type WorkspaceSso } from "@/lib/sso";
import { askConfirm } from "@/components/confirm-dialog";

const message = (error: unknown, fallback = "Something went wrong.") => refusalFrom(errorBody(error), fallback).message;

/**
 * Settings → Provisioning (SCIM), for owners and admins (security.sso; apps/api/app/api/routers/sso.py and scim.py):
 * the SCIM 2.0 address and its tokens (each shown once, kept as a hash, revocable, with when it was last used), and the
 * identity provider's groups mapped to Hawk AI teams and roles, so that the policies scoped to a team apply to the
 * people the identity provider puts in it.
 */
export default function ProvisioningPage() {
  const [view, setView] = useState<WorkspaceSso | null>(null);
  const [loadError, setLoadError] = useState("");

  const load = useCallback(async () => {
    try {
      setView(await request<WorkspaceSso>("/sso/settings"));
      setLoadError("");
    } catch (error) {
      setLoadError(message(error, "Provisioning is for owners and admins."));
    }
  }, []);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  return (
    <AppShell>
      <div className="ftr" data-ui="settings-provisioning">
        <div className="head compact">
          <div className="ht">
            <h1>Provisioning (SCIM)</h1>
            <span className="crumbs">people and groups kept in step with your identity provider · owners and admins</span>
          </div>
        </div>
        {loadError ? <div className="callout warn">{loadError}</div> : null}
        {!view && !loadError ? <p className="muted small">Loading…</p> : null}
        {view ? (
          <>
            <Tokens view={view} reload={load} />
            <Mappings view={view} onChange={(mappings) => setView({ ...view, mappings })} />
          </>
        ) : null}
      </div>
    </AppShell>
  );
}

function Tokens({ view, reload }: { view: WorkspaceSso; reload: () => Promise<void> }) {
  const [name, setName] = useState("");
  const [shown, setShown] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const live = view.scim.tokens.filter((t) => t.active);

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const made = await request<{ token: string; row: ScimTokenRow }>("/sso/scim-tokens", { method: "POST", body: JSON.stringify({ name: name.trim() || "SCIM" }) });
      setShown(made.token);
      setName("");
      await reload();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (row: ScimTokenRow) => {
    if (!(await askConfirm(`Revoke "${row.name}"? The identity provider using it stops provisioning at once.`))) return;
    try {
      await request(`/sso/scim-tokens/${encodeURIComponent(row.id)}`, { method: "DELETE" });
      setError("");
      await reload();
    } catch (failure) {
      setError(message(failure));
    }
  };

  return (
    <div className="panel" data-ui="scim-tokens">
      <h2>
        SCIM 2.0 <small>{live.length} active token{live.length === 1 ? "" : "s"} · at most 10</small>
      </h2>
      <dl className="kv">
        <dt>Base URL (tenant URL)</dt>
        <dd className="mono">{view.scim.baseUrl}</dd>
        <dt>Authentication</dt>
        <dd>HTTP header, bearer token: a token made here</dd>
        <dt>Unique identifier</dt>
        <dd className="mono">userName (the work email)</dd>
      </dl>
      {shown ? (
        <div className="callout ok mt" role="status" data-ui="scim-token-shown">
          <b>Copy this token now: it is not shown again.</b>
          <div className="mono mt">{shown}</div>
          <div className="flex mt">
            <button type="button" className="sm" onClick={() => navigator.clipboard?.writeText(shown).catch(() => undefined)}>
              Copy
            </button>
            <button type="button" className="sm ghost" onClick={() => setShown("")}>
              Done
            </button>
          </div>
        </div>
      ) : null}
      <table className="tbl mt">
        <thead>
          <tr>
            <th>Name</th>
            <th>Token</th>
            <th>Made</th>
            <th>Last used</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {view.scim.tokens.map((row) => (
            <tr key={row.id}>
              <td>
                <b>{row.name}</b>
                {row.createdBy ? <div className="small muted">{row.createdBy}</div> : null}
              </td>
              <td className="mono small">{row.prefix}…</td>
              <td className="small">{when(row.createdAt)}</td>
              <td className="small">{when(row.lastUsedAt)}</td>
              <td>
                {row.active ? (
                  <button type="button" className="sm danger" onClick={() => revoke(row)}>
                    Revoke
                  </button>
                ) : (
                  <span className="small muted">revoked {when(row.revokedAt)}</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!view.scim.tokens.length ? <p className="muted small">No tokens yet.</p> : null}
      <form className="form mt" onSubmit={create}>
        <div className="flex">
          <label className="f">
            New token for
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="Okta, Entra ID, JumpCloud…" />
          </label>
          <button className="primary" type="submit" disabled={busy || live.length >= 10}>
            {busy ? "Making…" : "Make a token"}
          </button>
        </div>
        <div className="err">{error}</div>
      </form>
      <p className="muted small">
        Deactivating or deleting a person in the identity provider turns them off here and ends their console sessions and browser extension sign-ins; Hawk AI keeps their records. Setup for each identity provider is in the{" "}
        <a href="https://docs.cyquake.com/t/single-sign-on" target="_blank" rel="noopener noreferrer">Knowledge Center</a>.
      </p>
    </div>
  );
}

function Mappings({ view, onChange }: { view: WorkspaceSso; onChange: (mappings: GroupMapping[]) => void }) {
  const [group, setGroup] = useState("");
  const [teamId, setTeamId] = useState("");
  const [role, setRole] = useState("");
  const [priority, setPriority] = useState(100);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  const answer = (result: { mappings: GroupMapping[]; changedPeople: number }) => {
    onChange(result.mappings);
    setDone(result.changedPeople ? `${result.changedPeople} ${result.changedPeople === 1 ? "person" : "people"} changed.` : "Nobody's team or role changed.");
  };

  const add = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setDone("");
    try {
      answer(await request("/sso/group-mappings", { method: "POST", body: JSON.stringify({ group: group.trim(), teamId: teamId || null, role: role || null, priority }) }));
      setGroup("");
      setTeamId("");
      setRole("");
      setPriority(100);
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (mapping: GroupMapping) => {
    if (!(await askConfirm(`Remove the mapping for "${mapping.group}"? The team and role it gave are taken back.`))) return;
    setError("");
    setDone("");
    try {
      answer(await request(`/sso/group-mappings/${encodeURIComponent(mapping.id)}`, { method: "DELETE" }));
    } catch (failure) {
      setError(message(failure));
    }
  };

  const roleName = (id: string | null) => view.roles.find((r) => r.id === id)?.name ?? id ?? "";

  return (
    <div className="panel" data-ui="group-mappings">
      <h2>
        Identity provider groups <small>to Hawk AI teams and roles</small>
      </h2>
      <p className="muted small">
        A person in a mapped group (sent by SCIM, or in the SAML or OpenID Connect groups claim at sign-in) is put in its team, so the policies scoped to that team apply to them, and given its role. With several groups, the strongest role wins and the team of the lowest priority number. Leaving every mapped group takes the team and role back, unless someone changed them by hand. Owners are never changed.
      </p>
      <table className="tbl">
        <thead>
          <tr>
            <th>Group</th>
            <th>Team</th>
            <th>Role</th>
            <th>Priority</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {view.mappings.map((mapping) => (
            <tr key={mapping.id}>
              <td className="mono">{mapping.group}</td>
              <td>{mapping.team || <span className="muted">unchanged</span>}</td>
              <td>{mapping.role ? roleName(mapping.role) : <span className="muted">unchanged</span>}</td>
              <td className="small">{mapping.priority}</td>
              <td>
                <button type="button" className="sm danger" onClick={() => remove(mapping)}>
                  Remove
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!view.mappings.length ? <p className="muted small">No group is mapped yet.</p> : null}
      <form className="form mt" onSubmit={add}>
        <div className="row">
          <label className="f">
            Group <span className="muted">its name; for Entra ID claims, its object id</span>
            <input value={group} onChange={(e) => setGroup(e.target.value)} list="known-idp-groups" required maxLength={255} />
            <datalist id="known-idp-groups">
              {view.groups.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          </label>
          <label className="f">
            Team
            <select value={teamId} onChange={(e) => setTeamId(e.target.value)}>
              <option value="">Leave the team</option>
              {view.teams.map((team) => (
                <option key={team.id} value={team.id}>
                  {team.path || team.name}
                </option>
              ))}
            </select>
          </label>
          <label className="f">
            Role
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">Leave the role</option>
              {view.roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </label>
          <label className="f">
            Priority
            <input type="number" min={0} max={10000} value={priority} onChange={(e) => setPriority(Number(e.target.value) || 0)} />
          </label>
        </div>
        <div className="flex">
          <button className="primary" type="submit" disabled={busy || !group.trim() || !(teamId || role)}>
            {busy ? "Adding…" : "Add the mapping"}
          </button>
          <span className="small muted">{done}</span>
        </div>
        <div className="err">{error}</div>
      </form>
      <p className="muted small">
        In a policy, a team-scoped rule names the team as <span className="mono">team:&lt;name&gt;</span>, and an identity provider group directly as <span className="mono">idp:&lt;group&gt;</span>. Teams are made in{" "}
        <Link href="/settings/teams">Teams</Link>.
      </p>
    </div>
  );
}
