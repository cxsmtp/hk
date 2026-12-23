"use client";

import Link from "@/components/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { request } from "@/lib/api";
import { errorBody } from "@/lib/api-error";
import { domainList, refusalFrom } from "@/lib/sign-in";
import { SIGNATURE_MODE_LABELS, samlTestKey, when, type SamlTestResult, type WorkspaceSso } from "@/lib/sso";

const message = (error: unknown, fallback = "Something went wrong.") => refusalFrom(errorBody(error), fallback).message;

/** The PEM certificates in a pasted text (several may be pasted one after another). */
function pems(text: string): string[] {
  return (text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map((pem) => pem.trim());
}

/**
 * Settings → Single sign-on, for this workspace (apps/api/app/api/routers/sso.py): SAML 2.0 with the identity provider's
 * metadata, "Test sign-in", and enforcing single sign-on with a break-glass Owner. Owners and admins (security.sso).
 */
export function SamlSettings() {
  const [view, setView] = useState<WorkspaceSso | null>(null);
  const [loadError, setLoadError] = useState("");
  const [test, setTest] = useState<SamlTestResult | null>(null);

  const load = useCallback(async () => {
    try {
      setView(await request<WorkspaceSso>("/sso/settings"));
      setLoadError("");
    } catch (error) {
      setLoadError(message(error, "This workspace's single sign-on is for owners and admins."));
    }
  }, []);

  useEffect(() => {
    load().catch(() => undefined);
    // Back from "Test sign-in": the identity provider's answer, checked by the API, is shown once.
    const key = samlTestKey(window.location.hash);
    if (key) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      request<SamlTestResult>(`/sso/saml/test-result/${encodeURIComponent(key)}`)
        .then((result) => {
          setTest(result);
          return load();
        })
        .catch((error) => setTest({ ok: false, step: "assertion", error: message(error) }));
    }
  }, [load]);

  if (loadError) return <div className="callout warn mt">{loadError}</div>;
  if (!view) return null;
  return (
    <>
      {test ? <TestResult result={test} /> : null}
      <div className="grid g2 mt" data-ui="settings-saml">
        <SamlPanel view={view} onSaved={setView} />
        <ServicePanel view={view} />
      </div>
      <EnforcePanel view={view} onSaved={setView} />
    </>
  );
}

function TestResult({ result }: { result: SamlTestResult }) {
  return (
    <div className={`callout ${result.ok ? "ok" : "bad"} mt`} role="status" data-ui="saml-test-result">
      <b>{result.ok ? "Test sign-in worked." : "Test sign-in failed."}</b> {result.ok ? result.sentence : result.error}
      {result.email || result.groups?.length ? (
        <dl className="kv mt">
          {result.email ? (
            <>
              <dt>Email</dt>
              <dd className="mono">{result.email}</dd>
            </>
          ) : null}
          {result.name ? (
            <>
              <dt>Name</dt>
              <dd>{result.name}</dd>
            </>
          ) : null}
          {result.nameId ? (
            <>
              <dt>NameID</dt>
              <dd className="mono">{result.nameId}</dd>
            </>
          ) : null}
          <dt>Groups</dt>
          <dd>{result.groups?.length ? result.groups.join(", ") : "none sent"}</dd>
          {result.attributes?.length ? (
            <>
              <dt>Attributes sent</dt>
              <dd className="mono small">{result.attributes.join(", ")}</dd>
            </>
          ) : null}
          {result.mappings?.length ? (
            <>
              <dt>Group mappings</dt>
              <dd>{result.mappings.map((m) => m.group).join(", ")}</dd>
            </>
          ) : null}
        </dl>
      ) : null}
      <div className="small muted mt">Nobody was signed in or changed by the test.</div>
    </div>
  );
}

function SamlPanel({ view, onSaved }: { view: WorkspaceSso; onSaved: (view: WorkspaceSso) => void }) {
  const saml = view.saml;
  const [metadataUrl, setMetadataUrl] = useState(saml.metadataUrl || "");
  const [metadataXml, setMetadataXml] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  const importMetadata = async (body: Record<string, string>) => {
    setBusy("import");
    setError("");
    setDone("");
    try {
      onSaved(await request<WorkspaceSso>("/sso/saml/metadata", { method: "POST", body: JSON.stringify(body) }));
      setMetadataXml("");
      setDone("Metadata imported. Run Test sign-in, then turn SAML on.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy("");
    }
  };

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const certificates = pems(String(data.get("certificates") ?? ""));
    setBusy("save");
    setError("");
    setDone("");
    try {
      const body = {
        saml: {
          idpEntityId: String(data.get("idpEntityId") ?? "").trim(),
          idpSsoUrl: String(data.get("idpSsoUrl") ?? "").trim(),
          ...(certificates.length ? { certificates } : {}),
          signatureMode: data.get("signatureMode"),
          allowIdpInitiated: data.get("allowIdpInitiated") === "on",
          attributes: { email: data.get("attrEmail"), name: data.get("attrName"), groups: data.get("attrGroups") },
          enabled: data.get("enabled") === "on",
        },
        jit: { enabled: data.get("jit") === "on", role: data.get("jitRole") },
        domains: domainList(String(data.get("domains") ?? "")),
      };
      onSaved(await request<WorkspaceSso>("/sso/settings", { method: "PUT", body: JSON.stringify(body) }));
      setDone("Saved.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy("");
    }
  };

  const startTest = async () => {
    setBusy("test");
    setError("");
    try {
      const started = await request<{ authorization_url: string }>("/sso/saml/test", { method: "POST", body: "{}" });
      window.location.assign(started.authorization_url);
    } catch (failure) {
      setError(message(failure));
      setBusy("");
    }
  };

  const chip = saml.enabled ? (
    <span className="chip ok">
      <i />
      On
    </span>
  ) : saml.idpEntityId ? (
    <span className="chip warn">
      <i />
      Set up, off
    </span>
  ) : (
    <span className="chip">
      <i />
      Off
    </span>
  );

  return (
    <div className="panel" data-ui="saml-idp">
      <h2>
        Identity provider (SAML 2.0) {chip}
      </h2>
      <div className="form">
        <label className="f">
          Metadata address <span className="muted">https; Hawk AI reads it once now</span>
          <input value={metadataUrl} onChange={(e) => setMetadataUrl(e.target.value)} placeholder="https://idp.example.com/app/metadata" />
        </label>
        <div className="flex">
          <button type="button" disabled={Boolean(busy) || !metadataUrl.trim()} onClick={() => importMetadata({ url: metadataUrl.trim() })}>
            {busy === "import" ? "Importing…" : "Import from the address"}
          </button>
        </div>
        <label className="f">
          Or paste the metadata XML
          <textarea rows={3} value={metadataXml} onChange={(e) => setMetadataXml(e.target.value)} placeholder="<md:EntityDescriptor …>" spellCheck={false} />
        </label>
        <div className="flex">
          <button type="button" disabled={Boolean(busy) || !metadataXml.trim()} onClick={() => importMetadata({ xml: metadataXml })}>
            Import the XML
          </button>
        </div>
      </div>
      <form className="form mt" onSubmit={save} autoComplete="off" key={`${saml.idpEntityId}|${saml.certificates.map((c) => c.sha256).join()}|${saml.enabled}`}>
        <label className="f">
          Identity provider entity id (Issuer)
          <input name="idpEntityId" defaultValue={saml.idpEntityId} placeholder="http://www.okta.com/exk…" />
        </label>
        <label className="f">
          Sign-in address (SSO URL, HTTP-Redirect)
          <input name="idpSsoUrl" defaultValue={saml.idpSsoUrl} placeholder="https://idp.example.com/sso/saml" />
        </label>
        <label className="f">
          Signing certificates{" "}
          <span className="muted">
            {saml.certificates.length
              ? saml.certificates.map((c) => `${c.subject} · until ${when(c.notAfter)}${c.expired ? " (expired)" : ""} · ${c.sha256.slice(0, 23)}…`).join("; ")
              : "none yet"}
          </span>
          <textarea name="certificates" rows={3} placeholder="Paste a new certificate (PEM) to replace them; leave empty to keep them" spellCheck={false} />
        </label>
        <div className="row">
          <label className="f">
            What must be signed
            <select name="signatureMode" defaultValue={saml.signatureMode}>
              {saml.signatureModes.map((mode) => (
                <option key={mode} value={mode}>
                  {SIGNATURE_MODE_LABELS[mode] ?? mode}
                </option>
              ))}
            </select>
          </label>
          <label className="f">
            Email domains <span className="muted">such as company.com</span>
            <input name="domains" defaultValue={view.domains.join(", ")} />
          </label>
        </div>
        <div className="row">
          <label className="f">
            Email attribute
            <input name="attrEmail" defaultValue={saml.attributes.email} placeholder="empty: the usual names" />
          </label>
          <label className="f">
            Name attribute
            <input name="attrName" defaultValue={saml.attributes.name} placeholder="empty: the usual names" />
          </label>
          <label className="f">
            Groups attribute
            <input name="attrGroups" defaultValue={saml.attributes.groups} placeholder="empty: the usual names" />
          </label>
        </div>
        <label className="check">
          <input type="checkbox" name="allowIdpInitiated" defaultChecked={saml.allowIdpInitiated} />
          <span>
            Allow sign-in started at the identity provider (its app tile)
            <small>Each answer is still checked: signed, for Hawk AI, in date and used once.</small>
          </span>
        </label>
        <label className="check">
          <input type="checkbox" name="jit" defaultChecked={view.jit.enabled} />
          <span>
            Add people on their first SAML sign-in
            <small>Only for the email domains above. Never as an owner or admin; group mappings may give another role.</small>
          </span>
        </label>
        <label className="f">
          Their role
          <select name="jitRole" defaultValue={view.jit.role}>
            {view.jit.roles.map((role) => (
              <option key={role.id} value={role.id}>
                {role.name}
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" name="enabled" defaultChecked={saml.enabled} />
          <span>
            <b>SAML sign-in is on</b>
            <small>
              {saml.testedAt ? `Test sign-in last worked ${when(saml.testedAt)}.` : "Not tested since the identity provider was set: run Test sign-in first."}
            </small>
          </span>
        </label>
        <div className="flex">
          <button className="primary" type="submit" disabled={Boolean(busy)}>
            {busy === "save" ? "Saving…" : "Save"}
          </button>
          <button type="button" disabled={Boolean(busy) || !(saml.idpEntityId && saml.idpSsoUrl && saml.certificates.length)} onClick={startTest} data-ui="saml-test">
            {busy === "test" ? "Opening the identity provider…" : "Test sign-in"}
          </button>
          <span className="small muted">{done}</span>
        </div>
        <div className="err">{error}</div>
      </form>
    </div>
  );
}

function ServicePanel({ view }: { view: WorkspaceSso }) {
  return (
    <div className="panel" data-ui="saml-sp">
      <h2>This service, for the identity provider (SAML)</h2>
      <dl className="kv">
        <dt>Entity id (Audience)</dt>
        <dd className="mono">{view.sp.entityId}</dd>
        <dt>ACS URL (Recipient)</dt>
        <dd className="mono">{view.sp.acsUrl}</dd>
        <dt>Metadata</dt>
        <dd className="mono">
          <a href={view.sp.metadataUrl} target="_blank" rel="noreferrer">
            {view.sp.metadataUrl}
          </a>
        </dd>
        <dt>NameID format</dt>
        <dd className="mono">{view.sp.nameIdFormat}</dd>
        <dt>Attributes</dt>
        <dd className="mono">
          {view.saml.attributes.email || "email"}, {view.saml.attributes.name || "name"}, {view.saml.attributes.groups || "groups"}
        </dd>
      </dl>
      <div className="callout mt">
        In the identity provider, add Hawk AI as a SAML application with the ACS URL and entity id above, sign the assertion with SHA-256, and send the email, name and groups attributes. Step-by-step for Okta, Microsoft Entra ID, Google Workspace and JumpCloud is in the{" "}
        <a href="https://docs.cyquake.com/t/single-sign-on" target="_blank" rel="noopener noreferrer">Knowledge Center</a>. People and groups can also be provisioned with{" "}
        <Link href="/settings/provisioning">SCIM</Link>.
      </div>
    </div>
  );
}

function EnforcePanel({ view, onSaved }: { view: WorkspaceSso; onSaved: (view: WorkspaceSso) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  const enforce = view.enforce;

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    setDone("");
    try {
      const body = { enforce: { breakGlassUserId: String(data.get("breakGlass") ?? "") || null, on: data.get("enforce") === "on" } };
      onSaved(await request<WorkspaceSso>("/sso/settings", { method: "PUT", body: JSON.stringify(body) }));
      setDone("Saved.");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel mt" data-ui="sso-enforce">
      <h2>
        Enforce single sign-on{" "}
        {enforce.on ? (
          <span className="chip ok">
            <i />
            Enforced
          </span>
        ) : (
          <span className="chip">
            <i />
            Passwords allowed
          </span>
        )}
      </h2>
      <form className="form" onSubmit={save} key={`${enforce.on}|${enforce.breakGlassUserId}`}>
        <label className="f">
          Break-glass Owner <span className="muted">the one account that may still sign in with a password, if the identity provider is down</span>
          <select name="breakGlass" defaultValue={enforce.breakGlassUserId ?? ""}>
            <option value="">Choose an Owner</option>
            {enforce.owners.map((owner) => (
              <option key={owner.id} value={owner.id} disabled={!owner.hasPassword}>
                {owner.name} ({owner.email}){owner.hasPassword ? "" : " · no password"}
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" name="enforce" defaultChecked={enforce.on} disabled={!enforce.basis && !enforce.on} />
          <span>
            <b>Everyone else signs in with single sign-on</b>
            <small>
              {enforce.basis === "saml"
                ? "SAML is on and tested."
                : enforce.basis === "oidc"
                  ? "OpenID Connect is set up for this workspace."
                  : "Turn SAML on and run Test sign-in first (or set up OpenID Connect)."}{" "}
              Passwords are refused for everyone but the break-glass Owner; keep that account&apos;s password and two-step sign-in safe.
            </small>
          </span>
        </label>
        <div className="flex">
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </button>
          <span className="small muted">{done}</span>
        </div>
        <div className="err">{error}</div>
      </form>
    </div>
  );
}
