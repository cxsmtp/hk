"use client";

import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  GENERIC_ORGANISATION,
  MAX_NOTICE_CHARS,
  ORGANISATION_PLACEHOLDER,
  previewNotice,
  type AiUseNoticeSettings,
} from "@/lib/ai-use-notice";

type FormState = { enabled: boolean; text: string; includeOrganisationName: boolean };

function formFrom(settings: AiUseNoticeSettings): FormState {
  return { enabled: settings.enabled, text: settings.text, includeOrganisationName: settings.include_organisation_name };
}

/**
 * Policies: the organisational AI use notice. Off until an administrator turns it on. The managed browser extension
 * appends it to each prompt on the supported AI chat sites; the gateway gives it to calling apps as the system message
 * (and puts it first in the system prompt of the chat calls it makes). Changes are audit-logged.
 */
export function AiUseNoticePanel() {
  const [settings, setSettings] = useState<AiUseNoticeSettings | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    let cancelled = false;
    api.getAiUseNotice()
      .then((value) => {
        if (cancelled) return;
        setSettings(value);
        setForm(formFrom(value));
        setLoadError("");
      })
      .catch((error) => {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : "Could not load the AI use notice");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const preview = useMemo(
    () => (settings && form ? previewNotice(form.text, settings.organisation_name, form.includeOrganisationName, settings.default_text) : ""),
    [settings, form],
  );
  const dirty = Boolean(
    settings && form
      && (form.enabled !== settings.enabled
        || form.includeOrganisationName !== settings.include_organisation_name
        || form.text.trim() !== settings.text.trim()),
  );

  async function save(next: FormState) {
    setSaving(true);
    try {
      const saved = await api.saveAiUseNotice({
        enabled: next.enabled,
        text: next.text,
        include_organisation_name: next.includeOrganisationName,
      });
      setSettings(saved);
      setForm(formFrom(saved));
      toast.success(saved.enabled
        ? "AI use notice is on. Browsers pick it up at their next policy sync."
        : "AI use notice saved (off).");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not save the AI use notice");
    } finally {
      setSaving(false);
    }
  }

  if (loadError && !settings) {
    return (
      <PageSection title="AI use notice" description="An organisational notice added to every AI prompt.">
        <p className="text-sm text-red-300">{loadError}</p>
      </PageSection>
    );
  }
  if (!settings || !form) {
    return (
      <PageSection title="AI use notice" description="An organisational notice added to every AI prompt.">
        <p className="text-sm text-slate-400">Loading…</p>
      </PageSection>
    );
  }

  return (
    <PageSection
      title="AI use notice"
      description="A short statement of your AI acceptable-use rules, added to every conversation: the managed browser extension appends it to each prompt on ChatGPT, Claude, Gemini, Copilot, Perplexity and the other supported AI chat sites, and the gateway gives it to calling apps as the system message."
    >
      <span id="ai-use-notice" className="sr-only">AI use notice</span>
      <div className="grid gap-4">
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3 ${settings.enabled ? "border-emerald-500/30 bg-emerald-500/[0.06]" : "border-amber-500/40 bg-amber-500/[0.08]"}`}
        >
          <div className="flex items-center gap-2 text-sm">
            {settings.enabled
              ? <Badge className="border-emerald-500/40 bg-emerald-500/10 text-emerald-200">On</Badge>
              : <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-200">Off</Badge>}
            <span className="text-slate-300">
              {settings.enabled
                ? "Prompts on the supported AI sites and gateway calls carry the notice."
                : "The notice is off: no prompt carries it. Turn it on to add it to every AI prompt."}
            </span>
          </div>
          {!settings.enabled ? (
            <Button size="sm" disabled={saving} onClick={() => void save({ ...form, enabled: true })}>
              Turn on the AI use notice
            </Button>
          ) : null}
        </div>

        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            checked={form.enabled}
            onChange={(event) => setForm({ ...form, enabled: event.target.checked })}
          />
          Add the AI use notice to every AI prompt
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            checked={form.includeOrganisationName}
            onChange={(event) => setForm({ ...form, includeOrganisationName: event.target.checked })}
          />
          Include the organisation&apos;s name
          <span className="text-xs text-slate-500">
            ({settings.organisation_name
              ? `"${settings.organisation_name}", from Settings > Branding`
              : `no name set in Settings > Branding: "${GENERIC_ORGANISATION}" is used`}; otherwise &quot;{GENERIC_ORGANISATION}&quot;)
          </span>
        </label>
        <label className="grid gap-1 text-sm text-slate-300">
          Notice text
          <textarea
            aria-label="AI use notice text"
            value={form.text}
            rows={12}
            maxLength={MAX_NOTICE_CHARS}
            onChange={(event) => setForm({ ...form, text: event.target.value })}
            className="w-full resize-y rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 font-mono text-xs leading-5 text-slate-100"
          />
          <span className="text-xs text-slate-500">
            {ORGANISATION_PLACEHOLDER} is replaced by the organisation&apos;s name. {form.text.length} / {MAX_NOTICE_CHARS} characters.
          </span>
        </label>
        <details className="rounded-lg border border-white/[0.07] bg-black/20 p-3 text-xs text-slate-400">
          <summary className="cursor-pointer font-medium text-slate-300">Preview: what the AI app receives</summary>
          <pre className="mt-2 whitespace-pre-wrap font-mono text-[11px] leading-5 text-slate-300">{preview}</pre>
        </details>
        <p className="text-xs text-slate-500">
          The notice is added once per message, after a blank line. If a site&apos;s editor does not accept it, the prompt is
          still sent and the miss is recorded. Changes are recorded in the audit log.
          {settings.updated_at ? ` Last changed ${new Date(settings.updated_at).toLocaleString()}${settings.updated_by_email ? ` by ${settings.updated_by_email}` : ""}.` : ""}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button disabled={saving || !dirty} onClick={() => void save(form)}>
            {saving ? "Saving…" : "Save AI use notice"}
          </Button>
          <Button
            variant="outline"
            disabled={saving || form.text.trim() === settings.default_text.trim()}
            onClick={() => setForm({ ...form, text: settings.default_text })}
          >
            Restore the default text
          </Button>
        </div>
      </div>
    </PageSection>
  );
}
