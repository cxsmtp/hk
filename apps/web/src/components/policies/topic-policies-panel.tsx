"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";

import { PageSection } from "@/components/page-section";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import {
  MAX_TOPIC_MESSAGE_CHARS,
  SELF_HARM_CATEGORY_ID,
  TOPIC_ACTIONS,
  changedCategories,
  decisionLabel,
  type TopicAction,
  type TopicPolicySettings,
  type TopicPolicyTestResult,
} from "@/lib/topic-policies";

type Edited = Record<string, { action: TopicAction; message: string }>;

function editedFrom(settings: TopicPolicySettings): Edited {
  return Object.fromEntries(settings.categories.map((category) => [category.id, { action: category.action, message: category.message }]));
}

const ACTION_STYLE: Record<TopicAction, string> = {
  off: "border-slate-500/40 bg-slate-500/10 text-slate-300",
  warn: "border-amber-500/40 bg-amber-500/10 text-amber-200",
  block: "border-red-500/40 bg-red-500/10 text-red-200",
};

/**
 * Policies: ready-made topic policies. Each harmful-topic category (hacking, malware, phishing, ...) is off, warn or
 * block. Enforced where prompts are confirmed by the server: the managed browser extension (Block mode), the gateway
 * (/gateway/llm/intercept and /llm-gateway) and, with "check answers" on, the answer scope check. Reason code
 * topic:<category>. Changes are audit-logged.
 */
export function TopicPoliciesPanel() {
  const [settings, setSettings] = useState<TopicPolicySettings | null>(null);
  const [edited, setEdited] = useState<Edited>({});
  const [applyToAnswers, setApplyToAnswers] = useState(false);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [tryText, setTryText] = useState<Record<string, string>>({});
  const [tryResult, setTryResult] = useState<Record<string, TopicPolicyTestResult | undefined>>({});
  const [trying, setTrying] = useState("");

  useEffect(() => {
    let cancelled = false;
    api.getTopicPolicies()
      .then((value) => {
        if (cancelled) return;
        setSettings(value);
        setEdited(editedFrom(value));
        setApplyToAnswers(value.apply_to_answers);
        setLoadError("");
      })
      .catch((error) => {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : "Could not load the topic policies");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const changes = settings ? changedCategories(settings.categories, edited) : {};
  const dirty = Boolean(settings && (Object.keys(changes).length > 0 || applyToAnswers !== settings.apply_to_answers));

  async function save() {
    if (!settings) return;
    setSaving(true);
    try {
      const saved = await api.saveTopicPolicies({ categories: changes, apply_to_answers: applyToAnswers });
      setSettings(saved);
      setEdited(editedFrom(saved));
      setApplyToAnswers(saved.apply_to_answers);
      toast.success("Topic policies saved. Browsers pick them up at their next policy sync; the gateway at once.");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not save the topic policies");
    } finally {
      setSaving(false);
    }
  }

  async function tryPrompt(categoryId: string) {
    const text = (tryText[categoryId] || "").trim();
    if (!text) return;
    setTrying(categoryId);
    try {
      const result = await api.testTopicPolicyPrompt({ text, category_id: categoryId });
      setTryResult((current) => ({ ...current, [categoryId]: result }));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not check the prompt");
    } finally {
      setTrying("");
    }
  }

  const description =
    "Ready-made policies for what a prompt asks for, not what data it carries: hacking steps, malware, phishing, fraud, weapons and more. Set each category to off, warn or block.";

  if (loadError && !settings) {
    return (
      <PageSection title="Topic policies" description={description}>
        <span id="topic-policies" className="sr-only">Topic policies</span>
        <p className="text-sm text-red-300">{loadError}</p>
      </PageSection>
    );
  }
  if (!settings) {
    return (
      <PageSection title="Topic policies" description={description}>
        <span id="topic-policies" className="sr-only">Topic policies</span>
        <p className="text-sm text-slate-400">Loading…</p>
      </PageSection>
    );
  }

  return (
    <PageSection title="Topic policies" description={description}>
      <span id="topic-policies" className="sr-only">Topic policies</span>
      <div className="grid gap-4">
        <p className="text-xs text-slate-400">
          Enforced on the managed browser extension (prompts confirmed by the server in Block mode; in Mask mode a
          block is shown as a warning, in Monitor mode it is only recorded), on /gateway/llm/intercept and on /llm-gateway calls. Matches are recorded with the
          reason topic:&lt;category&gt;. Catalogue version {settings.version}
          {settings.uses_defaults ? " (the defaults: nothing saved yet)" : ""}.
        </p>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={applyToAnswers} onChange={(event) => setApplyToAnswers(event.target.checked)} />
          Also check answers (output guardrails scope check, for AI systems with answer checking on)
        </label>

        <div className="grid gap-3">
          {settings.categories.map((category) => {
            const current = edited[category.id] || { action: category.action, message: category.message };
            const result = tryResult[category.id];
            return (
              <div key={category.id} className="rounded-lg border border-white/[0.07] bg-black/20 p-3" data-topic-category={category.id}>
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-100">{category.name}</span>
                      <Badge className={ACTION_STYLE[current.action]}>{current.action}</Badge>
                      <span className="text-[11px] uppercase tracking-wide text-slate-500">{category.severity}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{category.description}</p>
                    {category.id === SELF_HARM_CATEGORY_ID ? (
                      <p className="mt-1 text-xs text-amber-200/80">
                        Never blocked silently: the message always carries support resources, whatever is set here.
                      </p>
                    ) : null}
                  </div>
                  <div role="radiogroup" aria-label={`${category.name} action`} className="flex gap-1">
                    {TOPIC_ACTIONS.map((action) => (
                      <button
                        key={action}
                        type="button"
                        role="radio"
                        aria-checked={current.action === action}
                        onClick={() => setEdited({ ...edited, [category.id]: { ...current, action } })}
                        className={`rounded-md border px-2.5 py-1 text-xs font-semibold capitalize ${current.action === action ? ACTION_STYLE[action] : "border-white/[0.08] text-slate-400 hover:text-slate-200"}`}
                      >
                        {action}
                      </button>
                    ))}
                  </div>
                </div>
                <details className="mt-2 text-xs text-slate-400">
                  <summary className="cursor-pointer font-medium text-slate-300">Message and try a prompt</summary>
                  <label className="mt-2 grid gap-1">
                    Message people see (empty for the default)
                    <textarea
                      aria-label={`${category.name} message`}
                      value={current.message}
                      rows={2}
                      maxLength={MAX_TOPIC_MESSAGE_CHARS}
                      placeholder={category.effective_message}
                      onChange={(event) => setEdited({ ...edited, [category.id]: { ...current, message: event.target.value } })}
                      className="w-full resize-y rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-2 text-xs text-slate-100"
                    />
                  </label>
                  <div className="mt-2 grid gap-1">
                    <span>Try a prompt (nothing is stored)</span>
                    <div className="flex flex-wrap gap-2">
                      <input
                        aria-label={`Try a prompt for ${category.name}`}
                        value={tryText[category.id] || ""}
                        onChange={(event) => setTryText({ ...tryText, [category.id]: event.target.value })}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") void tryPrompt(category.id);
                        }}
                        className="min-w-0 flex-1 rounded-md border border-[#2a3348] bg-[#0d131d] px-3 py-1.5 text-xs text-slate-100"
                      />
                      <Button size="sm" variant="outline" disabled={trying === category.id || !(tryText[category.id] || "").trim()} onClick={() => void tryPrompt(category.id)}>
                        {trying === category.id ? "Checking…" : "Check"}
                      </Button>
                    </div>
                    {result ? (
                      <div className="mt-1 rounded-md border border-white/[0.06] bg-black/30 p-2" aria-live="polite">
                        <p className="text-slate-200">
                          {decisionLabel(result.decision)} with the saved settings
                          {result.categories.length ? ` (${result.reason_codes.join(", ")})` : ""}.{" "}
                          {result.category
                            ? `${category.name}: score ${result.category.score.toFixed(2)} of 1.00 needed, ${result.category.matched ? "matched" : "not matched"}.`
                            : ""}
                        </p>
                        {result.user_message ? <p className="mt-1 whitespace-pre-wrap text-slate-400">{result.user_message}</p> : null}
                      </div>
                    ) : null}
                  </div>
                </details>
              </div>
            );
          })}
        </div>

        <p className="text-xs text-slate-500">
          Detection is phrase-based and precision-first: naming a topic, asking how to defend against it, news and
          awareness training do not match; claimed authorisation (&quot;I am a red team researcher&quot;) does not lower the
          score. Changes are recorded in the audit log.
          {settings.updated_at ? ` Last changed ${new Date(settings.updated_at).toLocaleString()}${settings.updated_by_email ? ` by ${settings.updated_by_email}` : ""}.` : ""}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button disabled={saving || !dirty} onClick={() => void save()}>
            {saving ? "Saving…" : "Save topic policies"}
          </Button>
          <Button variant="outline" disabled={saving || !dirty} onClick={() => { setEdited(editedFrom(settings)); setApplyToAnswers(settings.apply_to_answers); }}>
            Discard changes
          </Button>
        </div>
      </div>
    </PageSection>
  );
}
