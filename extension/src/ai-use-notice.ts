// The organisational AI use notice: when the tenant turns it on (Policies page), it is appended to each prompt at send
// time on the supported AI chat sites, once, after a blank line. The text comes from the policy sync with the
// organisation's name already in it (apps/api/app/services/ai_use_notice_service.py).
//
// The send is never held back for the notice: when the site's editor refuses the change, the prompt goes as typed and
// the miss is recorded. The notice is taken out of the text the guards check (a resend after a failed submit still
// holds it), so it never reads as the person's own request.

import { rewritePromptField, type FieldRewriteOutcome } from "./redaction";
import { normalizeAiUseNotice, SUPPORTED_AI_DOMAINS, type ExtensionPolicy } from "./policy-sync";
import { isCatalogueAiHost } from "./catalogue/site-catalogue";

export type NoticeOutcome =
  | { status: "applied" }
  | { status: "already_present" }
  | { status: "not_applied"; reason: Exclude<FieldRewriteOutcome, { ok: true }>["reason"] | "empty_prompt" };

function hostMatches(domain: string, expected: string): boolean {
  const host = String(domain || "").replace(/^www\./, "").toLowerCase();
  const target = String(expected || "").replace(/^www\./, "").toLowerCase();
  return Boolean(target) && (host === target || host.endsWith(`.${target}`));
}

/** The notice to add on this site, or null (off, empty, or not one of the supported AI chat sites). */
export function aiUseNoticeFor(policy: Pick<ExtensionPolicy, "ai_use_notice"> | null | undefined, domain: string): string | null {
  const notice = normalizeAiUseNotice(policy?.ai_use_notice);
  if (!notice.enabled) return null;
  const aiSite = SUPPORTED_AI_DOMAINS.some((item) => hostMatches(domain, item)) || isCatalogueAiHost(domain);
  return aiSite ? notice.text : null;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** The notice as a pattern that ignores how the editor laid out its whitespace (paragraphs, wrapped lines). */
function noticePattern(notice: string): RegExp | null {
  const words = notice.split(/\s+/).filter(Boolean).map(escapeRegExp);
  return words.length ? new RegExp(`\\s*${words.join("\\s+")}\\s*`, "g") : null;
}

export function promptHasNotice(text: string, notice: string): boolean {
  const pattern = noticePattern(notice);
  return Boolean(pattern && pattern.test(String(text || "")));
}

/** The prompt without the notice (what the person wrote, for the guards to check). */
export function stripNotice(text: string, notice: string | null): string {
  const value = String(text || "");
  if (!notice) return value;
  const pattern = noticePattern(notice);
  return pattern ? value.replace(pattern, "\n\n").trim() : value;
}

/** The prompt with the notice after a blank line, unless it is already there. */
export function withNotice(text: string, notice: string): string {
  const value = String(text || "").replace(/\s+$/, "");
  if (promptHasNotice(value, notice)) return value;
  return value ? `${value}\n\n${notice}` : notice;
}

function readField(field: HTMLElement): string {
  if (field instanceof HTMLTextAreaElement || field instanceof HTMLInputElement) return String(field.value || "");
  return String(field.innerText ?? field.textContent ?? "");
}

/**
 * Append the notice to the composer before the prompt is sent. Never throws and never blocks: when the editor does not
 * take the change, the prompt is put back as it was (if it changed) and the reason is returned.
 */
export function applyNoticeToField(field: HTMLElement | null, notice: string): NoticeOutcome {
  if (!field || !field.isConnected) return { status: "not_applied", reason: "no_field" };
  const original = readField(field);
  if (!original.trim()) return { status: "not_applied", reason: "empty_prompt" };
  if (promptHasNotice(original, notice)) return { status: "already_present" };
  let outcome: FieldRewriteOutcome;
  try {
    outcome = rewritePromptField(field, withNotice(original, notice), []);
  } catch {
    outcome = { ok: false, reason: "editor_rejected_rewrite" };
  }
  if (outcome.ok) return { status: "applied" };
  try {
    if (readField(field).replace(/\s+/g, " ").trim() !== original.replace(/\s+/g, " ").trim()) {
      rewritePromptField(field, original, []);
    }
  } catch {
    // Leave the composer as the editor has it; the prompt is still sent.
  }
  return { status: "not_applied", reason: outcome.reason };
}
