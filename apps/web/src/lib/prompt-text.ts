/** Settings → Prompt text (apps/api/app/api/routers/settings_console.py, /settings/prompt-text). */
export type PromptTextView = {
  keepPromptText: boolean;
  retentionDays: number;
  defaultRetentionDays: number;
  counts: { total: number; withText: number; hashOnly: number; redacted: number };
  oldestTextAt: string | null;
  purged?: number;
};

/** What is kept, in a sentence, for the page's heading. */
export function keptSummary(view: Pick<PromptTextView, "keepPromptText" | "retentionDays">): string {
  if (!view.keepPromptText) return "No prompt text is kept: a prompt keeps its redacted form (secrets, keys, emails, phone and card numbers masked) with its fingerprint (SHA-256) and length; a very sensitive one, its fingerprint and length only.";
  const days = view.retentionDays === 1 ? "1 day" : `${view.retentionDays} days`;
  return `The full text of prompts with no finding is kept for ${days}, encrypted, for audited investigations; prompts with personal data keep their redacted form.`;
}

/** The days typed, if they are a whole number from 1 to 3650; otherwise null. */
export function parseRetentionDays(text: string): number | null {
  const trimmed = String(text ?? "").trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const days = Number(trimmed);
  return days >= 1 && days <= 3650 ? days : null;
}
