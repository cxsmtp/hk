const ACCOUNT_BANNER_ID = "ai-control-plane-account-banner";
const REDACTION_NOTICE_ID = "ai-control-plane-redaction-notice";

export function clearAccountBanner(): void {
  document.getElementById(ACCOUNT_BANNER_ID)?.remove();
}

export function clearRedactionNotice(): void {
  document.getElementById(REDACTION_NOTICE_ID)?.remove();
}

function hintNode(hint: string): HTMLElement {
  const value = String(hint || "").trim();
  if (/^https:\/\/[^\s]+$/i.test(value)) {
    const link = document.createElement("a");
    link.href = value;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = `Open the corporate account: ${value}`;
    link.style.color = "#1d4ed8";
    link.style.fontWeight = "600";
    return link;
  }
  const text = document.createElement("div");
  text.textContent = value || "Sign out, then sign in with your work account.";
  return text;
}

/**
 * A personal account is signed in. "warn": a dismissible banner. "block": a full-page overlay that stays (the input
 * guard also refuses prompts while it is up), naming the reason and where the corporate account is.
 */
export function showPersonalAccountBanner(input: {
  mode: "warn" | "block";
  appLabel: string;
  reason: string;
  corporateHint: string;
  onDismiss?: () => void;
}): void {
  clearAccountBanner();
  const block = input.mode === "block";
  const root = document.createElement("div");
  root.id = ACCOUNT_BANNER_ID;
  root.setAttribute("role", block ? "alertdialog" : "alert");
  root.setAttribute("data-hawk-account-mode", input.mode);
  root.style.zIndex = "2147483647";
  root.style.fontFamily = "system-ui, -apple-system, Segoe UI, Roboto, sans-serif";
  if (block) {
    root.style.position = "fixed";
    root.style.inset = "0";
    root.style.background = "rgba(15, 23, 42, 0.9)";
    root.style.display = "flex";
    root.style.alignItems = "center";
    root.style.justifyContent = "center";
  } else {
    root.style.position = "fixed";
    root.style.top = "16px";
    root.style.right = "16px";
    root.style.maxWidth = "460px";
  }

  const card = document.createElement("div");
  card.style.background = block ? "#ffffff" : "#fffbeb";
  card.style.border = block ? "none" : "1px solid #f59e0b";
  card.style.borderRadius = "12px";
  card.style.padding = block ? "20px" : "12px 14px";
  card.style.width = block ? "min(560px, calc(100% - 32px))" : "auto";
  card.style.boxShadow = "0 14px 30px rgba(15, 23, 42, 0.25)";
  card.style.color = "#0f172a";
  card.style.display = "flex";
  card.style.flexDirection = "column";
  card.style.gap = "8px";

  const title = document.createElement("div");
  title.style.fontWeight = "700";
  title.style.fontSize = block ? "20px" : "15px";
  title.textContent = block
    ? `Personal ${input.appLabel} accounts are blocked by company policy`
    : `You are using a personal ${input.appLabel} account`;

  const why = document.createElement("div");
  why.style.fontSize = "13px";
  why.textContent = `${input.reason} Company data must only go to the corporate ${input.appLabel} account, where the company's retention, training and access controls apply.`;

  card.appendChild(title);
  card.appendChild(why);
  card.appendChild(hintNode(input.corporateHint));

  if (!block) {
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = "I understand";
    dismiss.style.alignSelf = "flex-start";
    dismiss.style.padding = "6px 12px";
    dismiss.style.borderRadius = "8px";
    dismiss.style.border = "1px solid #b45309";
    dismiss.style.background = "#b45309";
    dismiss.style.color = "#ffffff";
    dismiss.style.cursor = "pointer";
    dismiss.addEventListener("click", () => {
      clearAccountBanner();
      input.onDismiss?.();
    });
    card.appendChild(dismiss);
  }
  root.appendChild(card);
  document.documentElement.appendChild(root);
}

/** What was redacted before sending: categories and counts only, never the values. */
export function showRedactionNotice(input: { summary: string; placeholders: string[] }): void {
  clearRedactionNotice();
  const root = document.createElement("div");
  root.id = REDACTION_NOTICE_ID;
  root.setAttribute("role", "status");
  root.style.position = "fixed";
  root.style.right = "16px";
  root.style.bottom = "16px";
  root.style.zIndex = "2147483647";
  root.style.maxWidth = "440px";
  root.style.padding = "12px 14px";
  root.style.background = "#eff6ff";
  root.style.border = "1px solid #60a5fa";
  root.style.borderRadius = "12px";
  root.style.boxShadow = "0 14px 30px rgba(30, 64, 175, 0.2)";
  root.style.fontFamily = "system-ui, -apple-system, Segoe UI, Roboto, sans-serif";
  root.style.color = "#1e3a8a";
  root.style.fontSize = "13px";

  const title = document.createElement("div");
  title.style.fontWeight = "700";
  title.textContent = "Hawk AI redacted sensitive data before sending";
  const details = document.createElement("div");
  details.textContent = `Replaced ${input.summary} with placeholders (${input.placeholders.slice(0, 6).join(", ")}${input.placeholders.length > 6 ? ", ..." : ""}). The original values were not sent.`;
  root.appendChild(title);
  root.appendChild(details);
  document.documentElement.appendChild(root);
  window.setTimeout(() => {
    if (root.isConnected) root.remove();
  }, 12_000);
}
