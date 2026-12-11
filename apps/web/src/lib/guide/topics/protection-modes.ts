import type { GuideTopic } from "../types";

/**
 * app/services/platform_mode_service.py (the three modes, the old discovery / enforce mapping), app/services/
 * app_protection_service.py (per-app mode and accounts, policies from traffic), app/api/routers/protection_modes.py,
 * app/services/browser_extension_service.py and llm_gateway_service.py / gateway_service.py (what each mode does),
 * migration 0125_protection_modes, Settings → General, Shadow AI → AI app policies, AI tools → Create policy; the sites the
 * extension inspects: extension/src/catalogue/site-profiles.default.json (browser-extension-rollout#ai-sites).
 */
export const protectionModes: GuideTopic = {
  slug: "protection-modes",
  title: "Protection modes",
  summary: "Monitor, Mask or Block: what each mode does in the browser and the gateway, a mode per AI app, company accounts only, and policies created from traffic.",
  sections: [
    {
      id: "modes",
      title: "The three modes",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "One mode applies to the whole organisation; it is set on [Settings → General](/settings/general) and on the Overview. A new installation starts in **Monitor**.",
        },
        {
          kind: "table",
          head: ["Mode", "Browser extension", "Gateway", "Rules that say block"],
          rows: [
            ["Monitor", "Nothing is stopped, masked or warned, and file uploads are not blocked. Each prompt, upload and account is recorded with what the rules would have done.", "Every request goes through; the decision it would have had is recorded.", "Recorded only"],
            ["Mask", "Confidential data is replaced with placeholders and the prompt goes; data that can't be masked, and personal accounts, are shown as a warning the person can continue past. Prompt injection, jailbreaks, blocked topics and blocked keywords are still blocked. A file can't be masked, so a file upload a rule blocks is still blocked, and one that needs a justification still asks for it.", "Sensitive data is redacted. Prompt injection, jailbreaks, topic and policy blocks, answer checks and denied MCP tools are still blocked.", "Masked when the block is for sensitive data (a warning when it can't be masked); any other block stands; file uploads blocked"],
            ["Block", "Prompts, uploads and sites are stopped where a rule says block; redact rules mask; warn rules warn.", "Full enforcement.", "Blocked"],
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Mask only changes what happens to **sensitive data**. A rule that blocks for any other reason (prompt injection, a jailbreak, a blocked topic, an answer check, an agent or MCP tool that is not allowed) blocks in Mask exactly as in Block. Only Monitor lets those through, and records them.",
        },
        {
          kind: "note",
          tone: "info",
          text: "**Files are checked in full.** Text files are read by type or by name (.env, keys and certificates, YAML, JSON, SQL, code, notebooks, Terraform, configuration files, logs, CSV, Markdown and plain text), up to 20 MB each. ZIP archives, Word, Excel and PowerPoint (including the old .doc, .xls and .ppt), OpenDocument, RTF and PDF files are read too, and the text in images and scanned PDF pages by OCR ([Screenshots and scanned PDFs](/settings/guide/troubleshooting#text-in-images)). A file that can't be read in full (too large, encrypted, cut off, an archive with pictures or programs in it, or an image when OCR is unavailable or runs out of time) counts as content that could not be checked: in Mask and Block mode the person gives a business reason before it is uploaded, unless the server setting EXTENSION_UNKNOWN_CONTENT_ACTION is allow or block.",
        },
        {
          kind: "note",
          tone: "info",
          text: "In every mode, the sites you blocked, AI apps set to **Block entirely** and the emergency kill switch still block. Rules you already have keep their block, redact and warn decisions; the mode decides how much of them applies.",
        },
        {
          kind: "p",
          text: "Upgrading changes nothing you see in the browser: an organisation that was in discovery mode is now in **Monitor**, one that was in enforce mode is in **Block**, and redact rules mask as before. Older extensions and API clients that send or read `discovery` and `enforce` keep working: Block reads as enforce, Monitor and Mask as discovery.",
        },
      ],
    },
    {
      id: "per-app",
      title: "A mode and accounts per AI app",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "On **Shadow AI → AI app policies** each AI app has a row: ChatGPT, Claude, Gemini, Copilot, Microsoft 365 Copilot, Perplexity, Mistral, DeepSeek, Grok, Meta AI, and any app you gave a policy. For each one you choose:",
        },
        {
          kind: "note",
          tone: "info",
          text: "In the browser, an app's mode acts where the extension inspects the app's site: every app in this table is, with a profile of its own (DeepSeek, Mistral Le Chat and Meta AI since 0.3.39). The full list, and how to add an AI site of your own, is in [AI sites the extension inspects](/settings/guide/browser-extension-rollout#ai-sites). On a site the extension does not inspect, only the gateway and the blocked-sites list apply the mode.",
        },
        {
          kind: "list",
          items: [
            "**Mode**: the company-wide mode, or Monitor, Mask or Block for this app only (for example Block for DeepSeek while the rest is in Monitor).",
            "**Accounts**: **Company accounts only** (personal accounts are blocked in Block mode, warned in Mask, recorded in Monitor), **Any account**, or **Block entirely** (the app's sites are blocked in every mode).",
          ],
        },
        {
          kind: "p",
          text: "Company accounts only needs a corporate email domain or an approved workspace in the personal account policy below the table, and an app whose signed-in account can be read.",
        },
        {
          kind: "table",
          head: ["App", "How the account is known"],
          rows: [
            ["ChatGPT, Claude, Gemini, Copilot, Perplexity", "Read from the app's own session: the email domain, a salted hash and the plan type. Never the address, a token or a prompt."],
            ["Mistral, Grok", "Classified by site only: the account is not visible to the page."],
            ["DeepSeek, Meta AI", "Classified by site only, and always personal: they have no company accounts."],
          ],
        },
      ],
    },
    {
      id: "from-traffic",
      title: "Create a policy from traffic",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open **AI tools** (Discovery → Applications) or **Shadow AI → AI app policies**. The Users column counts different people, not events.",
            "Choose **Create policy** on an app. Hawk AI fills in a policy from what it saw, for example 14 personal Claude accounts on 9 machines: company accounts only and Block when corporate domains are set, Mask otherwise.",
            "Change the mode or accounts if you want, then **Create policy**. Browsers pick it up at their next policy sync, and the change is written to the audit log.",
          ],
        },
      ],
    },
  ],
};
