import type { GuideTopic } from "../types";

/** Short answers to the questions asked most, each from the topic it links to (which has the whole answer). */
export const faq: GuideTopic = {
  slug: "faq",
  title: "Frequently asked questions",
  summary: "Short answers to the questions administrators ask most, each with a link to the full topic.",
  sections: [
    {
      id: "licence",
      title: "Licence",
      blocks: [
        {
          kind: "table",
          head: ["Question", "Answer"],
          rows: [
            ["Is there a free trial?", "No. There is no trial: nothing works until a licence is uploaded. For an evaluation, ask for a proof-of-value (POV) licence. [Licence](/settings/guide/licence#licence-required)"],
            ["Does checking the licence need the internet?", "No. The `.hawkai` file is checked on the server, offline, from its signature: nothing is sent anywhere. [Upload the licence](/settings/guide/licence#import)"],
            ["Who counts as a licensed user?", "A distinct person seen using AI through Hawk AI in the last 30 days. Administrators who only use the console are not counted. [Licensed users](/settings/guide/licence#licensed-users)"],
            ["What happens if we go over the number?", "Up to 10% more people are admitted for 7 days and administrators are told at once. After that, people beyond the number are refused until there is room. [Licensed users](/settings/guide/licence#licensed-users)"],
          ],
        },
      ],
    },
    {
      id: "data",
      title: "Data and privacy",
      blocks: [
        {
          kind: "table",
          head: ["Question", "Answer"],
          rows: [
            ["Where is our data kept?", "On your own Hawk AI server and wherever its backups go. Nothing is sent to the vendor. [Data location](/settings/guide/compliance#residency-and-encryption)"],
            ["Does Hawk AI keep people's prompts?", "It keeps what it decided and why, the kinds of data found, and a short preview with sensitive values masked. Alerts and SIEM events never carry the prompt itself. [What is recorded](/settings/guide/for-employees#what-is-recorded)"],
            ["How long are records kept?", "The audit log is never deleted. User activity is kept a year by default, never less than 180 days. [Retention](/settings/guide/compliance#retention)"],
            ["Are backups encrypted?", "Yes, on a new installation, with the server's backup key or your own passphrase. Save the key somewhere safe. [The backup key](/settings/guide/backups#backup-key)"],
          ],
        },
      ],
    },
    {
      id: "rollout",
      title: "Rollout and protection",
      blocks: [
        {
          kind: "table",
          head: ["Question", "Answer"],
          rows: [
            ["Will it block people on day one?", "No. A new installation starts in **Monitor**: apart from sites you block yourself nothing is stopped, and you see what the rules would have done before you choose Mask or Block. [Protection modes](/settings/guide/protection-modes#modes)"],
            ["How does the extension reach every machine?", "Silently, through your device management: Intune, Group Policy or Configuration Manager, Jamf or Kandji, or Google Admin, with an enrolment token. [Silent rollout](/settings/guide/browser-extension-rollout#how-it-works)"],
            ["Which AI sites are covered?", "ChatGPT, Claude, Gemini, Copilot, Perplexity, DeepSeek, Mistral, Grok, Meta AI and many more, and you can add your own. [AI sites](/settings/guide/browser-extension-rollout#ai-sites)"],
            ["What do our employees see?", "Depending on the mode, nothing, a masked prompt, a warning, a request for a reason, or a block, each with its reason. [For your employees](/settings/guide/for-employees#messages)"],
          ],
        },
      ],
    },
    {
      id: "running",
      title: "Running the server",
      blocks: [
        {
          kind: "table",
          head: ["Question", "Answer"],
          rows: [
            ["How large a server do we need?", "4 CPU cores and 16 GB of memory carry up to 200 people. [Sizing and capacity](/settings/guide/sizing#by-users)"],
            ["How do updates work, and can we go back?", "From Settings → Updates, by hand or automatically, on the latest or the stable channel; a version can be rolled back. [Updates](/settings/guide/updates#update-and-roll-back)"],
            ["We lost the administrator's password.", "Reset it on the server with one command. [Lost the administrator's password](/settings/guide/first-sign-in#lost-admin-password)"],
          ],
        },
      ],
    },
  ],
};
