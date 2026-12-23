import type { GuideTopic } from "../types";

/**
 * Written for the people whose browsers Hawk AI protects, for an administrator to share. Every message quoted is the
 * extension's own: extension/src/ui/banner.ts (the not-active banner, Security warning, Action blocked, Justification
 * required, Monitoring mode), ui/account-banner.ts (personal accounts, "Hawk AI redacted sensitive data before
 * sending"), ui/interstitial.ts, ui/blocked-page-view.ts (a blocked site, a full licence, block until protected:
 * unprotected-block.ts and the managed option block_ai_sites_when_unprotected), content-script.ts (Monitor shows no
 * warning or justification; a file's justification that cannot be recorded keeps the file back), content-redaction.ts
 * (the 400-character preview with emails, long numbers and secrets masked), ai-use-notice.ts with
 * app/services/ai_use_notice_service.py (the AI use notice, off until an administrator turns it on), and the
 * protection-modes topic for what each mode does.
 */
export const forEmployees: GuideTopic = {
  slug: "for-employees",
  title: "For your employees",
  summary: "A plain-language page to share with the people whose browsers Hawk AI protects: what it does, what its messages mean, what is recorded, and what to do when something is stopped by mistake.",
  sections: [
    {
      id: "what-it-does",
      title: "What Hawk AI does in your browser",
      blocks: [
        {
          kind: "p",
          text: "Your company uses Hawk AI to let you use AI tools such as ChatGPT, Claude, Gemini and Copilot safely. A browser extension, installed by IT, checks what you send to AI sites (prompts, pastes and file uploads) before it leaves your browser, and applies your company's AI rules.",
        },
        {
          kind: "list",
          items: [
            "It runs on AI sites, and on Gmail, Outlook and Slack, where it checks only files and data pasted or dropped into a message. It does not run on any other website, and it does not look at the files on your computer.",
            "It checks for things that should not go to an AI tool: customer and personal data, card numbers, passwords and keys, confidential documents, and attempts to trick the AI.",
            "Files you upload to an AI site are read in full, including the text in screenshots and scanned PDFs.",
          ],
        },
      ],
    },
    {
      id: "modes",
      title: "What you may see",
      blocks: [
        {
          kind: "p",
          text: "Your company chooses how strict Hawk AI is, for all AI tools or for each one. What you see depends on that choice:",
        },
        {
          kind: "table",
          head: ["Your company's setting", "What happens when you send something sensitive"],
          rows: [
            ["**Monitor**", "Nothing is stopped and no warning is shown: what you send goes, and Hawk AI records what it would have done."],
            ["**Mask**", "Sensitive values are replaced with placeholders before the prompt is sent. You see \"Hawk AI redacted sensitive data before sending\", with the kinds of data replaced; the original values were not sent. A file can't be masked, so a file a rule stops is still stopped."],
            ["**Block**", "What a rule says to block is stopped. Some rules warn instead, or ask for a reason before letting it go."],
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Some things are stopped in every setting: sites your company has blocked, and AI tools it has closed completely.",
        },
      ],
    },
    {
      id: "messages",
      title: "The messages, and what to do",
      blocks: [
        {
          kind: "table",
          head: ["Message", "What it means", "What you can do"],
          rows: [
            ["**Security warning for** the site", "What you are about to send looks risky; the reasons are listed.", "**Cancel** and remove the data, or **Continue** if you are sure it is allowed."],
            ["**Action blocked for** the site", "A company rule stopped the prompt, paste or upload. The reason is shown.", "Change what you send. If you think it is a mistake, **Request review**: the request is recorded for your administrators."],
            ["**Justification required**", "Sensitive data is about to go to this site, and your company asks why.", "Give a short business reason and **Submit & Continue**, or **Cancel**. Your reason is recorded with the event. If it can't be recorded, a file is not uploaded: try again."],
            ["**Request blocked by enterprise policy**", "A full-page stop for this action, with the application and the reason.", "Ask your IT or security team if you need it for your work."],
            ["**This AI site is blocked**", "Your company does not allow this AI site. Approved AI tools you can use instead may be listed.", "Use an approved tool, or contact your IT or security team."],
            ["**You are using a personal** account", "Your company wants its own accounts used for this AI tool. When personal accounts are blocked, the message says so.", "Sign out, then sign in with your work account."],
            ["**Hawk AI protection is not active**", "The extension is not signed in, or could not load your company's rules, so what you send is not being checked.", "**Sign in** to the extension, or contact IT. Your company may keep AI sites closed until protection is active."],
            ["**Hawk AI licence is full**", "Your company's Hawk AI licence has no room for another person right now.", "Contact your administrator."],
            ["**Monitoring mode on** the site", "A check could not finish in time, so your prompt was let through and recorded.", "Nothing; if a prompt did not send, press Send again."],
          ],
        },
      ],
    },
    {
      id: "what-is-recorded",
      title: "What is recorded, and who sees it",
      blocks: [
        {
          kind: "list",
          items: [
            "For each prompt, paste or upload on an AI site: the site, the time, what Hawk AI decided and why, the kinds of data found (for example \"2 × credit card number\"), and a short preview of at most 400 characters with email addresses, long numbers and secrets masked.",
            "Your work email and your machine, so the activity can be tied to a person. For ChatGPT, Claude, Gemini, Copilot and Perplexity, whether the account you are signed in with is a company or a personal one: the email domain and the plan, never the address or your password.",
            "Everything stays on your company's own Hawk AI server. Nothing is sent to the maker of Hawk AI.",
            "Only the people your company gives access to the Hawk AI console can see it, usually IT and security. The changes they make there are written to an audit log whose entries cannot be changed or removed.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "Your company may also add a short AI use notice to each prompt you send on AI chat sites, reminding the AI tool of the company's rules. It is added when you press Send.",
        },
      ],
    },
    {
      id: "wrongly-blocked",
      title: "Something was stopped by mistake",
      blocks: [
        {
          kind: "steps",
          items: [
            "Press **Request review** on the message if it has one.",
            "Tell your IT or security team the site, the time and what you were doing. Don't send them the sensitive data itself.",
            "They can see the event and its reason, and change the rule or approve the tool if it should be allowed.",
          ],
        },
      ],
    },
  ],
};
