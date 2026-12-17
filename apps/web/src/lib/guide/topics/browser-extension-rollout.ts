import type { GuideTopic } from "../types";

/**
 * app/services/extension_device_service.py, app/services/extension_rollout_scripts.py, app/api/routers/extension_devices.py,
 * extension/managed_schema.json, extension/src/device-enrollment.ts; Deployments → Silent rollout and Browser devices.
 * AI sites: extension/manifest.json, extension/src/catalogue/site-profiles.default.json, extension/src/dynamic-sites.ts,
 * apps/api/app/services/extension_ai_sites_service.py (Deployments → AI sites).
 */
export const browserExtensionRollout: GuideTopic = {
  slug: "browser-extension-rollout",
  title: "Silent rollout of the browser extension",
  summary:
    "Pushing the Hawk AI extension to Chrome, Edge and Brave with your device management tool, with no sign-in by the people who use it, checking each machine on Browser devices, and the AI sites it inspects.",
  sections: [
    {
      id: "how-it-works",
      title: "How a silent rollout works",
      blocks: [
        {
          kind: "steps",
          items: [
            "Your device management tool installs the extension by policy and gives it an **enrolment token**, the address of this server and the machine's details (hostname, serial number, asset tag, operating system and the person signed in to it).",
            "The first time the browser starts, the extension enrols by itself: it trades the token for a credential of its own, kept only on that browser. Nobody signs in.",
            "From then on it reports to this server when the browser starts, when the machine comes back online and every 15 minutes, so the machine appears on **Deployments → Browser devices**.",
            "The person is taken from the browser's profile email when there is one, else from the person signed in to the machine. People who installed the extension themselves still sign in with their email, as before.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "A machine's credential lets it fetch its policy and send its activity, nothing else. It lasts 30 days and the extension renews it before then; removing the machine on Browser devices stops it at once.",
        },
      ],
    },
    {
      id: "enrolment-token",
      title: "Make an enrolment token",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open **Deployments → Silent rollout** and make a token, with a name that says where it is used (for example the office or the tool).",
            "Copy it straight away: it is shown once. Hawk AI keeps only a fingerprint of it.",
            "Download the script for each operating system from the same page: they come with the token and this server's address filled in.",
          ],
        },
        {
          kind: "list",
          items: [
            "**Rotate** makes a new token and stops the old one; use it if a token was shared by mistake. Update the scripts in your tool afterwards.",
            "**Revoke** stops new machines from enrolling with that token. Machines already enrolled keep working; remove them one by one on Browser devices if you need to.",
            "Every token made, used, rotated or revoked is in the audit log, by its first characters only.",
          ],
        },
      ],
    },
    {
      id: "windows",
      title: "Windows: Intune, Group Policy or Configuration Manager",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "p",
          text: "The script `hawk-ai-extension-rollout.ps1` adds the extension to the force-install list of Chrome, Edge and Brave, and writes its settings, with the machine's serial number and asset tag, to the browsers' extension policy. It must run as the local system account (or as an administrator).",
        },
        {
          kind: "table",
          head: ["Tool", "How to run it"],
          rows: [
            ["Intune", "Devices → Scripts → add a Windows PowerShell script; run it in the system context, not as the signed-in user, and in 64-bit PowerShell."],
            ["Group Policy", "A computer startup script (Computer Configuration → Policies → Windows Settings → Scripts → Startup), on a PowerShell tab."],
            ["Configuration Manager", "A script or a package run with administrative rights, on the device collection you choose."],
          ],
        },
        { kind: "code", lines: ["powershell -ExecutionPolicy Bypass -File hawk-ai-extension-rollout.ps1"], caption: "To try it by hand on one machine, as administrator." },
      ],
    },
    {
      id: "macos",
      title: "macOS: Jamf or Kandji",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "p",
          text: "The script `hawk-ai-extension-rollout.sh` writes the force-install entry and the extension's settings to the managed preferences of Chrome, Edge and Brave, with the serial number read from the machine. It must run as root.",
        },
        {
          kind: "list",
          items: [
            "**Jamf Pro**: add the script under Settings → Scripts, then run it from a policy scoped to the computers, triggered at check-in, once per computer.",
            "**Kandji**: add a Custom Script library item with the script as its audit and enforcement script, and assign it to a blueprint.",
          ],
        },
        { kind: "code", lines: ["sudo sh hawk-ai-extension-rollout.sh"], caption: "To try it by hand on one Mac." },
      ],
    },
    {
      id: "linux",
      title: "Linux",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "p",
          text: "The script `hawk-ai-extension-rollout-linux.sh` writes a `hawk-ai.json` policy file into the managed policy folder of each browser installed, with the serial number from the machine's firmware. Run it as root with your configuration tool, or by hand:",
        },
        { kind: "code", lines: ["sudo sh hawk-ai-extension-rollout-linux.sh"] },
        {
          kind: "note",
          tone: "warn",
          text: "Chrome on Linux reads one force-install list: if another policy file in the same folder sets one too, merge the Hawk AI entry into it.",
        },
      ],
    },
    {
      id: "google-admin",
      title: "ChromeOS and Chrome managed by Google Admin",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "steps",
          items: [
            "In the Google Admin console, open Devices → Chrome → Apps & extensions → Users & browsers, and add the extension by its ID.",
            "Set it to **Force install**.",
            "Paste the policy JSON from Silent rollout into its policy box. Google Admin does not know each machine's serial number, so the person is taken from the browser's profile email.",
          ],
        },
      ],
    },
    {
      id: "ai-sites",
      title: "AI sites the extension inspects",
      blocks: [
        {
          kind: "p",
          text: "On these sites the extension has a profile of its own: it knows the prompt field, the send button, the file inputs and the attach or drop zones. A prompt sent with Enter or the send button, text or a file pasted into the prompt, a file dropped on the page and a file picked in the site's file input are all held and checked before the site gets them, and Monitor, Mask or Block applies.",
        },
        {
          kind: "table",
          head: ["AI site", "Where"],
          rows: [
            ["ChatGPT", "chatgpt.com, chat.openai.com, platform.openai.com"],
            ["Claude", "claude.ai, console.anthropic.com"],
            ["Gemini and NotebookLM", "gemini.google.com, notebooklm.google.com"],
            ["Google AI Studio", "aistudio.google.com"],
            ["Perplexity", "perplexity.ai, www.perplexity.ai"],
            ["Microsoft Copilot", "copilot.microsoft.com, www.bing.com/chat"],
            ["DeepSeek", "chat.deepseek.com"],
            ["Mistral Le Chat", "chat.mistral.ai, console.mistral.ai"],
            ["Meta AI", "meta.ai, www.meta.ai"],
            ["Character.AI", "character.ai and its subdomains"],
            ["HuggingChat", "huggingface.co/chat"],
            ["Qwen Chat", "chat.qwen.ai"],
            ["Kimi", "kimi.com, www.kimi.com, kimi.moonshot.cn"],
            ["Cursor (web)", "cursor.com/agents"],
            ["Phind", "phind.com, www.phind.com"],
            ["Pi", "pi.ai"],
            ["Groq", "chat.groq.com, console.groq.com/playground"],
            ["OpenRouter Chat", "openrouter.ai/chat"],
            ["Poe", "poe.com"],
            ["Grok", "grok.com"],
          ],
        },
        {
          kind: "list",
          items: [
            "**Generic profile**: Microsoft 365 Copilot (m365.cloud.microsoft, copilot.cloud.microsoft, m365copilot.com), You.com and x.ai are inspected the same way, with the generic profile, which finds a text box or editable prompt field, a send button, Enter, paste, drop and file inputs on most chat pages.",
            "**Email and chat**: on Gmail, Outlook and Slack the extension checks files and data pasted or dropped into a message, not AI prompts.",
            "Every other site: the extension does not run there. The gateway and the blocked-sites list still apply.",
          ],
        },
      ],
    },
    {
      id: "custom-ai-sites",
      title: "Add an AI site, or turn one off",
      who: "Owners and admins",
      blocks: [
        {
          kind: "steps",
          items: [
            "Open **Deployments → AI sites**. It lists every built-in site and the custom ones, with their status.",
            "Under **Add an AI site**, give a name and its host patterns, one per line: `chat.example.com`, `*.example.ai` or `example.com/assistant` for an app under one path. Add the selectors of its prompt field, send button and file inputs if you know them; left empty, the generic profile's are used.",
            "Browsers pick the site up at their next policy sync. **Turn off** on a built-in site sends the extension back to its generic profile there; on a custom site it stops inspecting it. Every change is in the audit log.",
          ],
        },
        {
          kind: "p",
          text: "A site added for **every workspace on this server** (owners and admins who also manage Settings) also goes into the public catalogue the extension reads before anyone signs in. Each workspace can still turn it off for itself.",
        },
        {
          kind: "note",
          tone: "info",
          text: "The built-in list ships with the server as a signed file: a copy changed on the server without a new signature is not used, and **Deployments → AI sites** says so. The extension checks every site it receives (host patterns, selectors) and keeps its own built-in copy if anything is wrong.",
        },
      ],
    },
    {
      id: "managed-hosts",
      title: "Custom AI sites on managed browsers",
      who: "Those who manage deployments",
      blocks: [
        {
          kind: "p",
          text: "The built-in sites are in the extension itself, so a force-installed extension runs on them with nothing more to do. A custom site is not: Chrome and Edge run the extension there only once the extension's optional permission for that host is granted.",
        },
        {
          kind: "list",
          items: [
            "**The person grants it**, once: the extension's options page shows **Allow Hawk AI on new AI sites** while a custom site is waiting. Chrome asks after a click; no policy can answer that prompt for them.",
            "**The browser policy must not withhold it**: if your organisation keeps extensions off some sites with `ExtensionSettings` `runtime_blocked_hosts`, add the AI hosts to Hawk AI's own entry as `runtime_allowed_hosts`. The silent rollout scripts write the built-in hosts; **Deployments → AI sites** shows the entry with your custom hosts too, ready to paste. A host the policy blocks never counts as granted.",
            "For a site everyone must be covered on with no click, ask for it to be built in: it then comes with the next extension release, and a force-installed extension gets it silently.",
          ],
        },
        {
          kind: "note",
          tone: "warn",
          text: "An extension release that adds built-in sites asks people who installed Hawk AI themselves (from the Chrome Web Store or the Downloads page) to accept the new sites before it runs again; a force-installed extension updates without asking. The extension's other sites stay optional, so the store listing never asks for every website.",
        },
      ],
    },
    {
      id: "check-devices",
      title: "Check that the machines report",
      blocks: [
        {
          kind: "p",
          text: "**Deployments → Browser devices** lists every browser that enrolled: its machine, serial number, operating system, person, extension version, policy, last report and the AI apps and accounts seen on it. Filter by state, operating system, browser or person, and export the list as CSV for your asset register.",
        },
        {
          kind: "table",
          head: ["State", "Means"],
          rows: [
            ["Online", "Reported in the last 30 minutes."],
            ["Stale", "Last report between 30 minutes and 7 days ago: the machine is off, asleep or offline."],
            ["Not seen", "No report for more than 7 days."],
            ["Removed", "Removed from the console: it can no longer report until restored."],
          ],
        },
        {
          kind: "list",
          items: [
            "A machine that never appears: check the policy reached the browser (open `chrome://policy` and look for the extension's settings), and that the machine can reach this server.",
            "A machine without a person: the browser has no profile email and the script found no one signed in to the machine when it ran.",
            "Updates: each Hawk AI release carries a newer extension version. The extension learns of it at its next policy sync (every 5 minutes) and asks the browser to fetch it from this server at once; the new version takes over without a browser restart, and open AI tabs stay protected. Browser devices then shows the new extension version.",
          ],
        },
      ],
    },
    {
      id: "remove",
      title: "Remove Hawk AI from machines",
      blocks: [
        {
          kind: "p",
          text: "At the end of a proof of value, or when a computer leaves, run the same rollout script in its uninstall mode. It removes only Hawk AI's policy entries (other extensions' entries stay), and the browsers then remove the extension at their next policy refresh.",
        },
        {
          kind: "table",
          head: ["Script", "How to run it to remove"],
          rows: [
            ["Windows", "`powershell -ExecutionPolicy Bypass -File hawk-ai-extension-rollout.ps1 -Uninstall`. Intune platform scripts take no arguments: upload a copy whose `param` line reads `[switch]$Uninstall = $true`."],
            ["macOS", "`sudo sh hawk-ai-extension-rollout.sh uninstall`. In Jamf, put `uninstall` in Parameter 4 of the policy's script."],
            ["Linux", "`sudo sh hawk-ai-extension-rollout-linux.sh uninstall`: it deletes `hawk-ai.json` from each browser's managed policy folder."],
            ["Google Admin", "Take the extension off the organisational unit."],
          ],
        },
        {
          kind: "p",
          text: "The machines stay in **Browser devices** and turn Stale, then Not seen. Remove them there, and revoke the enrolment token in **Silent rollout** if no other machine needs it.",
        },
      ],
    },
  ],
};
