import type { GuideTopic } from "../types";

/**
 * app/services/extension_device_service.py, app/services/extension_rollout_scripts.py, app/api/routers/extension_devices.py,
 * extension/managed_schema.json, extension/src/device-enrollment.ts; Deployments → Silent rollout and Browser devices.
 */
export const browserExtensionRollout: GuideTopic = {
  slug: "browser-extension-rollout",
  title: "Silent rollout of the browser extension",
  summary:
    "Pushing the Hawk AI extension to Chrome, Edge and Brave with your device management tool, with no sign-in by the people who use it, and checking each machine on Browser devices.",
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
          ],
        },
      ],
    },
  ],
};
