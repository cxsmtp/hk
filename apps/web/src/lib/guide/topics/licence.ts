import type { GuideTopic } from "../types";

/** app/services/activation_service.py, app/core/licence_gate.py, app/api/routers/licence.py, Settings → Licence. */
export const licence: GuideTopic = {
  slug: "licence",
  title: "Licence",
  summary: "Why nothing works without a licence (there is no trial), the installation ID, the licence request, the .hawkai licence file, licensed users and the grace period, the five modules, the banner and the deactivation page, and a proof-of-value (POV) licence with its report.",
  sections: [
    {
      id: "licence-required",
      title: "Nothing works without a licence",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI does nothing until a licence made for the installation by the owner of Hawk AI is uploaded as a `.hawkai` file. **There is no trial.** From the first start, every page shows that Hawk AI needs a licence, with the installation ID: people can sign in, but no feature opens and none is shown, and the API refuses everything else. An owner or admin of the server signs in on that page, downloads the licence request, sends it to us at cyquake.com and uploads the licence they receive; everything then opens. An installation upgraded from a version that still had a trial stops at the upgrade until a licence is uploaded.",
        },
        {
          kind: "list",
          items: [
            "Owners and admins see a banner at the top of every page in a licence's last 30 days, with the time left.",
            "Setting the server's clock back does not lengthen a licence: Hawk AI never goes back to an earlier time than it has seen.",
            "Without a licence for several tenants, Hawk AI serves one tenant, with no cap on its users.",
          ],
        },
      ],
    },
    {
      id: "installation-id",
      title: "The installation ID and the licence request",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Each installation is given a random installation ID the first time it starts, such as `HK-ABCD-EFGH-JKLM-NPQR`. [Settings → Licence](/settings/activation) shows it with a **Copy** button, and the licence in force with how long is left (or that there is none).",
        },
        {
          kind: "p",
          text: "**Download licence request** saves a small `.hawkai-request` file: the installation ID, the server's name and public address, the version and your organisation's name. Nothing secret is in it. Send it to us at cyquake.com; we make the licence for this installation.",
        },
      ],
    },
    {
      id: "import",
      title: "Upload the .hawkai licence",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "On [Settings → Licence](/settings/activation), choose the `.hawkai` file you received and click **Upload .hawkai licence**. It is checked here, offline, from its signature: nothing is sent anywhere. What it unlocks is in force at once.",
        },
        {
          kind: "list",
          items: [
            "A licence works only on the installation whose ID it names: one for another installation is refused, with both IDs in the message.",
            "Also refused: a file changed after it was signed, an expired licence, a licence issued before the one in force, a file that is not a `.hawkai` licence, and any file over 16 KB.",
            "A licence names the number of licensed users and the modules it includes (see below). It may also allow several tenants: how many (and, in a licence of the earlier format, how many active console users each may have). Tenants and users already there are never removed or turned off; above a cap, new ones are refused, including people who join by themselves.",
            "Every licence uploaded or refused is in the audit log and in the list on the page.",
            "Only the owners and admins of the server's first workspace upload a licence; the admins of other workspaces see it, read only.",
          ],
        },
      ],
    },
    {
      id: "licensed-users",
      title: "Licensed users",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "Hawk AI is licensed per person. A **licensed user** is a distinct person (by email) seen using AI through Hawk AI in the last 30 days: AI activity reported by the browser extension, and gateway calls made for a person (the desktop guard is in preview and not yet available for download). Administrators who only use the console are not counted, and neither are application keys. The count is kept automatically; a seat is released 30 days after its person last used AI.",
        },
        {
          kind: "p",
          text: "[Settings → Licence](/settings/activation) shows the licensed users in use against the licence's number with a progress bar, how many are still available to deploy, the last 90 days, people quiet for 14 days (and the day their seat frees up), people inactive for over 30 days, the top teams, and **Export licensed users (CSV)** with when each person was first and last seen.",
        },
        {
          kind: "list",
          items: [
            "From 90% in use, owners and admins see a banner at the top of every page.",
            "Over the number, up to **10% more** people (rounded up) are still admitted for a **7-day grace period** from the moment the number was first exceeded. Owners and admins are told at once: the banner, an email when email is set up, and the audit log.",
            "After the 7 days, people beyond the number are refused: the browser extension tells them \"Your organisation's Hawk AI licence is full — contact your administrator\" and blocks AI sites for them, and the gateway refuses their calls. People already counted keep working, first come first served.",
            "Once the count is back within the number (people stop using AI, or a licence with more users is uploaded), the grace period resets.",
            "A licence of the earlier format (v2) has no cap on licensed users; its cap on each tenant's active console users still applies.",
          ],
        },
      ],
    },
    {
      id: "modules",
      title: "Modules",
      blocks: [
        {
          kind: "p",
          text: "A licence turns each of the five modules on or off. With a licence of the earlier format every module is on; without a licence none is.",
        },
        {
          kind: "list",
          items: [
            "**Discover**: shadow AI discovery and inventory, QuickScan, AI tools usage, the people seen using AI.",
            "**Browser protection**: the browser extension's monitor, mask and block, account policies, connector blocking and topic policies. When it is off, the extension stops monitoring.",
            "**Govern**: policies, compliance packs, evidence export and reports.",
            "**AI gateway**: the LLM gateway, output guardrails, MCP proxy and agent controls, application keys.",
            "**Red team & assurance**: red team, simulations and continuous assurance.",
          ],
        },
        {
          kind: "p",
          text: "The menu items of a module that is off are greyed with **Not licensed**, and its pages say so. Its data is kept: once a licence that includes it is uploaded, everything is back. Signing in, people, settings, the licence, the audit log, the dashboards and the inventory of AI systems are always open.",
        },
      ],
    },
    {
      id: "deactivated",
      title: "When it has stopped",
      blocks: [
        {
          kind: "list",
          items: [
            "Before a licence is uploaded, every page shows that Hawk AI needs a licence; once the licence has expired, that the product has been deactivated, whom to contact, and the installation ID with its **Copy** button. The API answers every other request the same way, and background work stops.",
            "Nothing is deleted. An owner or admin of the server signs in on that page, downloads the licence request if needed, and uploads the `.hawkai` licence: everything comes back as it was.",
            "The health checks, first-run setup, signing in and the licence itself stay open, and so does Let's Encrypt's renewal check.",
            "The **POV / value report** stays open too, for owners and admins: after a POV licence ends, its report and its snapshots can still be read and exported (see below).",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The licence is kept in the database and checked each time it is read: a date or an installation ID changed by hand counts for nothing (a changed installation ID gets a new ID, and needs a licence made for it).",
        },
      ],
    },
    {
      id: "pov",
      title: "A proof-of-value (POV) licence",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "A licence is either a **production** licence or a **POV** (proof of value) licence for a set period: its first day, and its last day, which is the day the licence ends. A licence made before licence types existed counts as production.",
        },
        {
          kind: "list",
          items: [
            "[Settings → Licence](/settings/activation) shows the type beside the licence and, for a POV, its dates, a **POV** badge with the days left and a link to the POV report.",
            "Owners and admins see a POV line at the top of every page with the days left. Once the POV has ended it says so, and that its report is available.",
            "When the POV licence ends, Hawk AI stops as with any licence (see above), except for the POV report. Upload a production licence to carry on: nothing is deleted.",
          ],
        },
      ],
    },
    {
      id: "pov-report",
      title: "The POV / value report",
      who: "Owners and admins",
      blocks: [
        {
          kind: "p",
          text: "**Reports → POV / value report** shows, for the POV's dates (or any period, with a production licence), what Hawk AI observed, detected and did, and what that is worth. It starts with the answer in one sentence and four headline numbers, then each part in turn: the AI tools seen and who used them, the sensitive data and attacks detected, what was blocked, masked or held, the value, the success criteria, the administrators' activity, what is proven and what comes next, and the next steps. The words are made from the numbers; no AI writes them.",
        },
        {
          kind: "list",
          items: [
            "The value is an **estimate**, shown as a range (low to expected): data exposure avoided, analyst time saved triaging, shadow-AI licences that could be consolidated, and compliance evidence time saved. Each assumption behind it names its source (for example the IBM Cost of a Data Breach report and US Bureau of Labor Statistics wages); change any of them under **Assumptions**, and empty a value to put its default back.",
            "Six success criteria are built in and measured from the data. Add the ones agreed with you: measured against a target, or marked met, in progress or not met by the POV team with the evidence.",
            "**Save a snapshot** freezes the report as it is now. Hawk AI also saves one each day of a POV and a final one when it ends, and freezes the POV report before a new licence replaces a POV licence. Snapshots are never removed by data retention.",
            "**Printable report** saves a report to open in a browser and print or save as PDF; **Deck (.pptx)** saves an editable PowerPoint deck in the same order; **Datasheets (CSV)** saves the tables behind it. Each export and each snapshot is in the audit log.",
            "People are counted, not named; administrators are named in the admin activity, as in the audit log.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The report stays open after a POV licence ends: sign in as an owner or admin and open the link on the deactivation page, or go straight to the report.",
        },
      ],
    },
  ],
};
