import type { GuideTopic } from "../types";

/** app/services/activation_service.py, app/core/licence_gate.py, app/api/routers/licence.py, Settings → Licence. */
export const licence: GuideTopic = {
  slug: "licence",
  title: "Licence",
  summary: "The 3-day trial every installation starts with, the installation ID, the licence request, the .hawkai licence file, licensed users and the grace period, the five modules, the banner and the deactivation page.",
  sections: [
    {
      id: "trial",
      title: "The 3-day trial",
      blocks: [
        {
          kind: "p",
          text: "Every installation of Hawk AI works for **3 days (72 hours)** from its first start, without a licence. After that it needs a licence made for that installation by the owner of Hawk AI, imported as a `.hawkai` file. An installation upgraded from an earlier version gets its 3 days from the upgrade.",
        },
        {
          kind: "list",
          items: [
            "During the trial, owners and admins see a banner at the top of every page with the time left. With a licence, the banner comes back in its last 30 days.",
            "Setting the server's clock back or forward does not lengthen the trial: Hawk AI never goes back to an earlier time than it has seen, and the trial also ends once 72 hours have been seen to pass.",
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
          text: "Each installation is given a random installation ID the first time it starts, such as `HK-ABCD-EFGH-JKLM-NPQR`. [Settings → Licence](/settings/activation) shows it with a **Copy** button, the trial's start and end, and the licence in force with how long is left.",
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
          text: "A licence turns each of the five modules on or off. During the trial, and with a licence of the earlier format, every module is on.",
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
            "Once the trial is over without a licence, or the licence has expired, every page shows that the product has been deactivated, whom to contact, and the installation ID with its **Copy** button. The API answers every other request the same way, and background work stops.",
            "Nothing is deleted. An owner or admin of the server signs in on that page, downloads the licence request if needed, and uploads the `.hawkai` licence: everything comes back as it was.",
            "The health checks, first-run setup, signing in and the licence itself stay open, and so does Let's Encrypt's renewal check.",
          ],
        },
        {
          kind: "note",
          tone: "info",
          text: "The licence and the trial are kept in the database and checked each time they are read: a date or an installation ID changed by hand counts for nothing (a changed installation ID gets a new ID, without a trial).",
        },
      ],
    },
  ],
};
