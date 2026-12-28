/**
 * The Settings menu, as FTR Command Center's (ftr-cc-dashboard CC-01.116.00, public/js/shell.js `settingsNav()` and
 * public/js/settings.js `ADMIN_TABS`): everything that is not a customer area, in one place, in groups. Each item is
 * shown only to those whose role allows it, as FTR filters by can(…); the System group only when one of its tabs that
 * needs a permission is allowed (About comes with it, as FTR's).
 *
 * Hawk's LICENSING group stands where FTR's PRICING does (Engines & rates and the vulnerability estimate are FTR's
 * own business); everything else is FTR's order and wording, with Hawk's own pages added where FTR has none
 * (Connector API activity for FTR's "CxOne API audit", Hands-off and Network & proxy among the System tabs, and the
 * Workflow group's AI system approvals).
 */

/** The entry in the main menu that opens Settings (FTR: "Settings" in the side menu, opening People). */
export const SETTINGS_ENTRY = { href: "/settings/people", label: "Settings" };

/** Every Settings page: its group, and the permission(s) it needs (any of them), or null for everyone. */
export const SETTINGS_GROUPS = [
  {
    label: "People",
    items: [
      { href: "/settings/people", label: "People" },
      { href: "/settings/teams", label: "Teams" },
      { href: "/settings/roles", label: "Roles & permissions" },
      { href: "/settings/signin", label: "Sign-in" },
      { href: "/settings/provisioning", label: "Provisioning (SCIM)" },
      // Whether the service provider may work in this tenant, and its sessions (apps/api/app/api/routers/provider.py).
      { href: "/settings/provider-access", label: "Provider access" },
    ],
  },
  {
    label: "Licensing",
    items: [
      { href: "/settings/activation", label: "Licence" },
    ],
  },
  {
    label: "Records",
    items: [
      { href: "/settings/audit", label: "Audit log" },
      { href: "/settings/connector-activity", label: "Connector API activity" },
      { href: "/settings/compliance", label: "Compliance" },
    ],
  },
  {
    // Hawk's own: how AI systems are approved (app/api/routers/ai_system_approvals.py).
    label: "Workflow",
    items: [
      { href: "/settings/approvals", label: "AI system approvals" },
    ],
  },
  {
    // Hawk's own: the customer's records caught by exact data match (app/api/routers/detection.py, /detection/edm).
    label: "Data protection",
    items: [
      { href: "/settings/data-match", label: "Exact data match" },
      // What is kept of the prompts Hawk AI sees (apps/api/app/services/prompt_text_service.py).
      { href: "/settings/prompt-text", label: "Prompt text" },
    ],
  },
  {
    // Hawk's own: alerts to Slack / Teams / webhooks, the audit log streamed to a SIEM, and reports by email
    // (app/api/routers/notifications.py). The email server itself stays under System → Email (SMTP).
    label: "Alerts & reports",
    items: [
      { href: "/settings/alerts", label: "Alert destinations" },
      { href: "/settings/siem", label: "SIEM streaming" },
      { href: "/settings/report-emails", label: "Scheduled reports" },
    ],
  },
  {
    label: "System",
    items: [
      { href: "/settings/general", label: "General" },
      { href: "/settings/branding", label: "Branding" },
      { href: "/settings/email", label: "Email (SMTP)" },
      { href: "/settings/sso", label: "Single sign-on" },
      { href: "/settings/https", label: "HTTPS" },
      { href: "/settings/private-access", label: "Private access" },
      { href: "/settings/updates", label: "Updates" },
      { href: "/settings/backups", label: "Backups & health" },
      { href: "/settings/hands-off", label: "Hands-off" },
      { href: "/settings/network", label: "Network & proxy" },
      { href: "/settings/help", label: "Get help" },
      // Cyquake's Knowledge Center, outside the console (lib/docs.mjs): opens in a new tab.
      { href: "https://docs.cyquake.com", label: "Knowledge Center", external: true },
      { href: "/settings/about", label: "About" },
    ],
  },
];

/**
 * Who may open each page: FTR's checks, with Hawk's permission for the pages FTR has none for. People is for everyone
 * (each sees the people of their teams); the System tabs are ADMIN_TABS' permissions.
 */
export const SETTINGS_PERMISSIONS = {
  "/settings/people": null,
  "/settings/teams": ["teams.manage", "dashboard.view"],
  "/settings/roles": ["users.manage", "roles.manage"],
  "/settings/signin": ["security.sso"],
  // SCIM tokens and identity-provider group mappings (apps/api/app/api/routers/sso.py): as Single sign-on.
  "/settings/provisioning": ["security.sso"],
  // Always, approval or never, and approving or ending a provider operator's session: owners and admins.
  "/settings/provider-access": ["settings.manage"],
  "/settings/activation": ["activation.manage"],
  "/settings/audit": ["audit.view"],
  "/settings/connector-activity": ["audit.view"],
  // The approval policy is changed by owners and admins (settings.manage); everyone who sees the inventory reads it
  // and decides the approvals their role may give.
  "/settings/approvals": ["settings.manage", "discovery.view"],
  // Everyone who sees the policies sees the datasets; owners and admins (policies.manage) import and delete them.
  "/settings/data-match": ["policies.view", "policies.manage"],
  // Whether prompt text is kept, and the purge of what was kept: owners and admins.
  "/settings/prompt-text": ["settings.manage"],
  // DESC ISR / UAE IA / CERT-In controls and the incident report (apps/api/app/api/routers/compliance.py).
  // Those who answer data requests (compliance.dsr.manage) open it for the Data requests tab.
  "/settings/compliance": ["audit.view", "compliance.dsr.manage"],
  // Owners and admins (settings.manage); scheduling a report also needs the permission to read it (checked by the API).
  "/settings/alerts": ["settings.manage"],
  "/settings/siem": ["settings.manage"],
  "/settings/report-emails": ["settings.manage"],
  "/settings/general": ["settings.manage"],
  "/settings/branding": ["settings.manage"],
  "/settings/email": ["settings.manage"],
  "/settings/sso": ["security.sso"],
  "/settings/https": ["security.https"],
  // The private access gate's approved devices (apps/api/app/api/routers/private_gate.py): the installation's admins.
  "/settings/private-access": ["settings.manage"],
  "/settings/updates": ["system.update"],
  "/settings/backups": ["backup.manage"],
  "/settings/hands-off": ["settings.manage"],
  "/settings/network": ["network.manage"],
  "/settings/help": ["support.manage"],
  // The Knowledge Center (docs.cyquake.com): a link for everyone signed in, as About.
  "https://docs.cyquake.com": null,
  "/settings/about": null,
};

/** May someone holding these permissions open this Settings page? */
export function mayOpen(href, permissions) {
  const needs = SETTINGS_PERMISSIONS[href];
  if (needs === undefined) return false;
  if (needs === null) return true;
  const held = new Set(permissions || []);
  return needs.some((p) => held.has(p));
}

/**
 * The menu for someone holding these permissions: the groups with the items they may open, empty groups left out.
 * The System group only when one of its tabs that needs a permission is theirs (FTR: `ADMIN_TABS.some(… p && can(p))`).
 */
export function settingsNav(permissions) {
  return SETTINGS_GROUPS.map((group) => {
    const items = group.items.filter((item) => mayOpen(item.href, permissions));
    if (group.label === "System" && !items.some((item) => SETTINGS_PERMISSIONS[item.href] !== null)) return { ...group, items: [] };
    return { ...group, items };
  }).filter((group) => group.items.length > 0);
}

/** Is this the page the menu item is for (or a page under it)? FTR: `here === href || here.startsWith(href + "/")`. */
export function isSettingsItemActive(pathname, href) {
  if (!href.startsWith("/")) return false;
  return pathname === href || pathname.startsWith(`${href}/`);
}

/** Jump to: every Settings page answers to "settings" and to its group's name, as well as to its own (FTR). */
export function settingsJumpEntries(permissions) {
  return settingsNav(permissions).flatMap((group) =>
    group.items.map((item) => ({ title: item.label, sub: item.external ? "docs.cyquake.com · help" : `Settings · ${group.label}`, href: item.href, ...(item.external ? { external: true } : {}) })),
  );
}

/** Jump to's filter: every word typed must appear, in any order ("settings email", "audit"). */
export function jumpMatches(entries, query, limit = 40) {
  const words = String(query || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
  return entries.filter((entry) => words.every((word) => `${entry.title} ${entry.sub}`.toLowerCase().includes(word))).slice(0, limit);
}
