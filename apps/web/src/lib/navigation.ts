export type LifecycleNavigationChild = {
  href: string;
  label: string;
  description: string;
};

export type LifecycleNavigationItem = {
  href: string;
  label: "Overview" | "Inventory" | "Activity" | "Policies" | "Deployments" | "Reports" | "Integrations";
  description: string;
  children?: readonly LifecycleNavigationChild[];
};

export const LIFECYCLE_NAV_ITEMS = [
  {
    href: "/dashboard/command-center",
    label: "Overview",
    description: "What needs attention now",
    children: [
      { href: "/dashboard/command-center", label: "Command center", description: "Recommendations and executive posture" },
      { href: "/quickscan", label: "QuickScan", description: "Scored AI risk report in minutes" },
    ],
  },
  {
    href: "/assets",
    label: "Inventory",
    description: "Systems, identities, and access",
    children: [
      { href: "/discovery/overview", label: "Discovery", description: "Scans, applications, shadow AI and trends" },
      { href: "/discovery/estate", label: "Estate overview", description: "Known, inferred and unknown estate" },
      { href: "/discovery/assets", label: "Asset records", description: "Canonical assets and evidence" },
      { href: "/discovery/ecosystems", label: "Provider relationships", description: "Providers, environments and relationships" },
      { href: "/ai-ecosystem", label: "Relationship map", description: "Visual AI footprint, policy and control context" },
      { href: "/ai-footprint", label: "AI footprint", description: "Identities, agents and the systems they reach" },
      { href: "/discovery/unknown", label: "Unresolved AI", description: "Unresolved signals and hypotheses" },
      { href: "/discovery/scans", label: "Scans", description: "Scope, estimate, progress and results" },
      { href: "/ai-iam", label: "Identities & access", description: "Users, agents and service identities" },
      { href: "/users", label: "People", description: "AI usage, prompts, actions and evidence" },
      { href: "/discovery/findings", label: "Inventory gaps", description: "Unresolved discovery gaps" },
    ],
  },
  {
    href: "/observe",
    label: "Activity",
    description: "Events, decisions and evidence",
    children: [
      { href: "/observe", label: "Activity", description: "Governed events as they happen" },
      { href: "/ai-tools-usage", label: "AI Tools & Usage", description: "Provider, device, MCP and meeting control evidence" },
      { href: "/interaction-security", label: "Interaction Security", description: "Per-user and per-surface decisions" },
      { href: "/runtime-intelligence/overview", label: "Runtime Intelligence", description: "Agent and action context" },
      { href: "/monitoring", label: "Monitoring", description: "Platform telemetry and health" },
    ],
  },
  {
    href: "/protect",
    label: "Policies",
    description: "Policies, approvals and prevention",
    children: [
      { href: "/protect", label: "Policy Builder", description: "Build from business intent" },
      { href: "/maturity", label: "Maturity Curve", description: "Evidence to reviewed policy rollout" },
      { href: "/governance", label: "Governance & Approvals", description: "Review governed changes" },
      { href: "/policies", label: "Advanced Policies", description: "Inspect versions and rules" },
      { href: "/simulations", label: "Simulations", description: "Run safe control tests" },
      { href: "/validation/red-team", label: "Red team & validation", description: "Agreed control outcomes, reruns and regressions" },
      { href: "/protect/output-guardrails", label: "Output guardrails", description: "Answer checks, a live check and drift against a baseline" },
      { href: "/agui/governance-approvals", label: "Review queues", description: "Decisions people make on agents' requests" },
    ],
  },
  {
    href: "/deploy",
    label: "Deployments",
    description: "Set up the three control methods",
    children: [
      { href: "/deploy", label: "Deployment Overview", description: "Control coverage and blind spots" },
      { href: "/surface-coverage", label: "Surface Coverage", description: "Inline, monitor-only and outside control" },
      { href: "/deploy/silent-rollout", label: "Silent rollout", description: "Push the browser extension with no sign-in" },
      { href: "/deploy/windows-agent", label: "Windows endpoint agent", description: "Silent MSI install and one-time enrolment tokens" },
      { href: "/deploy/devices", label: "Browser devices", description: "Machines, people and AI accounts per device" },
      { href: "/deploy/ai-sites", label: "AI sites", description: "The AI sites the browser extension inspects, and your own" },
      { href: "/control-coverage/source-control/github-repository-boundary", label: "GitHub", description: "Connect repositories and govern AI access" },
      { href: "/downloads", label: "Downloads", description: "The browser extension and installers" },
    ],
  },
  {
    href: "/evidence",
    label: "Reports",
    description: "Proof, audit and traceability",
    children: [
      { href: "/evidence", label: "Evidence Overview", description: "Proof posture and freshness" },
      { href: "/auditor", label: "Automated Auditor", description: "Verify immutable evidence" },
      { href: "/auditor/conflicts", label: "Conflicts", description: "Resolve contradictory assertions" },
      { href: "/runtime-intelligence/activity-map", label: "Action Traces", description: "Follow identity-to-action paths" },
      { href: "/reports/value", label: "POV / value report", description: "What Hawk AI found, did and is worth, with exports" },
      { href: "/analytics", label: "Analytics", description: "Findings and activity over time" },
    ],
  },
  {
    href: "/integrations",
    label: "Integrations",
    description: "Connections and service health",
    children: [
      { href: "/integrations", label: "Integrations", description: "Connect and verify sources" },
      { href: "/monitoring", label: "System health", description: "Platform telemetry and health" },
      { href: "/ops/jobs", label: "Operations", description: "Inspect platform jobs" },
    ],
  },
] satisfies readonly LifecycleNavigationItem[];

export const SPECIALIST_WORKSPACES = [
  {
    label: "Operations",
    items: [
      { href: "/ops/jobs", label: "Operations Jobs" },
    ],
  },
  {
    // Settings (people, licensing, records and the system) live in the Settings menu only (lib/settings-menu.mjs, FTR
    // Command Center's settingsNav), opened from "Settings" in the main menu. What stays here is not a setting.
    label: "Administration",
    items: [
      { href: "/guided-demo", label: "Guided Demo" },
      { href: "/settings/two-step", label: "Two-step sign-in" },
      { href: "/help", label: "Get help" },
    ],
  },
] as const;

export { SETTINGS_ENTRY } from "@/lib/settings-menu";


export function isLifecyclePathActive(pathname: string, href: string): boolean {
  if (href === "/dashboard/command-center") {
    return pathname === href || pathname === "/dashboard";
  }
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function isLifecycleItemActive(pathname: string, item: LifecycleNavigationItem): boolean {
  if (isLifecyclePathActive(pathname, item.href)) return true;
  if (item.children?.some((child) => isLifecyclePathActive(pathname, child.href))) return true;
  // A page reached by its section's tabs opens the menu area that links that section. The area's own page comes
  // first: a page that is a child of one area is never claimed by another through a group.
  if (LIFECYCLE_NAV_ITEMS.some((other) => other !== item && other.children?.some((child) => isLifecyclePathActive(pathname, child.href)))) {
    return false;
  }
  const group = sectionTabsFor(pathname);
  return Boolean(group && item.children?.some((child) => group.tabs.some((tab) => tab.href === child.href)));
}

function normalizeRole(value?: string): string {
  const role = (value || "").toLowerCase();
  if (role === "super" || role === "super_admin") return "owner";
  if (role === "user" || role === "member") return "viewer";
  return role || "viewer";
}

export function defaultRouteForRole(value?: string): string {
  const role = normalizeRole(value);
  if (role === "auditor") return "/evidence";
  if (role === "operator") return "/observe";
  if (role === "viewer") return "/assets";
  return "/dashboard/command-center";
}

export type SectionTab = { href: string; label: string };
export type SectionTabGroup = { label: string; tabs: readonly SectionTab[] };

/**
 * Pages that belong together, shown as a row of tabs above each of them (components/section-tabs.tsx). The menu
 * links one page of each group, so it stays short; the tabs reach the rest, and the menu area that links any page of
 * the group stays open on all of them. A page is in one group at most.
 */
export const SECTION_TABS = [
  {
    label: "Discovery",
    tabs: [
      { href: "/discovery/overview", label: "Overview" },
      { href: "/discovery/executive-summary", label: "Executive summary" },
      { href: "/discovery/estate", label: "Estate" },
      { href: "/discovery/applications", label: "Applications" },
      { href: "/discovery/assets", label: "Assets" },
      { href: "/discovery/ecosystems", label: "Providers" },
      { href: "/discovery/unknown", label: "Unresolved AI" },
      { href: "/shadow-ai", label: "Shadow AI" },
      { href: "/discovery/scans", label: "Scans" },
      { href: "/discovery/findings", label: "Gaps" },
      { href: "/discovery/trends", label: "Trends" },
    ],
  },

  {
    label: "Validation",
    tabs: [
      { href: "/validate", label: "Overview" },
      { href: "/validation/coverage", label: "Coverage" },
      { href: "/validation/red-team", label: "Red team" },
      { href: "/simulations", label: "Simulations" },
    ],
  },
  {
    label: "Review queues",
    tabs: [
      { href: "/agui/governance-approvals", label: "Governance" },
      { href: "/agui/ai-iam-approvals", label: "AI IAM" },
      { href: "/agui/policy-overrides", label: "Policy overrides" },
      { href: "/agui/simulation-approvals", label: "Simulations" },
      { href: "/agui/findings-review", label: "Findings" },
      { href: "/agui/auditor-challenges", label: "Auditor challenges" },
    ],
  },
  {
    label: "Browser extension",
    tabs: [
      { href: "/deploy/silent-rollout", label: "Silent rollout" },
      { href: "/deploy/devices", label: "Devices" },
      { href: "/deploy/ai-sites", label: "AI sites" },
      { href: "/downloads", label: "Downloads" },
    ],
  },

] as const satisfies readonly SectionTabGroup[];

/** The group of tabs the page belongs to, if any (a detail page under a tab counts). */
export function sectionTabsFor(pathname: string): SectionTabGroup | undefined {
  return SECTION_TABS.find((group) => group.tabs.some((tab) => isLifecyclePathActive(pathname, tab.href)));
}
