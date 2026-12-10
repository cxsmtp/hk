// Personal vs corporate AI accounts: which account is signed in to ChatGPT, Claude, Gemini or Copilot.
//
// Read-only and minimal. The probes read what the page itself exposes (the session or account JSON the app's own
// front end loads from its origin, or the account label in its own header). Nothing is written, no credential is
// read into a field we keep, and no token ever leaves this file: from the response only the account email (reduced
// here to its domain and a salted hash of the local part), the plan/workspace type and the workspace id (compared
// here with the tenant's allowed list, never sent) are taken. Anything not found is "unknown": nothing is inferred.
//
// The probes are data (ACCOUNT_PROBES): when a vendor changes its page, update the table, not the code.

export type AccountApp =
  | "chatgpt"
  | "claude"
  | "gemini"
  | "copilot"
  | "m365_copilot"
  | "perplexity"
  | "mistral"
  | "deepseek"
  | "grok"
  | "meta_ai";
export type WorkspaceType = "personal" | "team" | "enterprise" | "unknown";
export type DetectionMethod = "session_endpoint" | "account_endpoint" | "dom_account_label" | "host_surface" | "none";
export type AccountClassification = "corporate" | "personal" | "unknown";
export type PersonalAccountAction = "allow" | "warn" | "block";

type PlanRule = { values: string[]; type: WorkspaceType };

type JsonProbe = {
  kind: "json";
  method: DetectionMethod;
  /** Same-origin path the app's own front end loads. */
  path: string;
  emailPaths: string[];
  /** Where the active workspace's id and plan are (dotted paths, from the response root). */
  workspaceIdPaths?: string[];
  planPaths?: string[];
  /** A list of workspaces (e.g. memberships): the active one is picked by id from a cookie, or the only one. */
  workspaceList?: { path: string; idPath: string; planPaths: string[]; activeIdCookie?: string };
  planRules: PlanRule[];
};

type DomProbe = {
  kind: "dom";
  method: DetectionMethod;
  /** Elements whose attribute (or text) holds the account email. */
  selectors: Array<{ selector: string; attribute?: string }>;
};

type HostProbe = {
  kind: "host";
  method: DetectionMethod;
  hosts: string[];
  workspaceType: WorkspaceType;
  note: string;
};

export type AccountProbeSpec = {
  app: AccountApp;
  label: string;
  hosts: string[];
  probes: Array<JsonProbe | DomProbe | HostProbe>;
};

// The detection table. Each entry was written against the vendor's web app as of 2026-11; the paths are the ones
// those pages load themselves. Validate against real personal and corporate accounts after any vendor change.
export const ACCOUNT_PROBES: AccountProbeSpec[] = [
  {
    app: "chatgpt",
    label: "ChatGPT",
    hosts: ["chatgpt.com", "chat.openai.com"],
    probes: [
      {
        kind: "json",
        method: "session_endpoint",
        path: "/api/auth/session",
        emailPaths: ["user.email"],
        workspaceIdPaths: ["account.id", "account.account_id"],
        planPaths: ["account.planType", "account.plan_type", "account.structure"],
        planRules: [
          { values: ["enterprise", "edu", "education"], type: "enterprise" },
          { values: ["team", "business", "workspace"], type: "team" },
          { values: ["free", "plus", "pro", "go", "personal"], type: "personal" },
        ],
      },
    ],
  },
  {
    app: "claude",
    label: "Claude",
    hosts: ["claude.ai"],
    probes: [
      {
        kind: "json",
        method: "account_endpoint",
        path: "/api/account",
        emailPaths: ["email_address", "email"],
        workspaceList: {
          path: "memberships",
          idPath: "organization.uuid",
          planPaths: ["organization.capabilities", "organization.billing_type"],
          activeIdCookie: "lastActiveOrg",
        },
        planRules: [
          { values: ["enterprise"], type: "enterprise" },
          { values: ["raven", "team"], type: "team" },
          { values: ["claude_pro", "claude_max", "chat", "free", "pro", "max"], type: "personal" },
        ],
      },
    ],
  },
  {
    app: "gemini",
    label: "Gemini",
    hosts: ["gemini.google.com"],
    probes: [
      {
        kind: "dom",
        method: "dom_account_label",
        // The Google bar's account button: aria-label "Google Account: Name (name@domain)".
        selectors: [
          { selector: "a[aria-label^='Google Account']", attribute: "aria-label" },
          { selector: "[aria-label^='Google Account']", attribute: "aria-label" },
          { selector: "a[href*='accounts.google.com/SignOutOptions']", attribute: "aria-label" },
        ],
      },
    ],
  },
  {
    app: "m365_copilot",
    label: "Microsoft 365 Copilot",
    hosts: ["m365.cloud.microsoft", "copilot.cloud.microsoft", "m365copilot.com", "www.m365copilot.com"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["m365.cloud.microsoft", "copilot.cloud.microsoft", "m365copilot.com", "www.m365copilot.com"],
        workspaceType: "enterprise",
        note: "Microsoft 365 Copilot Chat signs in with an Entra ID work account; which tenant is not visible to the page.",
      },
    ],
  },
  {
    app: "copilot",
    label: "Microsoft Copilot",
    hosts: ["copilot.microsoft.com"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["copilot.microsoft.com"],
        workspaceType: "personal",
        note: "copilot.microsoft.com is Microsoft's consumer Copilot (Microsoft account or signed out); work accounts use Microsoft 365 Copilot.",
      },
    ],
  },
  {
    // Perplexity's front end is a NextAuth app: /api/auth/session is the session JSON its own page loads. Only the
    // email is kept; whether it is an Enterprise Pro seat is not in it, so the email domain decides.
    app: "perplexity",
    label: "Perplexity",
    hosts: ["perplexity.ai"],
    probes: [
      {
        kind: "json",
        method: "session_endpoint",
        path: "/api/auth/session",
        emailPaths: ["user.email"],
        planRules: [],
      },
    ],
  },
  {
    // Le Chat's account is held by a separate sign-in service (not readable from the page without extra host
    // permissions): classified by site only, personal vs Team / Enterprise unknown.
    app: "mistral",
    label: "Mistral Le Chat",
    hosts: ["chat.mistral.ai"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["chat.mistral.ai"],
        workspaceType: "unknown",
        note: "Le Chat is in use; the signed-in account is not visible to the page.",
      },
    ],
  },
  {
    // DeepSeek has no company accounts: whoever is signed in uses a personal account. Its account API needs the
    // page's own bearer token, which Hawk does not read.
    app: "deepseek",
    label: "DeepSeek",
    hosts: ["chat.deepseek.com"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["chat.deepseek.com"],
        workspaceType: "personal",
        note: "DeepSeek chat is a consumer service with no business workspace.",
      },
    ],
  },
  {
    app: "grok",
    label: "Grok",
    hosts: ["grok.com"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["grok.com"],
        workspaceType: "unknown",
        note: "Grok is in use; no same-origin account endpoint is documented, so the account is not read.",
      },
    ],
  },
  {
    // Meta AI signs in with a Facebook / Instagram / Meta account: a personal account, there is no company workspace.
    app: "meta_ai",
    label: "Meta AI",
    hosts: ["meta.ai"],
    probes: [
      {
        kind: "host",
        method: "host_surface",
        hosts: ["meta.ai"],
        workspaceType: "personal",
        note: "Meta AI is a consumer service signed in with a personal Meta account.",
      },
    ],
  },
];

/** Consumer mail domains: an account on one of these is a personal account whatever the app says. */
export const CONSUMER_EMAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
  "mac.com", "yahoo.com", "ymail.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.de", "web.de",
  "mail.com", "zoho.com", "yandex.com", "yandex.ru", "qq.com", "163.com", "126.com",
]);

export type DetectedAccount = {
  app: AccountApp;
  /** Lowercased domain of the account email, or "" when no email was visible. */
  emailDomain: string;
  /** Raw local part: kept in memory only to compute the hash; never sent. */
  emailLocalPart: string;
  workspaceType: WorkspaceType;
  /** Raw workspace id: compared with the tenant's allowed list here, never sent. */
  workspaceId: string;
  method: DetectionMethod;
};

export type AccountPolicy = {
  corporate_domains: string[];
  /** Allowed workspace / organization ids per app (ChatGPT workspace ids, Claude organization ids). */
  allowed_workspace_ids: Partial<Record<AccountApp, string[]>>;
  /** What to do when a personal account is signed in, per app (default allow: detection only). */
  personal_account_actions: Partial<Record<AccountApp, PersonalAccountAction>>;
  unknown_account_action: "allow" | "warn";
  /** Where the person should sign in instead (a URL or a sentence), per app. */
  corporate_account_hints: Partial<Record<AccountApp, string>>;
  detection_enabled: boolean;
};

export const DEFAULT_ACCOUNT_POLICY: AccountPolicy = {
  corporate_domains: [],
  allowed_workspace_ids: {},
  personal_account_actions: {},
  unknown_account_action: "allow",
  corporate_account_hints: {},
  detection_enabled: true,
};

const ACCOUNT_APPS: AccountApp[] = [
  "chatgpt", "claude", "gemini", "copilot", "m365_copilot", "perplexity", "mistral", "deepseek", "grok", "meta_ai",
];

function normalizeAction(value: unknown): PersonalAccountAction {
  const raw = String(value || "").trim().toLowerCase();
  return raw === "warn" || raw === "block" ? raw : "allow";
}

export function normalizeAccountPolicy(raw: unknown): AccountPolicy {
  const value = (raw && typeof raw === "object" ? raw : {}) as Record<string, any>;
  const perApp = <T>(input: unknown, map: (item: unknown) => T): Partial<Record<AccountApp, T>> => {
    const out: Partial<Record<AccountApp, T>> = {};
    if (!input || typeof input !== "object") return out;
    for (const app of ACCOUNT_APPS) {
      if ((input as Record<string, unknown>)[app] !== undefined) out[app] = map((input as Record<string, unknown>)[app]);
    }
    return out;
  };
  return {
    corporate_domains: Array.isArray(value.corporate_domains)
      ? Array.from(new Set(value.corporate_domains.map((item: unknown) => normalizeEmailDomain(String(item || ""))).filter(Boolean)))
      : [],
    allowed_workspace_ids: perApp(value.allowed_workspace_ids, (item) =>
      Array.isArray(item) ? item.map((id) => String(id || "").trim()).filter(Boolean) : []),
    personal_account_actions: perApp(value.personal_account_actions, normalizeAction),
    unknown_account_action: String(value.unknown_account_action || "").toLowerCase() === "warn" ? "warn" : "allow",
    corporate_account_hints: perApp(value.corporate_account_hints, (item) => String(item || "").slice(0, 300)),
    detection_enabled: value.detection_enabled === undefined ? true : Boolean(value.detection_enabled),
  };
}

export function normalizeEmailDomain(value: string): string {
  return String(value || "").trim().toLowerCase().replace(/^@/, "").replace(/\.$/, "");
}

function hostMatches(host: string, expected: string): boolean {
  const h = String(host || "").toLowerCase().replace(/^www\./, "");
  const e = String(expected || "").toLowerCase().replace(/^www\./, "");
  return h === e || h.endsWith(`.${e}`);
}

export function probeSpecForHost(host: string): AccountProbeSpec | null {
  // m365 hosts are checked before the consumer copilot host.
  return ACCOUNT_PROBES.find((spec) => spec.hosts.some((item) => hostMatches(host, item))) || null;
}

function readPath(root: unknown, path: string): unknown {
  let current: unknown = root;
  for (const part of path.split(".")) {
    if (current === null || current === undefined) return undefined;
    if (Array.isArray(current) && /^\d+$/.test(part)) {
      current = current[Number(part)];
      continue;
    }
    if (typeof current !== "object") return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function firstString(root: unknown, paths: string[] | undefined): string {
  for (const path of paths || []) {
    const value = readPath(root, path);
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

function planValues(root: unknown, paths: string[] | undefined): string[] {
  const out: string[] = [];
  for (const path of paths || []) {
    const value = readPath(root, path);
    if (typeof value === "string" && value.trim()) out.push(value.trim().toLowerCase());
    if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string" && item.trim()) out.push(item.trim().toLowerCase());
      }
    }
  }
  return out;
}

/** The workspace type the plan values say, or unknown. Rules are checked in order (enterprise before personal). */
export function workspaceTypeFromPlan(values: string[], rules: PlanRule[]): WorkspaceType {
  if (!values.length) return "unknown";
  for (const rule of rules) {
    if (rule.values.some((candidate) => values.includes(candidate))) return rule.type;
  }
  return "unknown";
}

const EMAIL_RE = /([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/;

export function splitEmail(value: string): { local: string; domain: string } | null {
  const match = String(value || "").match(EMAIL_RE);
  if (!match) return null;
  return { local: match[1].toLowerCase(), domain: normalizeEmailDomain(match[2]) };
}

function readCookie(name: string, cookieString: string): string {
  for (const part of String(cookieString || "").split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) {
      try {
        return decodeURIComponent(rest.join("="));
      } catch {
        return rest.join("=");
      }
    }
  }
  return "";
}

/** What a JSON probe can take from a response body: email, workspace id and type. Pure, for tests. */
export function extractFromJson(
  app: AccountApp,
  probe: JsonProbe,
  body: unknown,
  cookieString = "",
): DetectedAccount | null {
  if (!body || typeof body !== "object") return null;
  const email = splitEmail(firstString(body, probe.emailPaths));
  let workspaceId = firstString(body, probe.workspaceIdPaths);
  let plans = planValues(body, probe.planPaths);
  if (probe.workspaceList) {
    const list = readPath(body, probe.workspaceList.path);
    const items = Array.isArray(list) ? list : [];
    const activeId = probe.workspaceList.activeIdCookie ? readCookie(probe.workspaceList.activeIdCookie, cookieString) : "";
    const active = items.find((item) => activeId && firstString(item, [probe.workspaceList!.idPath]) === activeId)
      || (items.length === 1 ? items[0] : null);
    if (active) {
      workspaceId = firstString(active, [probe.workspaceList.idPath]);
      plans = planValues(active, probe.workspaceList.planPaths);
    } else if (items.length > 1) {
      // Several workspaces and no way to tell the active one: do not pick one.
      workspaceId = "";
      plans = [];
    }
  }
  const workspaceType = workspaceTypeFromPlan(plans, probe.planRules);
  if (!email && workspaceType === "unknown" && !workspaceId) return null;
  return {
    app,
    emailDomain: email?.domain || "",
    emailLocalPart: email?.local || "",
    workspaceType,
    workspaceId,
    method: probe.method,
  };
}

/** What a DOM probe can take from the page: the account email only. Pure over the given root, for tests. */
export function extractFromDom(app: AccountApp, probe: DomProbe, root: ParentNode): DetectedAccount | null {
  for (const { selector, attribute } of probe.selectors) {
    let nodes: Element[] = [];
    try {
      nodes = Array.from(root.querySelectorAll(selector));
    } catch {
      continue;
    }
    for (const node of nodes) {
      const text = attribute ? node.getAttribute(attribute) || "" : node.textContent || "";
      const email = splitEmail(text);
      if (email) {
        return { app, emailDomain: email.domain, emailLocalPart: email.local, workspaceType: "unknown", workspaceId: "", method: probe.method };
      }
    }
  }
  return null;
}

type FetchLike = (input: string, init?: RequestInit) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;

/**
 * Run the probes for this host in order and return the first detection. A JSON probe is one same-origin GET of an
 * endpoint the app's own page loads; the response is reduced to the fields above and dropped.
 */
export async function detectAccount(input: {
  host: string;
  fetchImpl?: FetchLike;
  root?: ParentNode;
  cookieString?: string;
}): Promise<DetectedAccount | null> {
  const spec = probeSpecForHost(input.host);
  if (!spec) return null;
  for (const probe of spec.probes) {
    if (probe.kind === "host") {
      if (probe.hosts.some((item) => hostMatches(input.host, item))) {
        return { app: spec.app, emailDomain: "", emailLocalPart: "", workspaceType: probe.workspaceType, workspaceId: "", method: probe.method };
      }
      continue;
    }
    if (probe.kind === "dom") {
      if (!input.root) continue;
      const found = extractFromDom(spec.app, probe, input.root);
      if (found) return found;
      continue;
    }
    const fetchImpl = input.fetchImpl;
    if (!fetchImpl) continue;
    try {
      const response = await fetchImpl(probe.path, {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!response.ok) continue;
      let body: unknown = await response.json();
      const found = extractFromJson(spec.app, probe, body, input.cookieString || "");
      body = null;
      if (found) return found;
    } catch {
      // Not signed in, a changed endpoint or a network error: unknown, never a guess.
    }
  }
  return null;
}

export type AccountVerdict = {
  classification: AccountClassification;
  reason: string;
  /** "allowed" / "not_allowed" when the tenant lists workspace ids for this app and one was detected. */
  workspaceMatch: "allowed" | "not_allowed" | "unknown";
};

function domainIsCorporate(domain: string, corporate: string[]): boolean {
  return !!domain && corporate.some((item) => domain === item || domain.endsWith(`.${item}`));
}

/**
 * corporate: the workspace is on the tenant's allowed list, or the email is on a corporate domain and the plan is not
 * a personal one. personal: a personal plan (even with a work email), a consumer mail domain, a workspace not on the
 * allowed list, or an email outside the corporate domains. unknown: anything else.
 */
export function classifyAccount(account: Pick<DetectedAccount, "app" | "emailDomain" | "workspaceType" | "workspaceId">, policy: AccountPolicy): AccountVerdict {
  const allowedIds = policy.allowed_workspace_ids[account.app] || [];
  const workspaceMatch: AccountVerdict["workspaceMatch"] = account.workspaceId && allowedIds.length
    ? (allowedIds.includes(account.workspaceId) ? "allowed" : "not_allowed")
    : "unknown";
  if (workspaceMatch === "allowed") return { classification: "corporate", reason: "allowed_workspace", workspaceMatch };
  if (account.workspaceType === "personal") {
    return {
      classification: "personal",
      reason: domainIsCorporate(account.emailDomain, policy.corporate_domains) ? "personal_plan_with_corporate_email" : "personal_plan",
      workspaceMatch,
    };
  }
  if (account.emailDomain && CONSUMER_EMAIL_DOMAINS.has(account.emailDomain)) {
    return { classification: "personal", reason: "consumer_email_domain", workspaceMatch };
  }
  if (workspaceMatch === "not_allowed") return { classification: "personal", reason: "workspace_not_allowed", workspaceMatch };
  if (account.emailDomain && policy.corporate_domains.length) {
    return domainIsCorporate(account.emailDomain, policy.corporate_domains)
      ? { classification: "corporate", reason: "corporate_email_domain", workspaceMatch }
      : { classification: "personal", reason: "non_corporate_email_domain", workspaceMatch };
  }
  if (account.emailDomain) return { classification: "unknown", reason: "no_corporate_domains_configured", workspaceMatch };
  return { classification: "unknown", reason: "account_not_visible", workspaceMatch };
}

/** What the account rule says for this verdict, before the protection mode applies. */
export function accountRuleAction(app: AccountApp, verdict: AccountVerdict, policy: AccountPolicy): PersonalAccountAction {
  if (verdict.classification === "personal") return policy.personal_account_actions[app] || "allow";
  if (verdict.classification === "unknown") return policy.unknown_account_action === "warn" ? "warn" : "allow";
  return "allow";
}

/**
 * The action for this verdict under the app's protection mode: Monitor records only (allow), Mask turns a block into
 * a warning, Block applies the rule. The old two-value mode is accepted: enforce is Block, discovery is Monitor.
 */
export function accountPolicyAction(
  app: AccountApp,
  verdict: AccountVerdict,
  policy: AccountPolicy,
  protectionMode: string,
): PersonalAccountAction {
  const action = accountRuleAction(app, verdict, policy);
  const mode = String(protectionMode || "").toLowerCase();
  if (mode === "block" || mode === "enforce") return action;
  if (mode === "mask") return action === "block" ? "warn" : action;
  return "allow";
}

/** Hex SHA-256 of the tenant id and the lowercased local part (salted so hashes do not match across tenants). */
export async function hashLocalPart(tenantId: string, localPart: string): Promise<string> {
  if (!localPart) return "";
  try {
    const bytes = new TextEncoder().encode(`${tenantId}:${localPart.toLowerCase()}`);
    const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
    return Array.from(new Uint8Array(digest)).map((item) => item.toString(16).padStart(2, "0")).join("");
  } catch {
    return "";
  }
}

/** The telemetry fields for a detection: domain, hashed local part, type, method and verdict. No token, no id. */
export async function accountTelemetryFields(
  account: DetectedAccount,
  verdict: AccountVerdict,
  action: PersonalAccountAction,
  tenantId: string,
): Promise<Record<string, string>> {
  return {
    account_app: account.app,
    account_email_domain: account.emailDomain,
    account_email_local_hash: await hashLocalPart(tenantId, account.emailLocalPart),
    account_workspace_type: account.workspaceType,
    account_detection_method: account.method,
    account_classification: verdict.classification,
    account_classification_reason: verdict.reason,
    account_workspace_match: verdict.workspaceMatch,
    account_policy_action: action,
  };
}

export function accountAppLabel(app: AccountApp): string {
  return ACCOUNT_PROBES.find((spec) => spec.app === app)?.label || app;
}
