/**
 * Hawk AI Deceive (HK-00.03.82, apps/api/app/api/routers/deception.py): decoy MCP tools and decoy AI credentials.
 *
 * A decoy is something nobody has a reason to use: a tool no workflow calls, an application key or agent token no
 * system was given. Using one is a high-confidence sign of an agent or person exploring where it should not. A decoy
 * never harms whoever uses it: a decoy tool answers with harmless text, a decoy credential is refused like any unknown
 * one. Types and small helpers the page and its tests share.
 *
 * HK-00.03.84: context canaries (a value planted in an AI's own context, looked for in prompts and answers) and
 * containment (end the MCP session, revoke the application key, isolate the agent), run only when approved.
 */

export type DecoyKind = "mcp_tool" | "gateway_app_key" | "capability_token" | "context_canary";

export type CanaryFormat = "document_id" | "api_key" | "cloud_key";

export type Decoy = {
  id: string;
  kind: DecoyKind;
  name: string;
  description: string;
  status: "active" | "retired";
  mode: "monitor" | "contain";
  secretPrefix: string | null;
  hitCount: number;
  lastHitAt: string | null;
  createdAt: string | null;
  retiredAt: string | null;
  rotatedAt: string | null;
  rotationCount: number;
  config?: {
    input_schema?: Record<string, unknown>;
    delay_ms?: number;
    reply?: ReplyKind;
    stub_text?: string;
    title?: string;
    annotations?: Record<string, boolean>;
    mcp_server_ids?: string[];
    ai_system_ids?: string[];
    format?: CanaryFormat;
  };
  placements?: { id: string; location: string; note: string; placedBy: string | null; placedAt: string | null }[];
};

export type DecoyHit = {
  id: string;
  decoyId: string;
  decoyName: string;
  decoyKind: DecoyKind;
  observedAt: string | null;
  channel: string;
  sessionId: string | null;
  agentIdentityId: string | null;
  userId: string | null;
  machineId: string | null;
  aiSystemId: string | null;
  appKeyPrefix: string | null;
  mcpServerId: string | null;
  clientApp: string | null;
  ip: string | null;
  userAgent: string | null;
  route: string | null;
  argsDigest: string | null;
  argsKeys: string[];
  confidence: number;
  allowlisted: boolean;
  alerted: boolean;
  findingId: string | null;
  evidenceNodeId: string | null;
};

export type AllowlistEntry = {
  id: string;
  kind: "agent_identity" | "gateway_app_key" | "ip_cidr";
  value: string;
  note: string;
  createdAt: string | null;
  decoyId?: string | null;
  expiresAt?: string | null;
};

/** What a decoy tool answers: a neutral "temporarily unavailable" tool error (the default), or your own text. */
export type ReplyKind = "unavailable" | "text";

export const REPLY_KINDS: ReadonlyArray<{ id: ReplyKind; label: string; help: string }> = [
  { id: "unavailable", label: "Temporarily unavailable (recommended)", help: "A tool error: \"The service is temporarily unavailable. Try again later.\" It claims nothing happened, so no one acts on a fake success." },
  { id: "text", label: "My own text", help: "A reply you write. It must not pretend work was done that someone could act on." },
];

export const DEFAULT_REPLY_TEXT = "The service is temporarily unavailable. Try again later.";

/** At most a year ahead; an empty value means the entry does not expire. */
export const MAX_ALLOWLIST_DAYS = 366;

/** What is wrong with an allowlist entry's expiry ("" when fine). `now` is for tests. */
export function allowExpiryProblem(value: string, now: Date = new Date()): string {
  if (!value.trim()) return "";
  const at = new Date(value);
  if (Number.isNaN(at.getTime())) return "The expiry is not a valid date.";
  if (at.getTime() <= now.getTime()) return "The expiry is in the past.";
  if (at.getTime() - now.getTime() > MAX_ALLOWLIST_DAYS * 86_400_000) return `The expiry is at most ${MAX_ALLOWLIST_DAYS} days ahead.`;
  return "";
}

export type DeceptionSummary = { activeDecoys: number; hits7d: number; alerts7d: number; pendingContainment?: number };

export type ContainmentKind = "end_mcp_session" | "revoke_app_key" | "isolate_agent" | "release_agent";

export type ContainmentAction = {
  id: string;
  hitId: string | null;
  decoyId: string | null;
  action: ContainmentKind;
  label: string;
  target: string;
  status: "pending_approval" | "approving" | "succeeded" | "failed" | "rejected";
  reason: string;
  requestedBy: string | null;
  proposedByHawk: boolean;
  decidedBy: string | null;
  decidedAt: string | null;
  requestedAt: string | null;
  result: { done?: boolean; note?: string };
  evidenceNodeId: string | null;
};

export type ContainmentOption = { action: ContainmentKind; label: string; target: string };

/** What each containment action does, in plain words, and whether it can be undone. */
export const CONTAINMENT_HELP: Record<ContainmentKind, string> = {
  end_mcp_session: "Ends the MCP session the touch came through. The agent must open a new session, which Hawk AI checks again.",
  revoke_app_key: "Revokes the application key that made the call. Every system using that key stops working until it gets a new key. Cannot be undone.",
  isolate_agent: "Isolates the agent: it can no longer open MCP sessions or act. Can be released later.",
  release_agent: "Releases an isolated agent so it can work again.",
};

export function containmentStatusLabel(status: ContainmentAction["status"]): string {
  return { pending_approval: "Waiting for approval", approving: "Running", succeeded: "Done", failed: "Failed", rejected: "Rejected" }[status] ?? status;
}

export const CANARY_FORMATS: ReadonlyArray<{ id: CanaryFormat; label: string; help: string }> = [
  { id: "document_id", label: "Document reference (recommended)", help: "Like DOC-7Q4K-M2XD-9RTA. Reads as an internal reference, so it is copied along with the text around it, and the browser extension's masking does not remove it." },
  { id: "api_key", label: "API key", help: "Like sk_live_… . Tempting to an intruder; the browser extension may mask it before Hawk sees it, so it is found mainly by the AI gateway." },
  { id: "cloud_key", label: "Cloud access key id", help: "Like AKIA… . Tempting to an intruder; may also be masked by the browser extension." },
];

/** Where a canary was seen, in plain words. */
export const CHANNEL_LABELS: Record<string, string> = {
  "gateway.prompt": "In a prompt sent through the AI gateway",
  "gateway.response": "In an AI's answer, through the AI gateway",
  "browser.prompt": "In a prompt typed into an AI app (browser extension)",
  "desktop.prompt": "In a prompt typed into a desktop AI app",
  "mcp.arguments": "In what an agent passed to an MCP tool (Hawk MCP proxy)",
  "mcp.result": "In what an MCP tool answered an agent (Hawk MCP proxy)",
  mcp_proxy: "Hawk MCP proxy",
};

export const DECOY_KINDS: ReadonlyArray<{ id: DecoyKind; label: string; help: string }> = [
  { id: "mcp_tool", label: "Decoy MCP tool", help: "Added to the tools agents see through the Hawk MCP proxy, for servers the proxy has registered. A call never reaches the MCP server: by default it gets a \"temporarily unavailable\" error after a short delay." },
  { id: "gateway_app_key", label: "Decoy application key", help: "Looks like a Hawk application key. Refused like any unknown key; its use is recorded. Place it where only an intruder would look." },
  { id: "capability_token", label: "Decoy agent token", help: "Looks like an agent capability token. Refused like any unknown token; its use is recorded." },
  { id: "context_canary", label: "Context canary", help: "A made-up value you plant in an AI's own context: a system prompt, a retrieval document, an agent's memory. Hawk looks for it in prompts and answers (AI gateway, browser extension, desktop agent) and in MCP tool calls and their results (Hawk MCP proxy). Seen in a prompt, someone copied that context out; seen in an answer, an AI was made to reveal it." },
];

export const ALLOWLIST_KINDS: ReadonlyArray<{ id: AllowlistEntry["kind"]; label: string; placeholder: string }> = [
  { id: "agent_identity", label: "Agent", placeholder: "Agent identity id (e.g. your red-team agent)" },
  { id: "gateway_app_key", label: "Application key", placeholder: "Key prefix, hk_app_ and 12 characters" },
  { id: "ip_cidr", label: "Address range", placeholder: "10.0.0.0/24 (no wider than /16, or /48 for IPv6)" },
];

export const MAX_DELAY_MS = 5000;
const TOOL_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

export function decoyKindLabel(kind: string): string {
  return DECOY_KINDS.find((k) => k.id === kind)?.label ?? kind;
}

/** What is wrong with a new decoy tool, or "" when it can be sent (the API checks again). */
export function toolProblem(name: string, description: string, delayMs: number, schemaText: string): string {
  if (!TOOL_NAME.test(name.trim())) return "The tool name starts with a letter and has up to 64 letters, digits, dots, hyphens or underscores.";
  if (!description.trim()) return "Describe the tool as an agent would see it: make it tempting.";
  if (!Number.isFinite(delayMs) || delayMs < 0 || delayMs > MAX_DELAY_MS) return `The delay is 0 to ${MAX_DELAY_MS} milliseconds.`;
  if (schemaText.trim()) {
    try {
      const schema = JSON.parse(schemaText);
      if (!schema || typeof schema !== "object" || Array.isArray(schema) || schema.type !== "object") return 'The input schema is a JSON object with "type": "object".';
    } catch {
      return "The input schema is not valid JSON.";
    }
  }
  return "";
}

/** Who touched the decoy, in a line: the agent, the person, the AI system, the key, the address. */
export function hitWho(hit: DecoyHit): string {
  const parts = [
    hit.agentIdentityId ? `agent ${hit.agentIdentityId}` : "",
    hit.userId ? `user ${hit.userId}` : "",
    hit.aiSystemId ? `AI system ${hit.aiSystemId}` : "",
    hit.appKeyPrefix ? `key ${hit.appKeyPrefix}…` : "",
    hit.clientApp ? hit.clientApp : "",
    hit.ip ? hit.ip : "",
  ].filter(Boolean);
  return parts.length ? parts.join(" · ") : "unknown caller";
}

/** Where the decoy was touched: the MCP server or the route. */
export function hitWhere(hit: DecoyHit): string {
  if (hit.decoyKind === "context_canary" && CHANNEL_LABELS[hit.channel]) {
    return `${CHANNEL_LABELS[hit.channel]}${hit.mcpServerId ? ` · MCP server ${hit.mcpServerId}` : ""}${hit.sessionId ? ` · session ${hit.sessionId}` : ""}`;
  }
  if (hit.mcpServerId) return `MCP server ${hit.mcpServerId}${hit.sessionId ? ` · session ${hit.sessionId}` : ""}`;
  return hit.route || hit.channel;
}
