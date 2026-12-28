/**
 * Hawk AI Deceive (HK-00.03.82, apps/api/app/api/routers/deception.py): decoy MCP tools and decoy AI credentials.
 *
 * A decoy is something nobody has a reason to use: a tool no workflow calls, an application key or agent token no
 * system was given. Using one is a high-confidence sign of an agent or person exploring where it should not. A decoy
 * never harms whoever uses it: a decoy tool answers with harmless text, a decoy credential is refused like any unknown
 * one. Types and small helpers the page and its tests share.
 */

export type DecoyKind = "mcp_tool" | "gateway_app_key" | "capability_token";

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

export type DeceptionSummary = { activeDecoys: number; hits7d: number; alerts7d: number };

export const DECOY_KINDS: ReadonlyArray<{ id: DecoyKind; label: string; help: string }> = [
  { id: "mcp_tool", label: "Decoy MCP tool", help: "Added to the tools agents see through the Hawk MCP proxy, for servers the proxy has registered. A call never reaches the MCP server: by default it gets a \"temporarily unavailable\" error after a short delay." },
  { id: "gateway_app_key", label: "Decoy application key", help: "Looks like a Hawk application key. Refused like any unknown key; its use is recorded. Place it where only an intruder would look." },
  { id: "capability_token", label: "Decoy agent token", help: "Looks like an agent capability token. Refused like any unknown token; its use is recorded." },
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
  if (hit.mcpServerId) return `MCP server ${hit.mcpServerId}${hit.sessionId ? ` · session ${hit.sessionId}` : ""}`;
  return hit.route || hit.channel;
}
