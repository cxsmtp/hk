/**
 * A refused API call. `message` is a sentence a person can read (never the raw JSON); `body` keeps the API's answer
 * as it came, for the code that reads its fields (errorBody, errorMessageFrom, refusalFrom, connectionRefusal).
 */
export class ApiError extends Error {
  readonly status: number;
  readonly body: string;
  readonly code: string;
  readonly detail: unknown;

  constructor(status: number, body: string) {
    const parsed = parseBody(body);
    super(apiErrorMessage(status, body));
    this.name = "ApiError";
    this.status = status;
    this.body = body;
    this.detail = parsed && typeof parsed === "object" ? (parsed as { detail?: unknown }).detail : undefined;
    this.code = codeOf(parsed);
  }

  /** String(error) in a toast reads as the sentence, not "ApiError: …". */
  override toString(): string {
    return this.message;
  }
}

const STATUS_MESSAGES: Record<number, string> = {
  400: "The request was not accepted.",
  401: "Your session has ended. Sign in again.",
  403: "You do not have access to this.",
  404: "Not found.",
  409: "This changed somewhere else in the meantime. Reload and try again.",
  413: "That is too large to send.",
  422: "Some of the values are not valid.",
  429: "Too many requests. Wait a moment and try again.",
  503: "Hawk AI is not available right now. Try again in a moment.",
};
const SERVER_MESSAGE = "Something went wrong on the server. Try again; if it keeps happening, the details are in its log.";
const MAX_MESSAGE = 400;

function parseBody(text: string): unknown {
  const raw = String(text || "").trim();
  if (!raw || (raw[0] !== "{" && raw[0] !== "[")) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function codeOf(parsed: unknown): string {
  if (!parsed || typeof parsed !== "object") return "";
  const body = parsed as { code?: unknown; detail?: unknown };
  if (body.detail && typeof body.detail === "object" && !Array.isArray(body.detail)) {
    const code = (body.detail as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return typeof body.code === "string" ? body.code : "";
}

function clip(text: string): string {
  const value = text.replace(/\s+/g, " ").trim();
  return value.length > MAX_MESSAGE ? `${value.slice(0, MAX_MESSAGE - 1)}…` : value;
}

function fieldName(loc: unknown): string {
  if (!Array.isArray(loc)) return "";
  const parts = loc.filter((part) => typeof part === "string" && !["body", "query", "path", "header"].includes(part));
  const last = String(parts[parts.length - 1] ?? "");
  return last.replace(/_/g, " ");
}

/** FastAPI's 422 list: "name: Field required; email: value is not a valid email address". */
function validationMessage(items: unknown[]): string {
  const lines = items.slice(0, 3).map((item) => {
    if (!item || typeof item !== "object") return "";
    const { loc, msg } = item as { loc?: unknown; msg?: unknown };
    const field = fieldName(loc);
    const text = typeof msg === "string" ? msg : "";
    return field && text ? `${field}: ${text}` : text;
  }).filter(Boolean);
  if (!lines.length) return "";
  return `Check the values given. ${lines.join("; ")}${items.length > 3 ? "; …" : ""}`;
}

function humanCode(code: string): string {
  const words = code.replace(/[._-]+/g, " ").trim();
  return words ? `${words[0].toUpperCase()}${words.slice(1)}.` : "";
}

function fromDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return validationMessage(detail);
  if (detail && typeof detail === "object") {
    const record = detail as { message?: unknown; error?: unknown; detail?: unknown; reason?: unknown; code?: unknown };
    for (const value of [record.message, record.error, record.detail, record.reason]) {
      if (typeof value === "string" && value.trim()) return value;
    }
    if (typeof record.code === "string") return humanCode(record.code);
  }
  return "";
}

function fallbackFor(status: number): string {
  if (status >= 500 && status !== 503) return SERVER_MESSAGE;
  return STATUS_MESSAGES[status] ?? (status ? `The request failed (${status}).` : "The request failed.");
}

/** A readable sentence for an API refusal: its detail, message or error, the fields a 422 names, or one per status. */
export function apiErrorMessage(status: number, text: string): string {
  const raw = String(text || "").trim();
  const parsed = parseBody(raw);
  if (parsed && typeof parsed === "object") {
    const body = parsed as { detail?: unknown; message?: unknown; error?: unknown };
    const message = fromDetail(body.detail) || fromDetail(body.error) || fromDetail(body.message);
    return message ? clip(message) : fallbackFor(status);
  }
  // Plain text is kept; an HTML error page (a proxy's) or nothing gets the status's sentence.
  if (!raw || raw.startsWith("<") || parsed !== null || raw[0] === "{" || raw[0] === "[") return fallbackFor(status);
  if (status >= 500 && status !== 503) return SERVER_MESSAGE;
  return clip(raw);
}

/** The API's answer as it came (for code that reads its fields), or the error's message. */
export function errorBody(error: unknown): string {
  if (error instanceof ApiError) return error.body || error.message;
  if (error instanceof Error) return error.message;
  return String(error ?? "");
}

/** The readable message of any error a page catches. */
export function errorText(error: unknown, fallback = "Something went wrong."): string {
  if (error instanceof Error) return error.message || fallback;
  const value = String(error ?? "").trim();
  return value ? apiErrorMessage(0, value) : fallback;
}
