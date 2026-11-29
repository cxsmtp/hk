// What the extension may put in telemetry. File content (a text preview, the bytes, OCR text) and full pasted or
// prompt text are sent only on the evaluation call, where the server reads them in memory; telemetry carries the
// structural fields of a file (name, size, type, a content hash) and redacted previews.

const SECRET_PATTERNS: RegExp[] = [
  /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9_\-./+=]{12,}/gi,
  /\b(?:api[_-]?key|access[_-]?token|secret|password|passwd|pwd|token|private[_-]?key|aws_secret_access_key|aws_access_key_id)\b\s*[:=]\s*['"]?[^\s'"]{6,}/gi,
];

/** A preview that may leave the page in telemetry: secrets, emails and long numbers masked, and bounded. */
export function redactSensitivePreview(value: unknown, maxChars = 400): string {
  let text = String(value ?? "");
  if (!text) return "";
  for (const pattern of SECRET_PATTERNS) {
    text = text.replace(pattern, "[secret]");
  }
  return text
    .replace(/\b[\w.+-]+@[\w.-]+\.\w+\b/g, "[email]")
    .replace(/\b(?:\d[ -]?){9,19}\b/g, "[number]")
    .slice(0, maxChars);
}

/** Fields of a file entry that hold its content: never sent in telemetry. */
export const FILE_CONTENT_KEYS = new Set([
  "text_preview",
  "text",
  "content",
  "content_b64",
  "content_base64",
  "file_base64",
  "image_b64",
  "image_base64",
  "bytes",
  "raw",
  "raw_text",
  "ocr_text",
  "ocr_text_preview",
  "extracted_text",
  "content_preview",
  "preview",
  "file_text",
  "file_content",
  "pasted_text",
]);

/** Top-level payload fields that hold full text: never sent in telemetry. */
const RAW_TEXT_KEYS = new Set(["raw_prompt", "prompt_text", "pasted_text", "raw_text", "output_text", "response_text"]);
const PREVIEW_KEYS = [
  "prompt_preview_redacted",
  "copied_text_preview_redacted",
  "output_text_preview_redacted",
  "selected_text_preview_redacted",
];

/** File metadata for telemetry: the structural fields only (content fields dropped, the content hash kept). */
export function stripFileContentForTelemetry(items: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(items)) return [];
  return items
    .filter((item): item is Record<string, unknown> => !!item && typeof item === "object")
    .map((item) => {
      const out: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(item)) {
        if (FILE_CONTENT_KEYS.has(key)) continue;
        if ((key === "name" || key === "filename") && typeof value === "string") {
          out[key] = redactSensitivePreview(value, 255);
          continue;
        }
        out[key] = value;
      }
      return out;
    });
}

function sanitizeContext(context: unknown): unknown {
  if (!context || typeof context !== "object" || Array.isArray(context)) return context;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(context as Record<string, unknown>)) {
    if (RAW_TEXT_KEYS.has(key) || FILE_CONTENT_KEYS.has(key)) continue;
    out[key] = PREVIEW_KEYS.includes(key) ? redactSensitivePreview(value) : value;
  }
  return out;
}

/** A telemetry payload with no raw content: file content and full texts removed, previews redacted. */
export function sanitizeTelemetryPayload(payload: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload || {})) {
    if (RAW_TEXT_KEYS.has(key)) continue;
    if (key === "file_meta") {
      out.file_meta = stripFileContentForTelemetry(value);
      continue;
    }
    if (PREVIEW_KEYS.includes(key)) {
      out[key] = redactSensitivePreview(value);
      continue;
    }
    if (key === "source_context" || key === "copy_context" || key === "paste_context") {
      out[key] = sanitizeContext(value);
      continue;
    }
    out[key] = value;
  }
  return out;
}

/** Hex SHA-256 of a text or bytes, or "" when Web Crypto is not available. */
export async function sha256Hex(value: string | ArrayBuffer | Uint8Array): Promise<string> {
  try {
    const bytes = typeof value === "string"
      ? new TextEncoder().encode(value)
      : value instanceof Uint8Array ? value : new Uint8Array(value);
    const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
    return Array.from(new Uint8Array(digest)).map((item) => item.toString(16).padStart(2, "0")).join("");
  } catch {
    return "";
  }
}
