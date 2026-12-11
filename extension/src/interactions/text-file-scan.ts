/**
 * Text files people attach to AI sites (.env, keys, code, configuration, logs, CSV...) are checked in full.
 *
 * A file is read as text when its MIME type is textual or its name is a known text format: browsers give most of these
 * an empty or generic type (application/octet-stream, application/x-x509-ca-cert...), so the MIME type alone missed
 * them. The first DOCUMENT_TEXT_MAX_CHARS characters go to the server check as they are; the rest is scanned here in
 * overlapping chunks with the built-in detectors (redaction.ts) and the policy's patterns, and the passages around
 * what they find go to the server as well, so the server sees every value the local scan found. A file larger than
 * TEXT_FILE_SCAN_MAX_BYTES, or one that cannot be read or is not really text, is content that could not be checked
 * (the server then marks it unverified and the policy's unknown-content action applies: a justification in Block and
 * Mask mode).
 */

import { findSensitiveSpans, type RedactionCategory } from "../redaction";

/** Text files up to this size are read and checked in full. */
export const TEXT_FILE_SCAN_MAX_BYTES = 20 * 1024 * 1024;
/** Characters per local scan chunk, and how much consecutive chunks overlap (a value cut at a chunk edge is still found). */
export const TEXT_SCAN_CHUNK_CHARS = 64_000;
export const TEXT_SCAN_OVERLAP_CHARS = 1_024;
/** Characters kept on each side of a local finding in the passage sent to the server. */
const EXCERPT_CONTEXT_CHARS = 120;
/** At most this many passages, and characters in them, per file. */
const EXCERPT_MAX_COUNT = 400;
const EXCERPT_MAX_CHARS = 60_000;

const TEXT_EXTENSIONS = new Set([
  "txt", "text", "md", "markdown", "rst", "csv", "tsv", "log", "json", "jsonl", "ndjson", "ipynb", "xml", "yaml", "yml",
  "toml", "ini", "cfg", "conf", "config", "properties", "env", "pem", "key", "crt", "cer", "pub", "csr", "sql", "ts",
  "tsx", "js", "jsx", "mjs", "cjs", "py", "java", "go", "rb", "php", "cs", "sh", "bash", "zsh", "ps1", "bat", "cmd",
  "tf", "tfvars", "hcl", "c", "h", "cc", "cpp", "hpp", "rs", "kt", "kts", "swift", "scala", "r", "pl", "lua", "dart",
  "vue", "svelte", "html", "htm", "css", "scss", "graphql", "gql", "proto", "gradle", "dockerfile", "makefile", "mk",
  "htaccess", "npmrc", "pypirc", "netrc", "pgpass", "gitconfig", "editorconfig", "svg", "eml", "vcf", "ics", "srt",
  "vtt", "tex", "bib", "diff", "patch",
]);
const TEXT_FILE_NAMES = new Set(["dockerfile", "makefile", "jenkinsfile", "procfile", "gemfile", "rakefile", "vagrantfile"]);
// Textual application/* types (exact subtypes: "openxmlformats" Office files are ZIP archives, not text).
const TEXT_MIME_PATTERN =
  /^(?:application|text)\/(?:json|xml|yaml|x-yaml|csv|javascript|ecmascript|x-javascript|x-sh|x-shellscript|x-python|x-python-code|sql|x-sql|toml|x-toml|x-pem-file|x-x509-ca-cert|pkix-cert|x-httpd-php|x-ipynb\+json|x-subrip|x-ndjson|jsonl|x-ruby|x-perl|x-tex)$|\+(?:json|xml|yaml)$/;

function extensionOf(name: string): string {
  const lower = String(name || "").toLowerCase().split(/[\\/]/).pop() || "";
  if (lower.startsWith(".env") || lower.endsWith(".env")) return "env";
  const dot = lower.lastIndexOf(".");
  if (dot < 0) return TEXT_FILE_NAMES.has(lower) ? lower : "";
  return lower.slice(dot + 1);
}

/** Whether a file is read as text: a textual MIME type, or a known text format by its name. */
export function isTextLikeFile(name: string, type: string): boolean {
  const mime = String(type || "").toLowerCase();
  if (mime.startsWith("text/")) return true;
  if (TEXT_MIME_PATTERN.test(mime.split(";")[0].trim())) return true;
  const ext = extensionOf(name);
  return Boolean(ext) && TEXT_EXTENSIONS.has(ext);
}

/** Whether decoded text is really binary (a DER key, an image renamed .txt): NUL or control characters. */
export function looksBinary(text: string): boolean {
  const sample = text.slice(0, 8192);
  if (!sample) return false;
  let control = 0;
  for (let index = 0; index < sample.length; index += 1) {
    const code = sample.charCodeAt(index);
    if (code === 0) return true;
    if (code < 9 || (code > 13 && code < 32) || code === 0xfffd) control += 1;
  }
  return control / sample.length > 0.02;
}

export type LocalScanResult = {
  /** Characters scanned (the whole text). */
  scannedChars: number;
  /** Findings per category over the whole text. */
  categories: Partial<Record<RedactionCategory, number>>;
  /** Passages around the findings, for the server to check. */
  excerpts: string[];
  /** False when there were more findings than passages kept (the categories still count them all). */
  excerptsComplete: boolean;
};

/** Scans text from `from` to the end in overlapping chunks with the built-in detectors and the policy's patterns. */
export function scanTextInChunks(text: string, from = 0, policyPatterns: string[] = []): LocalScanResult {
  const categories: Partial<Record<RedactionCategory, number>> = {};
  const excerpts: string[] = [];
  let excerptChars = 0;
  let excerptsComplete = true;
  const seen = new Set<number>();
  const start = Math.max(0, Math.min(from, text.length));
  for (let chunkStart = start; chunkStart < text.length; chunkStart += TEXT_SCAN_CHUNK_CHARS - TEXT_SCAN_OVERLAP_CHARS) {
    const chunkEnd = Math.min(text.length, chunkStart + TEXT_SCAN_CHUNK_CHARS);
    const chunk = text.slice(chunkStart, chunkEnd);
    for (const span of findSensitiveSpans(chunk, policyPatterns)) {
      const absolute = chunkStart + span.start;
      if (seen.has(absolute)) continue; // found again in the overlap
      seen.add(absolute);
      categories[span.category] = (categories[span.category] || 0) + 1;
      const excerpt = text.slice(Math.max(0, absolute - EXCERPT_CONTEXT_CHARS), chunkStart + span.end + EXCERPT_CONTEXT_CHARS);
      if (excerpts.length >= EXCERPT_MAX_COUNT || excerptChars + excerpt.length > EXCERPT_MAX_CHARS) {
        excerptsComplete = false;
        continue;
      }
      excerpts.push(excerpt);
      excerptChars += excerpt.length;
    }
    if (chunkEnd >= text.length) break;
  }
  return { scannedChars: text.length - start, categories, excerpts, excerptsComplete };
}

/**
 * The fields of a file's entry for its text: the head as text_preview, the passages around local findings after it,
 * and how the rest was checked. `headChars` is how much is sent as it is.
 */
export function textPreviewFields(text: string, headChars: number, policyPatterns: string[] = []): Record<string, unknown> {
  const head = text.slice(0, Math.max(0, headChars));
  if (text.length <= head.length) {
    return { text_preview: text, text_preview_truncated: false, text_chars: text.length };
  }
  const scan = scanTextInChunks(text, Math.max(0, head.length - TEXT_SCAN_OVERLAP_CHARS), policyPatterns);
  const preview = scan.excerpts.length ? `${head}\n…\n${scan.excerpts.join("\n…\n")}` : head;
  return {
    text_preview: preview,
    text_preview_truncated: true,
    text_chars: text.length,
    local_scan: {
      complete: true,
      method: "chunked_builtin_detectors",
      chunk_chars: TEXT_SCAN_CHUNK_CHARS,
      overlap_chars: TEXT_SCAN_OVERLAP_CHARS,
      scanned_from: Math.max(0, head.length - TEXT_SCAN_OVERLAP_CHARS),
      scanned_chars: scan.scannedChars,
      categories: scan.categories,
      excerpts: scan.excerpts.length,
      excerpts_complete: scan.excerptsComplete,
    },
  };
}

/** Decodes a text file: UTF-8 (or UTF-16 with a byte-order mark). */
export function decodeTextBytes(bytes: Uint8Array): string {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes.subarray(2));
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes.subarray(2));
  return new TextDecoder("utf-8").decode(bytes);
}

/**
 * The entry fields for a text-like file: its whole text checked (head to the server, the rest scanned here), or why it
 * could not be checked (content_not_sent_reason: the server then counts it as unknown content).
 */
export async function textFileEntryFields(
  file: File,
  headChars: number,
  policyPatterns: string[] = [],
): Promise<Record<string, unknown>> {
  const size = Number(file.size || 0);
  if (size > TEXT_FILE_SCAN_MAX_BYTES) {
    return { content_not_sent_reason: "too_large_to_check", content_unchecked: true };
  }
  let text: string;
  try {
    text = decodeTextBytes(new Uint8Array(await file.arrayBuffer()));
  } catch {
    return { content_not_sent_reason: "unreadable_in_browser", content_unchecked: true };
  }
  if (looksBinary(text)) {
    return { content_not_sent_reason: "not_text", content_unchecked: true };
  }
  return { ...textPreviewFields(text, headChars, policyPatterns), inline_text_preview: true, inline_text_source: "text_local" };
}
