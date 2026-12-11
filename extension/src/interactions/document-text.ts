/**
 * Text from the documents people attach to AI sites (PDF, Word, PowerPoint, Excel), read in the browser so the file's
 * content is checked, not only its name. Dependency-free and best effort: a document whose text cannot be read here is
 * sent as bytes to the server check when it is small enough, and otherwise counts as content that could not be
 * checked (the policy's unknown-content action applies).
 */

/** Documents up to this size are read in the browser. */
export const DOCUMENT_TEXT_MAX_FILE_BYTES = 25 * 1024 * 1024;
/** At most this much text is sent as it is to the server check per file (the rest is scanned in the browser). */
export const DOCUMENT_TEXT_MAX_CHARS = 100_000;
/** At most this much text is read from one document. */
export const DOCUMENT_TEXT_SCAN_MAX_CHARS = 20 * 1024 * 1024;

/**
 * Formats the browser does not read but the server does (archives, legacy Office, OpenDocument, RTF): their bytes go
 * to the server check when they fit in the request; otherwise they are content that could not be checked.
 */
export function serverExtractedKind(name: string, type: string): "zip" | "legacy_office" | "opendocument" | "rtf" | "" {
  const lowerName = String(name || "").toLowerCase();
  const lowerType = String(type || "").toLowerCase();
  if (/\.zip$/.test(lowerName) || lowerType.includes("zip")) return "zip";
  if (/\.(?:doc|dot|xls|xlt|ppt|pps|pot)$/.test(lowerName) || lowerType === "application/msword"
    || lowerType === "application/vnd.ms-excel" || lowerType === "application/vnd.ms-powerpoint") return "legacy_office";
  if (/\.(?:odt|ods|odp)$/.test(lowerName) || lowerType.includes("opendocument")) return "opendocument";
  if (/\.rtf$/.test(lowerName) || lowerType.includes("rtf")) return "rtf";
  return "";
}

function readUint16(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readUint32(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

async function decompress(bytes: Uint8Array, format: "deflate-raw" | "deflate"): Promise<Uint8Array | null> {
  const Decompression = globalThis.DecompressionStream;
  if (typeof Decompression !== "function") return null;
  try {
    const body = new Response(new Uint8Array(bytes)).body;
    if (!body) return null;
    const stream = body.pipeThrough(new Decompression(format));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  } catch {
    return null;
  }
}

export function inflateRaw(bytes: Uint8Array): Promise<Uint8Array | null> {
  return decompress(bytes, "deflate-raw");
}

type ZipEntryRecord = { name: string; method: number; compressedSize: number; localOffset: number };

function centralDirectoryEntries(bytes: Uint8Array): ZipEntryRecord[] | null {
  // End of central directory: the last 22 bytes, or up to 64 KiB earlier when the archive has a comment.
  const floor = Math.max(0, bytes.length - 22 - 0xffff);
  let eocd = -1;
  for (let offset = bytes.length - 22; offset >= floor; offset -= 1) {
    if (readUint32(bytes, offset) === 0x06054b50) {
      eocd = offset;
      break;
    }
  }
  if (eocd < 0) return null;
  const count = readUint16(bytes, eocd + 10);
  let offset = readUint32(bytes, eocd + 16);
  const decoder = new TextDecoder();
  const entries: ZipEntryRecord[] = [];
  for (let index = 0; index < count; index += 1) {
    if (offset + 46 > bytes.length || readUint32(bytes, offset) !== 0x02014b50) return entries.length ? entries : null;
    const method = readUint16(bytes, offset + 10);
    const compressedSize = readUint32(bytes, offset + 20);
    const nameLength = readUint16(bytes, offset + 28);
    const extraLength = readUint16(bytes, offset + 30);
    const commentLength = readUint16(bytes, offset + 32);
    const localOffset = readUint32(bytes, offset + 42);
    const name = decoder.decode(bytes.subarray(offset + 46, offset + 46 + nameLength));
    entries.push({ name, method, compressedSize, localOffset });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

function localHeaderEntries(bytes: Uint8Array): ZipEntryRecord[] {
  const entries: ZipEntryRecord[] = [];
  const decoder = new TextDecoder();
  let offset = 0;
  while (offset + 30 <= bytes.length && readUint32(bytes, offset) === 0x04034b50) {
    const flags = readUint16(bytes, offset + 6);
    const method = readUint16(bytes, offset + 8);
    const compressedSize = readUint32(bytes, offset + 18);
    const nameLength = readUint16(bytes, offset + 26);
    const extraLength = readUint16(bytes, offset + 28);
    const name = decoder.decode(bytes.subarray(offset + 30, offset + 30 + nameLength));
    if ((flags & 0x08) !== 0 || compressedSize <= 0) break;
    entries.push({ name, method, compressedSize, localOffset: offset });
    offset += 30 + nameLength + extraLength + compressedSize;
  }
  return entries;
}

/**
 * The wanted entries of a ZIP archive (Office documents are ZIP archives), from its central directory, so archives
 * written with data descriptors (sizes after the data) are read too; falls back to walking the local headers.
 */
export async function readZipEntries(bytes: Uint8Array, wanted: (name: string) => boolean): Promise<Map<string, Uint8Array>> {
  const out = new Map<string, Uint8Array>();
  const records = centralDirectoryEntries(bytes) || localHeaderEntries(bytes);
  for (const record of records) {
    if (!wanted(record.name)) continue;
    const header = record.localOffset;
    if (header + 30 > bytes.length || readUint32(bytes, header) !== 0x04034b50) continue;
    const dataStart = header + 30 + readUint16(bytes, header + 26) + readUint16(bytes, header + 28);
    const dataEnd = dataStart + record.compressedSize;
    if (dataEnd > bytes.length) continue;
    const data = bytes.subarray(dataStart, dataEnd);
    if (record.method === 0) {
      out.set(record.name, data.slice());
    } else if (record.method === 8) {
      const inflated = await inflateRaw(data);
      if (inflated) out.set(record.name, inflated);
    }
  }
  return out;
}

export function xmlToText(xml: string): string {
  return xml
    .replace(/<\/(?:w:p|a:p|row|si)>/g, "\n")
    .replace(/<(?:w:tab|w:br)\b[^>]*\/?>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, "\"")
    .replace(/&apos;/g, "'")
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/\s*\n\s*/g, "\n")
    .trim();
}

export type DocumentKind = "pdf" | "docx" | "pptx" | "xlsx" | "";

export function documentKind(name: string, type: string): DocumentKind {
  const lowerName = String(name || "").toLowerCase();
  const lowerType = String(type || "").toLowerCase();
  if (lowerName.endsWith(".pdf") || lowerType.includes("pdf")) return "pdf";
  if (lowerName.endsWith(".docx") || lowerName.endsWith(".docm") || lowerType.includes("wordprocessingml")) return "docx";
  if (lowerName.endsWith(".pptx") || lowerType.includes("presentationml")) return "pptx";
  if (lowerName.endsWith(".xlsx") || lowerName.endsWith(".xlsm") || lowerType.includes("spreadsheetml")) return "xlsx";
  return "";
}

const OFFICE_PARTS: Record<"docx" | "pptx" | "xlsx", RegExp> = {
  docx: /^word\/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$/i,
  pptx: /^ppt\/(?:slides\/slide\d+|notesSlides\/notesSlide\d+)\.xml$/i,
  xlsx: /^xl\/(?:sharedStrings|worksheets\/sheet\d+)\.xml$/i,
};

export async function extractOfficeText(bytes: Uint8Array, kind: "docx" | "pptx" | "xlsx"): Promise<string> {
  const entries = await readZipEntries(bytes, (name) => OFFICE_PARTS[kind].test(name));
  const decoder = new TextDecoder();
  const names = Array.from(entries.keys()).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return names.map((name) => xmlToText(decoder.decode(entries.get(name)!))).join("\n").trim();
}

function latin1(bytes: Uint8Array): string {
  let out = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    out += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return out;
}

function latin1Bytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index += 1) out[index] = text.charCodeAt(index) & 0xff;
  return out;
}

function decodePdfLiteral(raw: string): string {
  let out = "";
  for (let index = 0; index < raw.length; index += 1) {
    const ch = raw[index];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = raw[index + 1];
    index += 1;
    if (next === undefined) break;
    if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "t") out += "\t";
    else if (next === "b" || next === "f") out += " ";
    else if (next === "\r" || next === "\n") {
      if (next === "\r" && raw[index + 1] === "\n") index += 1;
    } else if (/[0-7]/.test(next)) {
      let octal = next;
      while (octal.length < 3 && /[0-7]/.test(raw[index + 1] || "")) {
        index += 1;
        octal += raw[index];
      }
      out += String.fromCharCode(parseInt(octal, 8) & 0xff);
    } else out += next;
  }
  return out;
}

function decodePdfHex(hex: string): string {
  const clean = hex.replace(/[^0-9a-f]/gi, "");
  const padded = clean.length % 2 ? `${clean}0` : clean;
  const bytes: number[] = [];
  for (let index = 0; index < padded.length; index += 2) bytes.push(parseInt(padded.slice(index, index + 2), 16));
  // Two-byte strings whose high bytes are all zero are usually plain characters in a two-byte encoding.
  if (bytes.length >= 2 && bytes.length % 2 === 0 && bytes.every((value, index) => index % 2 === 1 || value === 0)) {
    return bytes.filter((_, index) => index % 2 === 1).map((value) => String.fromCharCode(value)).join("");
  }
  return bytes.map((value) => String.fromCharCode(value)).join("");
}

/** The text shown by a PDF content stream (Tj, TJ, ' and " operators), one line per text line. */
export function pdfContentStreamText(content: string): string {
  const out: string[] = [];
  let line = "";
  const token = /\((?:\\[\s\S]|[^\\)])*\)|<[0-9A-Fa-f\s]*>|\[|\]|\b(?:Tj|TJ|Td|TD|Tm|ET|BT)\b|T\*|'|"/g;
  let inArray = false;
  let pending: string[] = [];
  let match: RegExpExecArray | null;
  // Nested parentheses in a literal are balanced in valid PDFs; this simple form covers the common case.
  while ((match = token.exec(content)) !== null) {
    const value = match[0];
    if (value.startsWith("(")) pending.push(decodePdfLiteral(value.slice(1, -1)));
    else if (value.startsWith("<")) pending.push(decodePdfHex(value.slice(1, -1)));
    else if (value === "[") {
      inArray = true;
      pending = [];
    } else if (value === "]") inArray = false;
    else if (value === "Tj" || value === "TJ") {
      line += pending.join("");
      pending = [];
    } else if (value === "'" || value === "\"") {
      out.push(line);
      line = pending.join("");
      pending = [];
    } else if (value === "Td" || value === "TD" || value === "T*" || value === "Tm" || value === "ET" || value === "BT") {
      if (!inArray) {
        pending = [];
        if (line.trim()) out.push(line);
        line = "";
      }
    }
  }
  if (line.trim()) out.push(line);
  return out.join("\n");
}

/**
 * Best-effort text of a PDF: its page content streams (uncompressed or Flate) through the text operators. Fonts with
 * custom glyph encodings and scanned pages give no text here; the caller then relies on the server check.
 */
export async function extractPdfText(bytes: Uint8Array): Promise<string> {
  const source = latin1(bytes);
  const parts: string[] = [];
  const streamPattern = /<<((?:[^<>]|<<(?:[^<>]|<<[^<>]*>>)*>>|<[^<>]*>)*)>>\s*stream\r?\n/g;
  let match: RegExpExecArray | null;
  let total = 0;
  while ((match = streamPattern.exec(source)) !== null) {
    const dict = match[1];
    const start = match.index + match[0].length;
    const end = source.indexOf("endstream", start);
    if (end < 0) break;
    streamPattern.lastIndex = end + 9;
    // Images, fonts, XMP metadata and cross-reference streams hold no page text.
    if (/\/Subtype\s*\/(?:Image|XML|Type1C|CIDFontType0C|OpenType)|\/Length[123]\b|\/Type\s*\/(?:XRef|ObjStm|Metadata)/.test(dict)) continue;
    let raw = latin1Bytes(source.slice(start, end).replace(/\r?\n$/, ""));
    if (/\/Filter\s*(?:\[\s*)?\/FlateDecode\s*\]?/.test(dict)) {
      if (/\/Filter\s*\[[^\]]*\/\w+[^\]]*\/\w+/.test(dict)) continue;
      const inflated = await decompress(raw, "deflate");
      if (!inflated) continue;
      raw = inflated;
    } else if (/\/Filter/.test(dict)) {
      continue;
    }
    const text = pdfContentStreamText(latin1(raw));
    if (text.trim()) {
      // The whole text: what is past the head sent to the server is scanned in the browser (text-file-scan.ts).
      parts.push(text);
      total += text.length;
      if (total >= DOCUMENT_TEXT_SCAN_MAX_CHARS) break;
    }
  }
  return parts.join("\n").trim();
}

/** Whether extracted text is real text and not glyph codes: mostly printable, with some words. */
export function looksLikeReadableText(text: string): boolean {
  const sample = text.slice(0, 4000);
  if (sample.replace(/\s/g, "").length < 12) return false;
  const printable = sample.replace(/[^\x20-\x7e -ɏ\s]/g, "").length;
  const words = sample.match(/[A-Za-zÀ-ɏ]{3,}/g) || [];
  return printable / sample.length >= 0.85 && words.length >= 3;
}

/** The readable text of a PDF / Word / PowerPoint / Excel file, or "" when it cannot be read here. */
export async function extractDocumentText(file: File): Promise<{ text: string; source: DocumentKind }> {
  const kind = documentKind(file.name, file.type);
  const size = Number(file.size || 0);
  if (!kind || size <= 0 || size > DOCUMENT_TEXT_MAX_FILE_BYTES) return { text: "", source: kind };
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = kind === "pdf" ? await extractPdfText(bytes) : await extractOfficeText(bytes, kind);
    return looksLikeReadableText(text) ? { text, source: kind } : { text: "", source: kind };
  } catch {
    return { text: "", source: kind };
  }
}
