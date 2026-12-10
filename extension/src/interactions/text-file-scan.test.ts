import { describe, expect, it } from "vitest";

import {
  TEXT_FILE_SCAN_MAX_BYTES,
  TEXT_SCAN_CHUNK_CHARS,
  isTextLikeFile,
  looksBinary,
  scanTextInChunks,
  textFileEntryFields,
  textPreviewFields,
} from "./text-file-scan";

const CARD = "4111 1111 1111 1111";

describe("text-like files", () => {
  it.each([
    [".env", ""],
    ["prod.env", "application/octet-stream"],
    ["id_rsa.pem", ""],
    ["server.key", "application/vnd.apple.keynote"],
    ["values.yml", ""],
    ["config.json", "application/json"],
    ["dump.sql", "application/sql"],
    ["main.tf", ""],
    ["app.py", "text/x-python"],
    ["analysis.ipynb", ""],
    ["settings.ini", ""],
    ["nginx.conf", ""],
    ["app.properties", ""],
    ["server.log", ""],
    ["export.tsv", ""],
    ["README.md", ""],
    ["notes.txt", ""],
    ["Dockerfile", ""],
    ["anything", "text/plain"],
  ])("%s (%s) is read as text", (name, type) => {
    expect(isTextLikeFile(name, type)).toBe(true);
  });

  it.each([
    ["report.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
    ["photo.png", "image/png"],
    ["archive.zip", "application/zip"],
    ["tool.exe", "application/octet-stream"],
  ])("%s (%s) is not", (name, type) => {
    expect(isTextLikeFile(name, type)).toBe(false);
  });

  it("tells binary content from text", () => {
    expect(looksBinary("plain text\nwith lines\tand tabs")).toBe(false);
    expect(looksBinary("MZ\u0000\u0001binary")).toBe(true);
  });
});

describe("chunked scan", () => {
  it("finds a value cut by a chunk edge, once", () => {
    const before = "x".repeat(TEXT_SCAN_CHUNK_CHARS - 8);
    const text = `${before}${CARD} tail`;
    const scan = scanTextInChunks(text);
    expect(scan.categories.CARD).toBe(1);
    expect(scan.excerpts.join("")).toContain(CARD);
    expect(scan.scannedChars).toBe(text.length);
  });

  it("keeps the head as it is and adds the passages found after it", () => {
    const text = `${"lorem ipsum ".repeat(20_000)}card ${CARD} and mail jane@example.com ${"dolor ".repeat(1000)}`;
    const fields = textPreviewFields(text, 100_000);
    expect(fields.text_preview_truncated).toBe(true);
    expect(String(fields.text_preview).startsWith("lorem ipsum")).toBe(true);
    expect(String(fields.text_preview)).toContain(CARD);
    expect(String(fields.text_preview)).toContain("jane@example.com");
    expect(fields.local_scan).toMatchObject({ complete: true, categories: { CARD: 1, EMAIL: 1 } });
    expect(String(fields.text_preview).length).toBeLessThan(110_000);
  });

  it("sends short text as it is", () => {
    expect(textPreviewFields("short", 100_000)).toEqual({ text_preview: "short", text_preview_truncated: false, text_chars: 5 });
  });

  it("scans several megabytes in reasonable time", () => {
    const text = `${"id,name,city\n1,Alice,Dubai\n".repeat(200_000)}x,${CARD},y\n`;
    const started = Date.now();
    const scan = scanTextInChunks(text, 0);
    expect(scan.categories.CARD).toBe(1);
    expect(Date.now() - started).toBeLessThan(20_000);
  });

  it("a file over the cap is not read: it counts as content that could not be checked", async () => {
    const huge = { name: "big.log", type: "text/plain", size: TEXT_FILE_SCAN_MAX_BYTES + 1 } as unknown as File;
    expect(await textFileEntryFields(huge, 100_000)).toEqual({ content_not_sent_reason: "too_large_to_check", content_unchecked: true });
  });
});
