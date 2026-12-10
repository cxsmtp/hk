import { describe, expect, it } from "vitest";

import {
  documentKind,
  extractDocumentText,
  extractPdfText,
  looksLikeReadableText,
  pdfContentStreamText,
  readZipEntries,
} from "./document-text";
import { CUSTOMER_ROWS, makeDocx, makePdf } from "./document-text.fixtures";

function fileOf(bytes: Uint8Array, name: string, type: string): File {
  const file = new File([bytes.buffer as ArrayBuffer], name, { type });
  // jsdom's File has no arrayBuffer(): read the bytes we made.
  Object.defineProperty(file, "arrayBuffer", { value: async () => bytes.slice().buffer });
  return file;
}

describe("document text read in the browser", () => {
  it("recognizes PDF, Word, PowerPoint and Excel files", () => {
    expect(documentKind("report.PDF", "")).toBe("pdf");
    expect(documentKind("x", "application/pdf")).toBe("pdf");
    expect(documentKind("notes.docx", "")).toBe("docx");
    expect(documentKind("deck.pptx", "")).toBe("pptx");
    expect(documentKind("sheet.xlsx", "")).toBe("xlsx");
    expect(documentKind("archive.zip", "application/zip")).toBe("");
  });

  it("reads the text operators of a PDF content stream", () => {
    expect(pdfContentStreamText("BT (Hello) Tj T* [(Wor) -20 (ld)] TJ ET")).toBe("Hello\nWorld");
    expect(pdfContentStreamText("BT <0048006900210021> Tj ET")).toBe("Hi!!");
    expect(pdfContentStreamText("BT (a\\(b\\)) Tj ET")).toBe("a(b)");
  });

  it("extracts customer records from a compressed PDF", async () => {
    const text = await extractPdfText(makePdf(CUSTOMER_ROWS));
    for (const row of CUSTOMER_ROWS) expect(text).toContain(row);
  });

  it("extracts an uncompressed PDF and skips image streams", async () => {
    const text = await extractPdfText(makePdf(CUSTOMER_ROWS, { compress: false, padTo: 20_000 }));
    expect(text).toContain("jane.doe@acme-customer.example");
    expect(text).not.toContain("AAAA");
  });

  it("reads Word files written with data descriptors (central directory)", async () => {
    const entries = await readZipEntries(makeDocx(["one"]), (name) => name === "word/document.xml");
    expect(entries.has("word/document.xml")).toBe(true);
    const result = await extractDocumentText(fileOf(makeDocx(CUSTOMER_ROWS), "customers.docx", ""));
    expect(result.source).toBe("docx");
    expect(result.text).toContain("john.roe@globex-client.example");
    expect(result.text.split("\n")).toHaveLength(CUSTOMER_ROWS.length);
  });

  it("returns no text for glyph codes or an unreadable file instead of guessing", async () => {
    expect(looksLikeReadableText("\u0001\u0002\u0003\u0004\u0005\u0006\u0007\u0008\u000e\u000f\u0010\u0011")).toBe(false);
    const result = await extractDocumentText(fileOf(new Uint8Array([1, 2, 3, 4]), "broken.pdf", "application/pdf"));
    expect(result.text).toBe("");
  });
});
