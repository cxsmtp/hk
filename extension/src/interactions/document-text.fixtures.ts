// Test fixtures: small generated documents with obviously fake customer records (no binary test files).
import { deflateRawSync, deflateSync } from "node:zlib";

// Obviously fake customer records (example.com addresses, the standard Visa / Mastercard test numbers).
export const CUSTOMER_ROWS = [
  "Customer list Q3 - account owner export",
  "Jane Doe, jane.doe@acme-customer.example, +1 415 555 0100, 4111 1111 1111 1111",
  "John Roe, john.roe@globex-client.example, +1 415 555 0101, 5555 5555 5555 4444",
  "Ana Lima, ana.lima@initech-corp.example, +44 20 7946 0958, 4012 8888 8888 1881",
];

/** A minimal one-page PDF whose page text is the lines given, in a Flate (zlib) content stream. */
export function makePdf(lines: string[], options: { compress?: boolean; padTo?: number } = {}): Uint8Array {
  const escape = (text: string) => text.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  const ops = ["BT", "/F1 10 Tf", "72 720 Td", "14 TL"];
  lines.forEach((line, index) => ops.push(index === 0 ? `(${escape(line)}) Tj` : `T* (${escape(line)}) Tj`));
  ops.push("ET");
  const content = Buffer.from(ops.join("\n"), "latin1");
  const compress = options.compress !== false;
  const streamBytes = compress ? deflateSync(content) : content;
  const parts: Buffer[] = [];
  const push = (text: string) => parts.push(Buffer.from(text, "latin1"));
  push("%PDF-1.4\n");
  push("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
  push("2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
  push("3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n");
  push(`4 0 obj << /Length ${streamBytes.length}${compress ? " /Filter /FlateDecode" : ""} >>\nstream\n`);
  parts.push(streamBytes);
  push("\nendstream endobj\n");
  push("5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n");
  if (options.padTo) {
    // A large embedded image-like stream, so the file is bigger than the bytes Hawk sends to the server.
    const size = Math.max(0, options.padTo - Buffer.concat(parts).length - 200);
    push(`6 0 obj << /Type /XObject /Subtype /Image /Length ${size} >>\nstream\n`);
    parts.push(Buffer.alloc(size, 0x41));
    push("\nendstream endobj\n");
  }
  push("trailer << /Root 1 0 R >>\n%%EOF\n");
  return new Uint8Array(Buffer.concat(parts));
}

/** A ZIP archive with deflated entries and data descriptors (as Word and Google Docs write them). */
export function makeZip(entries: Record<string, string>): Uint8Array {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const [name, text] of Object.entries(entries)) {
    const nameBytes = Buffer.from(name, "utf8");
    const data = Buffer.from(text, "utf8");
    const compressed = deflateRawSync(data);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0x08, 6); // sizes in a data descriptor after the data
    header.writeUInt16LE(8, 8);
    header.writeUInt16LE(nameBytes.length, 26);
    const descriptor = Buffer.alloc(16);
    descriptor.writeUInt32LE(0x08074b50, 0);
    descriptor.writeUInt32LE(0, 4);
    descriptor.writeUInt32LE(compressed.length, 8);
    descriptor.writeUInt32LE(data.length, 12);
    local.push(header, nameBytes, compressed, descriptor);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x08, 8);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt32LE(compressed.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBytes.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes);
    offset += 30 + nameBytes.length + compressed.length + 16;
  }
  const centralBytes = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(entries).length, 8);
  end.writeUInt16LE(Object.keys(entries).length, 10);
  end.writeUInt32LE(centralBytes.length, 12);
  end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...local, centralBytes, end]));
}

export function makeDocx(lines: string[]): Uint8Array {
  const body = lines.map((line) => `<w:p><w:r><w:t>${line.replace(/&/g, "&amp;")}</w:t></w:r></w:p>`).join("");
  return makeZip({
    "[Content_Types].xml": "<Types/>",
    "word/document.xml": `<?xml version="1.0"?><w:document><w:body>${body}</w:body></w:document>`,
  });
}

