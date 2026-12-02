import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  createZip,
  crxIdBytes,
  extensionIdFromCrxId,
  extensionIdFromPublicKey,
  packCrx3,
  readCrx3,
  readFields,
  readZip,
} from "./crx3.mjs";

// Keys are made here, for each run: no key is ever committed.
function rsaKey(bits = 2048) {
  return generateKeyPairSync("rsa", {
    modulusLength: bits,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

const FILES = [
  { name: "manifest.json", data: Buffer.from('{"manifest_version":3,"name":"T","version":"1.2.3"}\n') },
  { name: "dist/service-worker.js", data: Buffer.from("console.log('hi');\n".repeat(50)) },
  { name: "rules/default_rules.json", data: Buffer.from("[]\n") },
];

describe("CRX3 packer", () => {
  it("derives the extension ID from the first 16 bytes of SHA-256 of the public key, 0-f mapped to a-p", () => {
    expect(extensionIdFromCrxId(Buffer.from("0123456789abcdef0123456789abcdef", "hex"))).toBe("abcdefghijklmnopabcdefghijklmnop");
    const { publicKey } = rsaKey();
    const digest = createHash("sha256").update(publicKey).digest("hex").slice(0, 32);
    const expected = [...digest].map((d) => "abcdefghijklmnop"[parseInt(d, 16)]).join("");
    expect(extensionIdFromPublicKey(publicKey)).toBe(expected);
    expect(expected).toMatch(/^[a-p]{32}$/);
  });

  it("writes Cr24, version 3 and a header whose RSA proof verifies over the signed data and the zip", () => {
    const { publicKey, privateKey } = rsaKey();
    const zip = createZip(FILES);
    const { crx, extensionId, publicKeyDer } = packCrx3(zip, privateKey);
    expect(publicKeyDer.equals(publicKey)).toBe(true);

    // Parsed by hand, independently of readCrx3.
    expect(crx.subarray(0, 4).toString("ascii")).toBe("Cr24");
    expect(crx.readUInt32LE(4)).toBe(3);
    const headerSize = crx.readUInt32LE(8);
    const header = crx.subarray(12, 12 + headerSize);
    expect(crx.subarray(12 + headerSize).equals(zip)).toBe(true);
    const fields = readFields(header);
    expect(fields.map((f) => f.number).sort((a, b) => a - b)).toEqual([2, 10000]);
    const signedHeaderData = fields.find((f) => f.number === 10000).value;
    const crxId = readFields(signedHeaderData).find((f) => f.number === 1).value;
    expect(crxId.equals(crxIdBytes(publicKey))).toBe(true);
    expect(extensionIdFromCrxId(crxId)).toBe(extensionId);
    const proof = readFields(fields.find((f) => f.number === 2).value);
    const proofKey = proof.find((f) => f.number === 1).value;
    const signature = proof.find((f) => f.number === 2).value;
    expect(proofKey.equals(publicKey)).toBe(true);
    const size = Buffer.alloc(4);
    size.writeUInt32LE(signedHeaderData.length, 0);
    const signed = Buffer.concat([Buffer.from("CRX3 SignedData\x00", "binary"), size, signedHeaderData, zip]);
    expect(verify("sha256", signed, createPublicKey({ key: publicKey, format: "der", type: "spki" }), signature)).toBe(true);

    const read = readCrx3(crx);
    expect(read.extensionId).toBe(extensionId);
    expect(read.zip.equals(zip)).toBe(true);
  });

  it("refuses a package whose archive or signature was changed, or that is not CRX3", () => {
    const { privateKey } = rsaKey();
    const { crx } = packCrx3(createZip(FILES), privateKey);
    const tampered = Buffer.from(crx);
    tampered[tampered.length - 30] ^= 0xff;
    expect(() => readCrx3(tampered)).toThrow(/signature/);
    const version2 = Buffer.from(crx);
    version2.writeUInt32LE(2, 4);
    expect(() => readCrx3(version2)).toThrow(/CRX3/);
    expect(() => readCrx3(Buffer.from("PK\x03\x04 not a crx"))).toThrow(/Cr24/);
  });

  it("refuses a key that is not RSA", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256", privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "der" } });
    expect(() => packCrx3(createZip(FILES), privateKey)).toThrow(/RSA/);
  });

  it("makes the same zip from the same files, in any order, and reads it back", () => {
    const a = createZip(FILES);
    const b = createZip([...FILES].reverse());
    expect(a.equals(b)).toBe(true);
    const entries = readZip(a);
    expect(entries.map((e) => e.name)).toEqual(["dist/service-worker.js", "manifest.json", "rules/default_rules.json"]);
    for (const file of FILES) expect(entries.find((e) => e.name === file.name).data.equals(file.data)).toBe(true);
    expect(() => createZip([{ name: "../evil", data: Buffer.alloc(1) }])).toThrow(/Unsafe/);
  });
});
