// A small CRX3 packer and reader (Chromium's signed extension package), with no dependency beyond Node itself.
//
// A CRX3 file is:
//   "Cr24" | uint32le 3 | uint32le header_size | CrxFileHeader (protobuf, header_size bytes) | the zip archive
// CrxFileHeader (components/crx_file/crx3.proto):
//   repeated AsymmetricKeyProof sha256_with_rsa = 2;   AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
//   repeated AsymmetricKeyProof sha256_with_ecdsa = 3;
//   bytes signed_header_data = 10000;                  SignedData { bytes crx_id = 1; }
// Each signature is RSASSA-PKCS1-v1_5 with SHA-256 over
//   "CRX3 SignedData\0" | uint32le len(signed_header_data) | signed_header_data | the zip archive
// crx_id is the first 16 bytes of SHA-256(public key, DER SubjectPublicKeyInfo); the extension ID is those bytes in hex
// with 0-f written as a-p (32 letters).
//
// Also a deterministic zip writer (sorted entries, fixed timestamps), so the same files always make the same archive.

import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { deflateRawSync, inflateRawSync } from "node:zlib";

const CRX_MAGIC = Buffer.from("Cr24", "ascii");
const SIGNATURE_CONTEXT = Buffer.from("CRX3 SignedData\x00", "binary");

// ---- Extension ID -----------------------------------------------------------------------------------------------------

/** The 16-byte CRX ID of a public key (DER SubjectPublicKeyInfo). */
export function crxIdBytes(publicKeyDer) {
  return createHash("sha256").update(publicKeyDer).digest().subarray(0, 16);
}

/** The extension ID Chrome shows: the CRX ID's hex digits 0-f mapped to a-p. */
export function extensionIdFromCrxId(crxId) {
  return Buffer.from(crxId)
    .toString("hex")
    .split("")
    .map((digit) => String.fromCharCode("a".charCodeAt(0) + parseInt(digit, 16)))
    .join("");
}

export function extensionIdFromPublicKey(publicKeyDer) {
  return extensionIdFromCrxId(crxIdBytes(publicKeyDer));
}

/** The public key (DER SubjectPublicKeyInfo) of an RSA private key in PEM. */
export function publicKeyDerFromPrivatePem(privateKeyPem) {
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "rsa") {
    throw new Error(`The extension signing key must be an RSA key (got ${privateKey.asymmetricKeyType}).`);
  }
  return createPublicKey(privateKey).export({ type: "spki", format: "der" });
}

// ---- Protobuf (only what CRX3 needs: length-delimited fields) ---------------------------------------------------------

function varint(value) {
  const bytes = [];
  let rest = value;
  while (rest > 0x7f) {
    bytes.push((rest & 0x7f) | 0x80);
    rest = Math.floor(rest / 128);
  }
  bytes.push(rest);
  return Buffer.from(bytes);
}

function field(number, payload) {
  return Buffer.concat([varint(number * 8 + 2), varint(payload.length), payload]);
}

function readVarint(buffer, offset) {
  let result = 0;
  let multiplier = 1;
  let position = offset;
  for (;;) {
    if (position >= buffer.length) throw new Error("Truncated protobuf varint");
    const byte = buffer[position++];
    result += (byte & 0x7f) * multiplier;
    if (!(byte & 0x80)) break;
    multiplier *= 128;
    if (multiplier > 2 ** 49) throw new Error("Protobuf varint too long");
  }
  return [result, position];
}

/** The fields of a protobuf message as [{number, wireType, value}], length-delimited and varint fields only. */
export function readFields(buffer) {
  const fields = [];
  let offset = 0;
  while (offset < buffer.length) {
    const [key, afterKey] = readVarint(buffer, offset);
    const number = Math.floor(key / 8);
    const wireType = key % 8;
    if (wireType === 2) {
      const [length, afterLength] = readVarint(buffer, afterKey);
      if (afterLength + length > buffer.length) throw new Error("Truncated protobuf field");
      fields.push({ number, wireType, value: buffer.subarray(afterLength, afterLength + length) });
      offset = afterLength + length;
    } else if (wireType === 0) {
      const [value, after] = readVarint(buffer, afterKey);
      fields.push({ number, wireType, value });
      offset = after;
    } else {
      throw new Error(`Unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

// ---- CRX3 -------------------------------------------------------------------------------------------------------------

function uint32le(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32LE(value, 0);
  return buffer;
}

function signedPayload(signedHeaderData, zip) {
  return Buffer.concat([SIGNATURE_CONTEXT, uint32le(signedHeaderData.length), signedHeaderData, zip]);
}

/**
 * A CRX3 package of ``zip`` signed with the RSA private key ``privateKeyPem``.
 * Returns { crx, extensionId, publicKeyDer }.
 */
export function packCrx3(zip, privateKeyPem) {
  const publicKeyDer = publicKeyDerFromPrivatePem(privateKeyPem);
  const crxId = crxIdBytes(publicKeyDer);
  const signedHeaderData = field(1, crxId);
  const signature = sign("sha256", signedPayload(signedHeaderData, zip), createPrivateKey(privateKeyPem));
  const proof = Buffer.concat([field(1, publicKeyDer), field(2, signature)]);
  const header = Buffer.concat([field(2, proof), field(10000, signedHeaderData)]);
  const crx = Buffer.concat([CRX_MAGIC, uint32le(3), uint32le(header.length), header, zip]);
  return { crx, extensionId: extensionIdFromCrxId(crxId), publicKeyDer };
}

/**
 * Reads a CRX3 file back and checks it as Chrome does: the magic and version, every RSA proof's signature, and that
 * the declared CRX ID is the one of a key that signed it. Returns { extensionId, publicKeyDer, zip, proofs }.
 */
export function readCrx3(crx) {
  const buffer = Buffer.from(crx);
  if (buffer.length < 12 || !buffer.subarray(0, 4).equals(CRX_MAGIC)) throw new Error("Not a CRX file (no Cr24 magic)");
  const version = buffer.readUInt32LE(4);
  if (version !== 3) throw new Error(`Not a CRX3 file (version ${version})`);
  const headerSize = buffer.readUInt32LE(8);
  if (12 + headerSize > buffer.length) throw new Error("Truncated CRX header");
  const header = buffer.subarray(12, 12 + headerSize);
  const zip = buffer.subarray(12 + headerSize);
  const fields = readFields(header);
  const signedHeaderData = fields.find((f) => f.number === 10000)?.value;
  if (!signedHeaderData) throw new Error("CRX header has no signed_header_data");
  const crxId = readFields(signedHeaderData).find((f) => f.number === 1)?.value;
  if (!crxId || crxId.length !== 16) throw new Error("CRX signed data has no 16-byte crx_id");
  if (fields.some((f) => f.number === 3)) throw new Error("ECDSA proofs are not expected in a Hawk AI package");
  const proofs = fields
    .filter((f) => f.number === 2)
    .map((f) => {
      const parts = readFields(f.value);
      return { publicKeyDer: parts.find((p) => p.number === 1)?.value, signature: parts.find((p) => p.number === 2)?.value };
    });
  if (!proofs.length) throw new Error("CRX header has no RSA proof");
  const payload = signedPayload(signedHeaderData, zip);
  for (const proof of proofs) {
    if (!proof.publicKeyDer || !proof.signature) throw new Error("Incomplete RSA proof");
    const key = createPublicKey({ key: proof.publicKeyDer, format: "der", type: "spki" });
    if (!verify("sha256", payload, key, proof.signature)) throw new Error("CRX signature does not verify");
  }
  const owner = proofs.find((proof) => crxIdBytes(proof.publicKeyDer).equals(crxId));
  if (!owner) throw new Error("No proof is signed by the key the CRX ID names");
  return { extensionId: extensionIdFromCrxId(crxId), publicKeyDer: owner.publicKeyDer, zip, proofs };
}

// ---- Deterministic zip ------------------------------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

// 1980-01-01 00:00:00, the earliest DOS date: the same archive whenever and wherever it is built.
const DOS_TIME = 0;
const DOS_DATE = (0 << 9) | (1 << 5) | 1;

/** A zip of ``entries`` ([{name, data}], names with forward slashes), deflated, sorted by name, fixed timestamps. */
export function createZip(entries) {
  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of sorted) {
    if (!name || name.startsWith("/") || name.split("/").includes("..")) throw new Error(`Unsafe zip entry name: ${name}`);
    const nameBytes = Buffer.from(name, "utf8");
    const raw = Buffer.from(data);
    const compressed = deflateRawSync(raw, { level: 9 });
    const crc = crc32(raw);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4); // made by: Unix, 2.0
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30); // extra
    central.writeUInt16LE(0, 32); // comment
    central.writeUInt16LE(0, 34); // disk
    central.writeUInt16LE(0, 36); // internal attributes
    central.writeUInt32LE(((0o100644 << 16) >>> 0), 38); // -rw-r--r--
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, compressed);
    centrals.push(central, nameBytes);
    offset += local.length + nameBytes.length + compressed.length;
  }
  const centralDirectory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(sorted.length, 8);
  end.writeUInt16LE(sorted.length, 10);
  end.writeUInt32LE(centralDirectory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralDirectory, end]);
}

/** The entries of a zip made by createZip (or any deflate/stored zip without data descriptors): [{name, data}]. */
export function readZip(zip) {
  const buffer = Buffer.from(zip);
  const endOffset = buffer.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (endOffset < 0) throw new Error("No zip end of central directory");
  const count = buffer.readUInt16LE(endOffset + 10);
  let position = buffer.readUInt32LE(endOffset + 16);
  const entries = [];
  for (let i = 0; i < count; i++) {
    if (buffer.readUInt32LE(position) !== 0x02014b50) throw new Error("Bad zip central directory");
    const method = buffer.readUInt16LE(position + 10);
    const crc = buffer.readUInt32LE(position + 16);
    const compressedSize = buffer.readUInt32LE(position + 20);
    const nameLength = buffer.readUInt16LE(position + 28);
    const extraLength = buffer.readUInt16LE(position + 30);
    const commentLength = buffer.readUInt16LE(position + 32);
    const localOffset = buffer.readUInt32LE(position + 42);
    const name = buffer.subarray(position + 46, position + 46 + nameLength).toString("utf8");
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const start = localOffset + 30 + localNameLength + localExtraLength;
    const stored = buffer.subarray(start, start + compressedSize);
    const data = method === 8 ? inflateRawSync(stored) : Buffer.from(stored);
    if (crc32(data) !== crc) throw new Error(`Zip entry ${name} fails its CRC`);
    entries.push({ name, data });
    position += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}
