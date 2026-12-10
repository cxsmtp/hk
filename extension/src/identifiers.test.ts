import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { detectContentSignals } from "./content-signals";
import {
  aadhaarValid,
  abaRoutingValid,
  brCnpjValid,
  brCpfValid,
  caSinValid,
  deSteuerIdValid,
  esDniValid,
  frNirValid,
  gstinValid,
  itCodiceFiscaleValid,
  kuwaitCivilIdValid,
  nlBsnValid,
  plPeselValid,
  resolvedIdentifierSpans,
  saudiIdValid,
  sePersonnummerValid,
  sgNricValid,
  ukNhsValid,
  usDeaValid,
  usNpiValid,
  IDENTIFIER_TYPES,
} from "./identifiers";
import { emiratesIdValid, findSensitiveSpans, redactText, SERVER_ENTITY_TYPES_BY_CATEGORY, uncoveredServerEntityTypes } from "./redaction";

// The same vectors as apps/api/tests/test_detection_identifiers.py: both sides must report the same identifier types.
type Vector = { name: string; text: string; expected: string[] };
const VECTORS: Vector[] = JSON.parse(
  readFileSync(new URL("../../packages/shared/testdata/identifier_vectors.json", import.meta.url), "utf-8"),
).cases;

// Check digits computed here from the published algorithms, independently of identifiers.ts. Synthetic values only.
function luhnDigit(payload: string): string {
  let total = 0;
  [...payload].reverse().forEach((ch, i) => {
    let n = Number(ch) * (i % 2 === 0 ? 2 : 1);
    if (n > 9) n -= 9;
    total += n;
  });
  return String((10 - (total % 10)) % 10);
}

function verhoeffDigit(payload: string): string {
  const d = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];
  const perm = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4];
  const p: number[][] = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]];
  for (let i = 1; i < 8; i += 1) p.push(p[i - 1].map((x) => perm[x]));
  const inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
  let c = 0;
  [...payload].reverse().forEach((ch, i) => {
    c = d[c][p[(i + 1) % 8][Number(ch)]];
  });
  return String(inv[c]);
}

const weighted = (digits: string, weights: number[]) => weights.reduce((sum, w, i) => sum + Number(digits[i]) * w, 0);

function bump(value: string): string {
  const last = value[value.length - 1];
  return /\d/.test(last) ? value.slice(0, -1) + String((Number(last) + 1) % 10) : value.slice(0, -1) + (last === "A" ? "B" : "A");
}

const AADHAAR = `23456789012${verhoeffDigit("23456789012")}`;
const SAUDI = `102345678${luhnDigit("102345678")}`;
const KUWAIT = (() => {
  const body = "28501150123";
  return body + String(11 - (weighted(body, [2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]) % 11));
})();
const NRIC = (() => {
  const total = weighted("1234567", [2, 7, 6, 5, 4, 3, 2]);
  return `S1234567${"JZIHGFEDCBA"[total % 11]}`;
})();
const SIN = `13069254${luhnDigit("13069254")}`;
const CPF = (() => {
  const digit = (body: string) => {
    const r = (weighted(body, [...Array(body.length).keys()].map((i) => body.length + 1 - i)) * 10) % 11;
    return String(r === 10 ? 0 : r);
  };
  const first = digit("123456789");
  return `123456789${first}${digit(`123456789${first}`)}`;
})();
const CNPJ = (() => {
  const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  const digit = (body: string, w: number[]) => {
    const r = weighted(body, w) % 11;
    return String(r < 2 ? 0 : 11 - r);
  };
  const first = digit("112223330001", w1);
  return `112223330001${first}${digit(`112223330001${first}`, [6, ...w1])}`;
})();
const NHS = (() => {
  const check = 11 - (weighted("943476591", [10, 9, 8, 7, 6, 5, 4, 3, 2]) % 11);
  return `943476591${check === 11 ? 0 : check}`;
})();
const DNI = `12345678${"TRWAGMYFPDXBNJZSQVHLCKE"[12345678 % 23]}`;
const NIR = (() => {
  const body = "1840576451089";
  let r = 0;
  for (const ch of body) r = (r * 10 + Number(ch)) % 97;
  return body + String(97 - r).padStart(2, "0");
})();
const STEUER = (() => {
  let product = 10;
  for (const ch of "8609574271") {
    const s = (Number(ch) + product) % 10 || 10;
    product = (s * 2) % 11;
  }
  const check = 11 - product;
  return `8609574271${check === 10 ? 0 : check}`;
})();
const BSN = (() => {
  for (let d = 0; d < 10; d += 1) if ((weighted("11122233", [9, 8, 7, 6, 5, 4, 3, 2]) - d) % 11 === 0) return `11122233${d}`;
  throw new Error("no BSN digit");
})();
const PESEL = `8501150123${(10 - (weighted("8501150123", [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]) % 10)) % 10}`;
const PERSONNUMMER = `811218987${luhnDigit("811218987")}`;
const ABA = (() => {
  const d = [..."32107654"].map(Number);
  const partial = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5]);
  return `32107654${(10 - (partial % 10)) % 10}`;
})();
const NPI = `123456789${luhnDigit("80840123456789")}`;
const DEA = (() => {
  const d = [..."123456"].map(Number);
  return `AB123456${(d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10}`;
})();
const CF = (() => {
  const odd = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
  const body = "RSSMRA85T10A562";
  let total = 0;
  [...body].forEach((ch, i) => {
    const digit = /\d/.test(ch);
    total += i % 2 === 0 ? odd[digit ? Number(ch) : ch.charCodeAt(0) - 65] : digit ? Number(ch) : ch.charCodeAt(0) - 65;
  });
  return body + String.fromCharCode(65 + (total % 26));
})();
const GSTIN = (() => {
  const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const body = "27ABCPE1234F1Z";
  let total = 0;
  [...body].forEach((ch, i) => {
    const prod = chars.indexOf(ch) * (i % 2 ? 2 : 1);
    total += Math.floor(prod / 36) + (prod % 36);
  });
  return body + chars[(36 - (total % 36)) % 36];
})();

describe("identifier check digits", () => {
  it.each([
    ["Aadhaar (Verhoeff)", aadhaarValid, AADHAAR],
    ["Saudi ID (Luhn)", saudiIdValid, SAUDI],
    ["Kuwait civil ID (mod 11)", kuwaitCivilIdValid, KUWAIT],
    ["Singapore NRIC", sgNricValid, NRIC],
    ["Canada SIN (Luhn)", caSinValid, SIN],
    ["Brazil CPF", brCpfValid, CPF],
    ["Brazil CNPJ", brCnpjValid, CNPJ],
    ["UK NHS number", ukNhsValid, NHS],
    ["Spain DNI", esDniValid, DNI],
    ["Italy codice fiscale", itCodiceFiscaleValid, CF],
    ["France NIR", frNirValid, NIR],
    ["Germany Steuer-ID", deSteuerIdValid, STEUER],
    ["Netherlands BSN", nlBsnValid, BSN],
    ["Poland PESEL", plPeselValid, PESEL],
    ["Sweden personnummer", sePersonnummerValid, PERSONNUMMER],
    ["ABA routing", abaRoutingValid, ABA],
    ["NPI", usNpiValid, NPI],
    ["DEA", usDeaValid, DEA],
    ["GSTIN", gstinValid, GSTIN],
  ] as const)("%s", (_name, validate, value) => {
    expect(validate(value)).toBe(true);
    expect(validate(bump(value))).toBe(false);
  });
});

describe("identifier vectors shared with the server", () => {
  it.each(VECTORS.map((vector) => [vector.name, vector] as const))("%s", (_name, vector) => {
    const found = Array.from(new Set(resolvedIdentifierSpans(vector.text).map((span) => span.type))).sort();
    expect(found).toEqual([...vector.expected].sort());
  });

  it("cover every identifier type", () => {
    const covered = new Set(VECTORS.flatMap((vector) => vector.expected));
    expect([...covered].sort()).toEqual([...IDENTIFIER_TYPES].sort());
  });
});

describe("redaction of identifiers", () => {
  it("replaces an Iqama with a national-ID placeholder, not a phone number", () => {
    const text = "Iqama number 2345678904 for the visa";
    const result = redactText(text, findSensitiveSpans(text));
    expect(result.text).toBe("Iqama number [NATIONAL_ID-1] for the visa");
  });

  it("replaces health identifiers", () => {
    const text = `NPI ${NPI}, MRN: 00482913, Diagnosis: E11.9`;
    const result = redactText(text, findSensitiveSpans(text));
    expect(result.text).toBe("NPI [HEALTH_ID-1], MRN: [HEALTH_ID-2], Diagnosis: [HEALTH_ID-3]");
  });

  it("covers every identifier type the server reports, so the re-check never blocks for want of a category", () => {
    const categories = Object.keys(SERVER_ENTITY_TYPES_BY_CATEGORY) as (keyof typeof SERVER_ENTITY_TYPES_BY_CATEGORY)[];
    expect(uncoveredServerEntityTypes([...IDENTIFIER_TYPES], categories)).toEqual([]);
  });
});

describe("Emirates ID and the content signals are validated", () => {
  const validEid = (() => {
    const body = "78419901234567";
    return body + luhnDigit(body);
  })();

  it("needs the Luhn digit and a real birth year", () => {
    expect(emiratesIdValid(validEid)).toBe(true);
    expect(emiratesIdValid(bump(validEid))).toBe(false);
    expect(findSensitiveSpans(`EID ${bump(validEid)}`).some((span) => span.category === "EMIRATES_ID")).toBe(false);
    expect(findSensitiveSpans(`EID ${validEid}`).map((span) => span.category)).toEqual(["EMIRATES_ID"]);
  });

  it("raises ssn_like, iban_like, card and Emirates ID signals only for valid values", () => {
    const signals = (text: string) => detectContentSignals({ text }).signal_types;
    expect(signals("ref 000-12-3456")).not.toContain("pii:ssn_like");
    expect(signals("ssn 123-45-6788")).toContain("pii:ssn_like");
    expect(signals("code GB00WEST12345698765432")).not.toContain("financial:iban_like");
    expect(signals("iban GB82WEST12345698765432")).toContain("financial:iban_like");
    expect(signals("order 1733824800123")).not.toContain("financial:card_number_like");
    expect(signals("card 4111 1111 1111 1111")).toContain("financial:card_number_like");
    expect(signals(`id ${bump(validEid)}`)).not.toContain("pii:emirates_id");
    expect(signals(`id ${validEid}`)).toContain("pii:emirates_id");
    expect(signals(`Aadhaar ${AADHAAR}`)).toContain("pii:national_id");
    expect(signals(`DEA ${DEA}`)).toContain("pii:health_id");
  });
});
