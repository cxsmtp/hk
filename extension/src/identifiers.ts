// National, tax, health and bank identifiers by region, each with its check digit and the context words that must, or
// may, be near it: the same rules table as the server (apps/api/app/services/detection/identifiers.py), so a value is
// replaced here exactly when the server would report it. packages/shared/testdata/identifier_vectors.json holds the
// cases both must agree on (identifiers.test.ts, apps/api/tests/test_detection_identifiers.py).
//
// The rules are code, not synced data: as for cards, IBANs and the Emirates ID, data from the server never decides what
// counts as a valid number (catalogue/detection-catalogue.ts). A rule whose `base` is 0 reports nothing unless one of
// its context words is near: a bare run of digits whose check lets one number in ten through is as often an order
// number, a phone number or a timestamp. Only spans at or above the server's reporting line (0.7) are returned.

export type IdentifierType =
  | "in_aadhaar" | "in_pan" | "sa_national_id" | "sa_iqama" | "kw_civil_id" | "qa_qid" | "bh_cpr" | "om_civil_id"
  | "sg_nric" | "ca_sin" | "br_cpf" | "br_cnpj" | "au_tfn" | "au_medicare" | "uk_nhs" | "uk_driving_licence" | "es_dni"
  | "it_codice_fiscale" | "fr_nir" | "de_steuer_id" | "nl_bsn" | "pl_pesel" | "se_personnummer" | "us_itin"
  | "us_aba_routing" | "us_passport" | "vat_number" | "us_npi" | "us_dea" | "us_mbi" | "medical_record_number"
  | "health_plan_id" | "icd10_code";

/** The extension's placeholder for each identifier ([NATIONAL_ID-1], [HEALTH_ID-1], ...). */
export type IdentifierCategory = "NATIONAL_ID" | "HEALTH_ID" | "BANK_ROUTING" | "TAX_ID";

export const IDENTIFIER_CATEGORY: Record<IdentifierType, IdentifierCategory> = {
  in_aadhaar: "NATIONAL_ID", in_pan: "NATIONAL_ID", sa_national_id: "NATIONAL_ID", sa_iqama: "NATIONAL_ID",
  kw_civil_id: "NATIONAL_ID", qa_qid: "NATIONAL_ID", bh_cpr: "NATIONAL_ID", om_civil_id: "NATIONAL_ID",
  sg_nric: "NATIONAL_ID", ca_sin: "NATIONAL_ID", br_cpf: "NATIONAL_ID", br_cnpj: "TAX_ID", au_tfn: "NATIONAL_ID",
  au_medicare: "HEALTH_ID", uk_nhs: "HEALTH_ID", uk_driving_licence: "NATIONAL_ID", es_dni: "NATIONAL_ID",
  it_codice_fiscale: "NATIONAL_ID", fr_nir: "NATIONAL_ID", de_steuer_id: "NATIONAL_ID", nl_bsn: "NATIONAL_ID",
  pl_pesel: "NATIONAL_ID", se_personnummer: "NATIONAL_ID", us_itin: "NATIONAL_ID", us_aba_routing: "BANK_ROUTING",
  us_passport: "NATIONAL_ID", vat_number: "TAX_ID", us_npi: "HEALTH_ID", us_dea: "HEALTH_ID", us_mbi: "HEALTH_ID",
  medical_record_number: "HEALTH_ID", health_plan_id: "HEALTH_ID", icd10_code: "HEALTH_ID",
};

export const IDENTIFIER_TYPES = Object.keys(IDENTIFIER_CATEGORY) as IdentifierType[];

export const REPORT_MIN_CONFIDENCE = 0.7;

// ---- Check digits ----------------------------------------------------------------------------------------------------

export function onlyDigits(value: string): string {
  return String(value || "").replace(/[^0-9]/g, "");
}

export function luhn(digits: string): boolean {
  if (!digits || !/^\d+$/.test(digits)) return false;
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let digit = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
  }
  return total % 10 === 0;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

export function verhoeff(digits: string): boolean {
  if (!digits || !/^\d+$/.test(digits)) return false;
  let check = 0;
  for (let i = 0; i < digits.length; i += 1) {
    check = VERHOEFF_D[check][VERHOEFF_P[i % 8][Number(digits[digits.length - 1 - i])]];
  }
  return check === 0;
}

const distinct = (value: string): number => new Set(value).size;
const weighted = (digits: string, weights: number[]): number =>
  weights.reduce((sum, weight, index) => sum + Number(digits[index]) * weight, 0);

function dateOk(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function aadhaarValid(value: string): boolean {
  const d = onlyDigits(value);
  return d.length === 12 && !"01".includes(d[0]) && distinct(d) > 1 && verhoeff(d);
}

export function inPanValid(value: string): boolean {
  return /^[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]$/.test(value) && value.slice(5, 9) !== "0000";
}

const B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

export function gstinValid(value: string): boolean {
  const g = value.toUpperCase();
  if (!/^\d{2}[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(g)) return false;
  const state = Number(g.slice(0, 2));
  if (!(state >= 1 && state <= 38) && g.slice(0, 2) !== "97" && g.slice(0, 2) !== "99") return false;
  let total = 0;
  for (let i = 0; i < 14; i += 1) {
    const product = B36.indexOf(g[i]) * (i % 2 ? 2 : 1);
    total += Math.floor(product / 36) + (product % 36);
  }
  return B36[(36 - (total % 36)) % 36] === g[14];
}

export function saudiIdValid(value: string): boolean {
  const d = onlyDigits(value);
  return d.length === 10 && "12".includes(d[0]) && distinct(d.slice(1)) > 1 && luhn(d);
}

export function kuwaitCivilIdValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 12 || !"23".includes(d[0])) return false;
  const century = d[0] === "2" ? 1900 : 2000;
  if (!dateOk(century + Number(d.slice(1, 3)), Number(d.slice(3, 5)), Number(d.slice(5, 7)))) return false;
  return 11 - (weighted(d, [2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]) % 11) === Number(d[11]);
}

export function qatarQidValid(value: string): boolean {
  const d = onlyDigits(value);
  const country = Number(d.slice(3, 6));
  return d.length === 11 && "23".includes(d[0]) && country >= 4 && country <= 894;
}

export function bahrainCprValid(value: string): boolean {
  const d = onlyDigits(value);
  const month = Number(d.slice(2, 4));
  return d.length === 9 && month >= 1 && month <= 12;
}

export function omanCivilValid(value: string): boolean {
  const d = onlyDigits(value);
  return d.length >= 7 && d.length <= 9 && d[0] !== "0" && distinct(d) > 1;
}

const NRIC_TABLES: Record<string, string> = { S: "JZIHGFEDCBA", T: "JZIHGFEDCBA", F: "XWUTRQPNMLK", G: "XWUTRQPNMLK", M: "XWUTRQPNJLK" };

export function sgNricValid(value: string): boolean {
  const n = value.toUpperCase();
  if (!/^[STFGM]\d{7}[A-Z]$/.test(n)) return false;
  const total = weighted(n.slice(1, 8), [2, 7, 6, 5, 4, 3, 2]) + (n[0] === "T" || n[0] === "G" ? 4 : n[0] === "M" ? 3 : 0);
  return NRIC_TABLES[n[0]][total % 11] === n[8];
}

export function caSinValid(value: string): boolean {
  const d = onlyDigits(value);
  return d.length === 9 && !"08".includes(d[0]) && distinct(d) > 1 && luhn(d);
}

function cpfDigit(digits: string, startWeight: number): number {
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) total += Number(digits[i]) * (startWeight - i);
  const remainder = (total * 10) % 11;
  return remainder === 10 ? 0 : remainder;
}

export function brCpfValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 11 || distinct(d) === 1) return false;
  return cpfDigit(d.slice(0, 9), 10) === Number(d[9]) && cpfDigit(d.slice(0, 10), 11) === Number(d[10]);
}

const CNPJ_W1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
const CNPJ_W2 = [6, ...CNPJ_W1];

function cnpjDigit(digits: string, weights: number[]): number {
  const remainder = weighted(digits, weights) % 11;
  return remainder < 2 ? 0 : 11 - remainder;
}

export function brCnpjValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 14 || distinct(d) === 1) return false;
  return cnpjDigit(d.slice(0, 12), CNPJ_W1) === Number(d[12]) && cnpjDigit(d.slice(0, 13), CNPJ_W2) === Number(d[13]);
}

export function auTfnValid(value: string): boolean {
  const d = onlyDigits(value);
  const weights = d.length === 9 ? [1, 4, 3, 7, 5, 8, 6, 9, 10] : d.length === 8 ? [10, 7, 8, 4, 6, 3, 5, 1] : null;
  if (!weights || distinct(d) === 1) return false;
  return weighted(d, weights) % 11 === 0;
}

export function auMedicareValid(value: string): boolean {
  const d = onlyDigits(value);
  if ((d.length !== 10 && d.length !== 11) || !"23456".includes(d[0])) return false;
  return weighted(d, [1, 3, 7, 9, 1, 3, 7, 9]) % 10 === Number(d[8]);
}

export function ukNhsValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 10 || distinct(d) === 1) return false;
  let check = 11 - (weighted(d, [10, 9, 8, 7, 6, 5, 4, 3, 2]) % 11);
  if (check === 11) check = 0;
  return check !== 10 && check === Number(d[9]);
}

export function ukDrivingLicenceValid(value: string): boolean {
  const l = value.toUpperCase();
  if (!/^[A-Z][A-Z9]{4}\d{6}[A-Z9]{2}\d[A-Z]{2}$/.test(l)) return false;
  let month = Number(l.slice(6, 8));
  if (month > 50) month -= 50;
  const day = Number(l.slice(8, 10));
  return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

const DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";

export function esDniValid(value: string): boolean {
  const c = value.replace(/[\s-]/g, "").toUpperCase();
  let number: number;
  if (/^\d{8}[A-Z]$/.test(c)) number = Number(c.slice(0, 8));
  else if (/^[XYZ]\d{7}[A-Z]$/.test(c)) number = Number(String("XYZ".indexOf(c[0])) + c.slice(1, 8));
  else return false;
  return DNI_LETTERS[number % 23] === c[c.length - 1];
}

const CF_ODD_VALUES = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];

function cfOdd(ch: string): number {
  return /\d/.test(ch) ? CF_ODD_VALUES[Number(ch)] : CF_ODD_VALUES[ch.charCodeAt(0) - 65];
}

function cfEven(ch: string): number {
  return /\d/.test(ch) ? Number(ch) : ch.charCodeAt(0) - 65;
}

export function itCodiceFiscaleValid(value: string): boolean {
  const c = value.toUpperCase();
  if (!/^[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]$/.test(c)) return false;
  let total = 0;
  for (let i = 0; i < 15; i += 1) total += i % 2 === 0 ? cfOdd(c[i]) : cfEven(c[i]);
  return String.fromCharCode(65 + (total % 26)) === c[15];
}

function mod(digits: string, divisor: number): number {
  let remainder = 0;
  for (const ch of digits) remainder = (remainder * 10 + Number(ch)) % divisor;
  return remainder;
}

export function frNirValid(value: string): boolean {
  const c = value.replace(/\s/g, "").toUpperCase();
  if (!/^[12378]\d{4}(?:\d{2}|2[AB])\d{8}$/.test(c)) return false;
  const month = Number(c.slice(3, 5));
  if (month === 0 || (month >= 13 && month <= 19)) return false;
  const department = c.slice(5, 7) === "2A" ? "19" : c.slice(5, 7) === "2B" ? "18" : c.slice(5, 7);
  const body = c.slice(0, 5) + department + c.slice(7, 13);
  return 97 - mod(body, 97) === Number(c.slice(13, 15));
}

function iso7064Mod1110(digits: string): number {
  let product = 10;
  for (const ch of digits) {
    let total = (Number(ch) + product) % 10;
    if (total === 0) total = 10;
    product = (total * 2) % 11;
  }
  const check = 11 - product;
  return check === 10 ? 0 : check;
}

export function deSteuerIdValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 11 || d[0] === "0") return false;
  const counts = new Map<string, number>();
  for (const ch of d.slice(0, 10)) counts.set(ch, (counts.get(ch) || 0) + 1);
  const repeated = [...counts.entries()].filter(([, count]) => count > 1);
  if (repeated.length !== 1 || ![2, 3].includes(repeated[0][1])) return false;
  if (repeated[0][1] === 3 && d.slice(0, 10).includes(repeated[0][0].repeat(3))) return false;
  return iso7064Mod1110(d.slice(0, 10)) === Number(d[10]);
}

export function nlBsnValid(value: string): boolean {
  let d = onlyDigits(value);
  if (d.length === 8) d = `0${d}`;
  if (d.length !== 9 || Number(d) === 0) return false;
  return (weighted(d, [9, 8, 7, 6, 5, 4, 3, 2]) - Number(d[8])) % 11 === 0;
}

export function plPeselValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 11) return false;
  const year = Number(d.slice(0, 2));
  const month = Number(d.slice(2, 4));
  const day = Number(d.slice(4, 6));
  const century = [1900, 2000, 2100, 2200, 1800][Math.floor(month / 20)];
  if (!dateOk(century + year, month % 20, day)) return false;
  return (10 - (weighted(d, [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]) % 10)) % 10 === Number(d[10]);
}

export function sePersonnummerValid(value: string): boolean {
  let d = onlyDigits(value);
  let years: number[];
  if (d.length === 12) {
    years = [Number(d.slice(0, 4))];
    d = d.slice(2);
  } else if (d.length === 10) {
    years = [1900 + Number(d.slice(0, 2)), 2000 + Number(d.slice(0, 2))];
  } else {
    return false;
  }
  const month = Number(d.slice(2, 4));
  let day = Number(d.slice(4, 6));
  if (day > 60) day -= 60;
  if (!years.some((year) => dateOk(year, month, day))) return false;
  return luhn(d);
}

export function usItinValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 9 || d[0] !== "9") return false;
  const group = Number(d.slice(3, 5));
  const inRange = (group >= 50 && group <= 65) || (group >= 70 && group <= 88) || (group >= 90 && group <= 92) || (group >= 94 && group <= 99);
  return inRange && d.slice(5) !== "0000";
}

export function abaRoutingValid(value: string): boolean {
  const d = onlyDigits(value);
  if (d.length !== 9 || distinct(d) === 1) return false;
  const prefix = Number(d.slice(0, 2));
  if (!(prefix <= 12 || (prefix >= 21 && prefix <= 32) || (prefix >= 61 && prefix <= 72) || prefix === 80)) return false;
  const n = [...d].map(Number);
  return (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 === 0;
}

export function usNpiValid(value: string): boolean {
  const d = onlyDigits(value);
  return d.length === 10 && "12".includes(d[0]) && luhn(`80840${d}`);
}

export function usDeaValid(value: string): boolean {
  const dea = value.toUpperCase();
  if (!/^[ABCDEFGHJKLMPRSTUX][A-Z9]\d{7}$/.test(dea)) return false;
  const n = [...dea.slice(2)].map(Number);
  return (n[0] + n[2] + n[4] + 2 * (n[1] + n[3] + n[5])) % 10 === n[6];
}

const MBI_L = "AC-HJKMNP-RT-Y";
const MBI_RE = new RegExp(`^[1-9][${MBI_L}][${MBI_L}0-9]\\d-?[${MBI_L}][${MBI_L}0-9]\\d-?[${MBI_L}]{2}\\d{2}$`);

export function usMbiValid(value: string): boolean {
  return MBI_RE.test(value.toUpperCase());
}

const EU_VAT_SHAPES: Record<string, string> = {
  AT: "U\\d{8}", BE: "[01]\\d{9}", BG: "\\d{9,10}", CY: "\\d{8}[A-Z]", CZ: "\\d{8,10}", DE: "\\d{9}", DK: "\\d{8}",
  EE: "\\d{9}", EL: "\\d{9}", ES: "[0-9A-Z]\\d{7}[0-9A-Z]", FI: "\\d{8}", FR: "[0-9A-Z]{2}\\d{9}", HR: "\\d{11}",
  HU: "\\d{8}", IE: "\\d[0-9A-Z+*]\\d{5}[A-Z]{1,2}", IT: "\\d{11}", LT: "\\d{9}|\\d{12}", LU: "\\d{8}", LV: "\\d{11}",
  MT: "\\d{8}", NL: "\\d{9}B\\d{2}", PL: "\\d{10}", PT: "\\d{9}", RO: "\\d{2,10}", SE: "\\d{10}01", SI: "\\d{8}",
  SK: "\\d{10}", GB: "\\d{9}|\\d{12}", XI: "\\d{9}|\\d{12}",
};

/** The country of a VAT number (with its check where public), or null. */
export function vatSubtype(value: string): string | null {
  const c = value.replace(/[\s.-]/g, "").toUpperCase();
  if (/^3\d{13}3$/.test(c)) return "SA";
  if (/^100\d{12}$/.test(c)) return "AE";
  if (gstinValid(c)) return "IN";
  const country = c.slice(0, 2);
  const body = c.slice(2);
  const shape = EU_VAT_SHAPES[country];
  if (!shape || !new RegExp(`^(?:${shape})$`).test(body)) return null;
  if (country === "DE" && iso7064Mod1110(body.slice(0, 8)) !== Number(body[8])) return null;
  if (country === "IT" && !luhn(body)) return null;
  if (country === "BE" && 97 - (Number(body.slice(0, 8)) % 97) !== Number(body.slice(8))) return null;
  if (country === "FR" && /^\d{2}/.test(body) && Number(body.slice(0, 2)) !== (12 + 3 * mod(body.slice(2), 97)) % 97) return null;
  return country;
}

// ---- Rules -----------------------------------------------------------------------------------------------------------

const CONTEXT: Partial<Record<IdentifierType, string[]>> = {
  in_aadhaar: ["aadhaar", "aadhar", "uidai", "uid", "आधार", "enrolment"],
  in_pan: ["pan", "permanent account", "income tax", "itr", "pan card"],
  sa_national_id: ["national id", "saudi id", "id number", "identity number", "هوية", "الهوية", "رقم الهوية", "civil registry", "nin", "absher"],
  sa_iqama: ["iqama", "resident id", "residence id", "residency", "إقامة", "اقامة", "muqeem", "id number", "border number"],
  kw_civil_id: ["civil id", "civil number", "kuwait id", "paci", "الرقم المدني", "البطاقة المدنية"],
  qa_qid: ["qid", "qatar id", "qatari id", "residence permit", "البطاقة الشخصية", "id number"],
  bh_cpr: ["cpr", "bahrain id", "personal number", "الرقم الشخصي", "smartcard"],
  om_civil_id: ["civil id", "civil number", "oman id", "resident card", "الرقم المدني", "رقم البطاقة"],
  sg_nric: ["nric", "fin", "ic number", "identity card", "singpass", "nric/fin"],
  ca_sin: ["sin", "social insurance", "numéro d'assurance sociale", "nas"],
  br_cpf: ["cpf", "cadastro de pessoas", "contribuinte"],
  br_cnpj: ["cnpj", "cadastro nacional", "empresa"],
  au_tfn: ["tfn", "tax file number", "tax file no", "ato"],
  au_medicare: ["medicare", "medicare card", "irn"],
  uk_nhs: ["nhs", "nhs number", "nhs no", "health service number"],
  uk_driving_licence: ["driving licence", "driving license", "driver licence", "driver's licence", "dvla", "licence number", "licence no"],
  es_dni: ["dni", "nie", "documento nacional", "nif", "número de identidad", "identidad"],
  it_codice_fiscale: ["codice fiscale", "cod. fisc", "c.f.", "cf", "tessera sanitaria", "fiscal code"],
  fr_nir: ["nir", "sécurité sociale", "securite sociale", "numéro de sécu", "numero de secu", "insee", "carte vitale", "social security"],
  de_steuer_id: ["steuer-id", "steuerid", "steuer id", "steueridentifikationsnummer", "identifikationsnummer", "idnr", "tax id", "steuernummer"],
  nl_bsn: ["bsn", "burgerservicenummer", "sofinummer", "sofi"],
  pl_pesel: ["pesel"],
  se_personnummer: ["personnummer", "personnr", "samordningsnummer", "person number"],
  us_itin: ["itin", "taxpayer identification", "individual taxpayer", "tin"],
  us_aba_routing: ["routing", "aba", "rtn", "ach", "transit number", "routing number", "wire"],
  us_passport: ["us passport", "u.s. passport", "united states passport", "usa passport", "american passport"],
  vat_number: ["vat", "tva", "iva", "btw", "mwst", "ust-id", "ust-idnr", "ust id", "trn", "tax registration", "gstin", "gst", "vat number", "ضريبي", "الرقم الضريبي"],
  us_npi: ["npi", "national provider", "provider id", "provider number", "prescriber"],
  us_dea: ["dea", "dea number", "dea registration", "prescriber", "controlled substance"],
  us_mbi: ["mbi", "medicare beneficiary", "medicare number", "medicare id", "medicare"],
};

type Rule = {
  type: IdentifierType;
  pattern: RegExp;
  validate: (value: string) => boolean | string | null;
  base: number;
  boosted: number;
  upperOnlyWithoutContext?: boolean;
};

const L = "(?<![A-Za-z0-9])";
const RA = "(?![A-Za-z0-9])";
const R = "(?![A-Za-z0-9]|[\\-./]\\d)";
const LD = "(?<![A-Za-z0-9_\\-./])";

const rule = (type: IdentifierType, pattern: string, validate: Rule["validate"], base: number, boosted: number, upper = false): Rule => ({
  type,
  pattern: new RegExp(pattern, "g"),
  validate,
  base,
  boosted,
  upperOnlyWithoutContext: upper,
});

const RULES: Rule[] = [
  rule("in_aadhaar", `${LD}(?<v>[2-9]\\d{3}([ \\-])\\d{4}\\2\\d{4})${R}`, aadhaarValid, 0.85, 0.98),
  rule("in_aadhaar", `${LD}(?<v>[2-9]\\d{11})${R}`, aadhaarValid, 0, 0.97),
  rule("in_pan", `${L}(?<v>[A-Za-z]{3}[ABCFGHJLPTabcfghjlpt][A-Za-z]\\d{4}[A-Za-z])${RA}`, (v) => inPanValid(v.toUpperCase()), 0.8, 0.96, true),
  rule("sa_national_id", `${LD}(?<v>1\\d{9})${R}`, (v) => saudiIdValid(v) && v[0] === "1", 0, 0.96),
  rule("sa_iqama", `${LD}(?<v>2\\d{9})${R}`, (v) => saudiIdValid(v) && v[0] === "2", 0, 0.96),
  rule("kw_civil_id", `${LD}(?<v>[23]\\d{11})${R}`, kuwaitCivilIdValid, 0, 0.96),
  rule("qa_qid", `${LD}(?<v>[23]\\d{10})${R}`, qatarQidValid, 0, 0.92),
  rule("bh_cpr", `${LD}(?<v>\\d{9})${R}`, bahrainCprValid, 0, 0.9),
  rule("om_civil_id", `${LD}(?<v>[1-9]\\d{6,8})${R}`, omanCivilValid, 0, 0.88),
  rule("sg_nric", `${L}(?<v>[STFGMstfgm]\\d{7}[A-Za-z])${RA}`, sgNricValid, 0.92, 0.98, true),
  rule("ca_sin", `${LD}(?<v>\\d{3}([ \\-]?)\\d{3}\\2\\d{3})${R}`, caSinValid, 0, 0.95),
  rule("br_cpf", `${LD}(?<v>\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2})${R}`, brCpfValid, 0.9, 0.98),
  rule("br_cpf", `${LD}(?<v>\\d{11})${R}`, brCpfValid, 0, 0.95),
  rule("br_cnpj", `${LD}(?<v>\\d{2}\\.\\d{3}\\.\\d{3}/\\d{4}-\\d{2})${R}`, brCnpjValid, 0.9, 0.98),
  rule("br_cnpj", `${LD}(?<v>\\d{14})${R}`, brCnpjValid, 0, 0.95),
  rule("au_tfn", `${LD}(?<v>\\d{3}([ \\-]?)\\d{3}\\2\\d{2,3})${R}`, auTfnValid, 0, 0.95),
  rule("au_medicare", `${LD}(?<v>[2-6]\\d{3} \\d{5} \\d(?:[ /]\\d)?)${R}`, auMedicareValid, 0.78, 0.97),
  rule("au_medicare", `${LD}(?<v>[2-6]\\d{9,10})${R}`, auMedicareValid, 0, 0.95),
  rule("uk_nhs", `${LD}(?<v>\\d{3}([ \\-]?)\\d{3}\\2\\d{4})${R}`, ukNhsValid, 0, 0.96),
  rule("uk_driving_licence", `${L}(?<v>[A-Za-z][A-Za-z9]{4}\\d{6}[A-Za-z9]{2}\\d[A-Za-z]{2})${RA}`, ukDrivingLicenceValid, 0.85, 0.97, true),
  rule("es_dni", `${L}(?<v>\\d{8}-?[A-Za-z])${RA}`, esDniValid, 0.82, 0.97, true),
  rule("es_dni", `${L}(?<v>[XYZxyz]-?\\d{7}-?[A-Za-z])${RA}`, esDniValid, 0.85, 0.97, true),
  rule("it_codice_fiscale", `${L}(?<v>[A-Za-z]{6}[0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{3}[A-Za-z])${RA}`, itCodiceFiscaleValid, 0.9, 0.98, true),
  rule("fr_nir", `${LD}(?<v>[12378] ?\\d{2} ?\\d{2} ?(?:\\d{2}|2[ABab]) ?\\d{3} ?\\d{3} ?\\d{2})${R}`, frNirValid, 0.88, 0.98),
  rule("de_steuer_id", `${LD}(?<v>[1-9]\\d(?: ?\\d{3}){3})${R}`, deSteuerIdValid, 0, 0.96),
  rule("nl_bsn", `${LD}(?<v>\\d{4}\\.?\\d{2}\\.?\\d{3}|\\d{9})${R}`, nlBsnValid, 0, 0.95),
  rule("pl_pesel", `${LD}(?<v>\\d{11})${R}`, plPeselValid, 0, 0.96),
  rule("se_personnummer", `${LD}(?<v>(?:18|19|20)?\\d{6}[\\-+]\\d{4})${R}`, sePersonnummerValid, 0.8, 0.97),
  rule("se_personnummer", `${LD}(?<v>(?:18|19|20)?\\d{10})${R}`, sePersonnummerValid, 0, 0.95),
  rule("us_itin", `${LD}(?<v>9\\d{2}-\\d{2}-\\d{4})${R}`, usItinValid, 0.82, 0.97),
  rule("us_itin", `${LD}(?<v>9\\d{8})${R}`, usItinValid, 0, 0.94),
  rule("us_aba_routing", `${LD}(?<v>\\d{9})${R}`, abaRoutingValid, 0, 0.94),
  rule("us_passport", `${L}(?<v>\\d{9}|[A-Za-z]\\d{8})${R}`, (v) => distinct(onlyDigits(v)) > 1, 0, 0.92),
  rule("vat_number", `${L}(?<v>(?:[A-Za-z]{2}[ ]?[0-9A-Za-z+*]{8,12}|3\\d{13}3|100\\d{12}|\\d{2}[A-Za-z]{5}\\d{4}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z]))${R}`, vatSubtype, 0, 0.93),
  rule("vat_number", `${L}(?<v>\\d{2}[A-Z]{5}\\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])${R}`, gstinValid, 0.9, 0.97),
  rule("us_npi", `${LD}(?<v>[12]\\d{9})${R}`, usNpiValid, 0, 0.95),
  rule("us_dea", `${L}(?<v>[A-Za-z][A-Za-z9]\\d{7})${R}`, usDeaValid, 0, 0.97, true),
  rule("us_mbi", `${L}(?<v>[1-9][A-Za-z][A-Za-z0-9]\\d-?[A-Za-z][A-Za-z0-9]\\d-?[A-Za-z]{2}\\d{2})${R}`, usMbiValid, 0.78, 0.97, true),
];

const MRN_RE =
  /\b(?:mrn|medical\s+record\s+(?:number|no\.?|num|#)|patient\s+(?:id|number|no\.?|#)|chart\s+(?:number|no\.?|#)|hospital\s+(?:number|no\.?))\s*(?:is\s+|[:#=\-]\s*)?(?<v>[A-Za-z0-9][A-Za-z0-9\-]{4,19})\b/gi;
const HEALTH_PLAN_RE =
  /\b(?:member\s+(?:id|number|no\.?)|subscriber\s+(?:id|number|no\.?)|health\s+plan\s+(?:id|number|no\.?)|insurance\s+(?:id|member\s+id|policy\s+(?:number|no\.?)|number)|beneficiary\s+(?:id|number)|policy\s+(?:number|no\.?)\s+for\s+(?:health|medical|dental))\s*(?:is\s+|[:#=\-]\s*)?(?<v>[A-Za-z0-9][A-Za-z0-9\-]{5,19})\b/gi;
const ICD10_RE = /(?<![A-Za-z0-9])(?<v>[A-TV-Z]\d[0-9AB](?:\.[0-9A-TV-Z]{1,4})?)(?![A-Za-z0-9])/g;
const ICD10_CONTEXT = ["icd", "icd-10", "icd10", "diagnosis", "diagnoses", "diagnosed", "dx", "diagnosis code", "condition code"];

export type IdentifierSpan = {
  type: IdentifierType;
  category: IdentifierCategory;
  start: number;
  end: number;
  confidence: number;
  contextHit: boolean;
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function contextNear(lowered: string, start: number, end: number, words: string[], window = 48): boolean {
  if (!words.length) return false;
  const around = `${lowered.slice(Math.max(0, start - window), start)} ${lowered.slice(end, end + 24)}`;
  return words.some((word) =>
    word.length <= 3 ? new RegExp(`(?<![a-z])${escapeRegExp(word)}(?![a-z])`).test(around) : around.includes(word),
  );
}

function valueSpan(match: RegExpMatchArray): { value: string; start: number; end: number } {
  const value = match.groups?.v ?? match[0];
  const start = (match.index ?? 0) + match[0].indexOf(value);
  return { value, start, end: start + value.length };
}

/**
 * Every identifier in the text at or above the server's reporting line (0.7), with its offsets. Spans may overlap
 * (two rules reading the same digits); the caller keeps the first of overlapping spans, as redaction.ts does.
 */
export function findIdentifierSpans(text: string): IdentifierSpan[] {
  const value = String(text || "");
  if (!value) return [];
  const lowered = value.toLowerCase();
  const out: IdentifierSpan[] = [];
  for (const item of RULES) {
    for (const match of value.matchAll(item.pattern)) {
      const { value: candidate, start, end } = valueSpan(match);
      if (!item.validate(candidate)) continue;
      const ctx = contextNear(lowered, start, end, CONTEXT[item.type] || []);
      if (!ctx && (item.base <= 0 || (item.upperOnlyWithoutContext && candidate !== candidate.toUpperCase()))) continue;
      const confidence = ctx ? item.boosted : item.base;
      if (confidence < REPORT_MIN_CONFIDENCE) continue;
      out.push({ type: item.type, category: IDENTIFIER_CATEGORY[item.type], start, end, confidence, contextHit: ctx });
    }
  }
  const labelled = (regex: RegExp, type: IdentifierType, confidence: number) => {
    for (const match of value.matchAll(regex)) {
      const { value: candidate, start, end } = valueSpan(match);
      if ((candidate.match(/\d/g) || []).length < 4) continue;
      out.push({ type, category: IDENTIFIER_CATEGORY[type], start, end, confidence, contextHit: true });
    }
  };
  labelled(MRN_RE, "medical_record_number", 0.9);
  labelled(HEALTH_PLAN_RE, "health_plan_id", 0.86);
  for (const match of value.matchAll(ICD10_RE)) {
    const { start, end } = valueSpan(match);
    if (contextNear(lowered, start, end, ICD10_CONTEXT, 40)) {
      out.push({ type: "icd10_code", category: "HEALTH_ID", start, end, confidence: 0.8, contextHit: true });
    }
  }
  return out;
}

/**
 * The identifier types found, after overlapping spans are resolved the server's way: the higher priority first
 * (a US passport before the other identifiers), then the higher confidence, then the earlier start.
 */
export function resolvedIdentifierSpans(text: string): IdentifierSpan[] {
  const priority = (span: IdentifierSpan) => (span.type === "us_passport" ? 0 : 1);
  const ordered = findIdentifierSpans(text).sort(
    (a, b) => priority(a) - priority(b) || b.confidence - a.confidence || a.start - b.start,
  );
  const kept: IdentifierSpan[] = [];
  for (const span of ordered) {
    if (kept.some((other) => span.start < other.end && other.start < span.end)) continue;
    kept.push(span);
  }
  return kept.sort((a, b) => a.start - b.start);
}
